//! Which files a download writes, that no other torrent has one of them, and
//! how they go to the trash.
//!
//! A download writes to the paths its torrent names, so one added over
//! another torrent's files would corrupt them. [`Files::of_torrent`] and
//! [`Files::of_magnet`] work out what an add would write and refuse what is
//! not its own to write, and [`conflict`] compares that with every other
//! torrent the daemon knows of. A removal that takes the payload with it
//! compares the same way ([`prove_trashable`]) before it moves anything.

use std::collections::HashMap;
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt as _;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;

use libtorrent_safe::info_hashes_from_torrent;
use libtorrent_safe::torrent_metadata;
use parking_lot::Mutex;
use parking_lot::MutexGuard;
use torrentd_engine::downloads::Gate;
use torrentd_engine::downloads::Hold;
use torrentd_engine::InfoHash;
use torrentd_engine::ProfileId;
use torrentd_engine::StateMap;
use torrentd_engine::TorrentEngine;
use torrentd_engine::TorrentHandle;
use torrentd_pool::plan::TRASH_DIR;
use tracing::info;
use tracing::warn;

use crate::app_state::AppState;
use crate::apply::move_into_trash;
use crate::apply::StepFailure;
use crate::config::resolve_creatable;
use crate::download_dir::MARKER;
use crate::live_torrent::LiveTorrent;
use crate::pool_trash::TrashOutcome;

/// `(st_dev, st_ino)`.
type Identity = (u64, u64);

/// How many entries of a directory already there a magnet's add looks
/// through for one it may not write to.
const MAX_ENTRIES: usize = 100_000;

/// Held from the comparison of a download's files with every other torrent's
/// until it is in its session, so that two adds cannot each miss the other.
pub(crate) fn one_add_at_a_time() -> MutexGuard<'static, ()> {
    static ADDS: Mutex<()> = Mutex::new(());
    ADDS.lock()
}

/// Why a download may not be added where it was asked to be.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Refusal {
    /// It would write outside the `download_dir`, or to what the daemon keeps
    /// there.
    #[error("{0}")]
    NotConfined(String),
    /// It would write to what is another torrent's, or cannot be told not to
    /// be.
    #[error("{0}")]
    Overlap(String),
}

/// Where the part file of the torrent `ih` in `dir` is: libtorrent keeps the
/// pieces shared with skipped files there.
fn part_file(ih: &InfoHash) -> String {
    format!(".{}.parts", ih.to_hex())
}

/// The files of one torrent, as paths with every symlink resolved.
#[derive(Debug)]
pub(crate) struct Files {
    /// The `download_dir`.
    root: PathBuf,
    /// Its save path.
    base: PathBuf,
    /// Its files, and its part files.
    paths: HashSet<PathBuf>,
    /// Every directory above one of `paths`, below `root`.
    above: HashSet<PathBuf>,
    /// Set where its files are not known yet: they may be anything in `base`.
    whole: bool,
    /// What is on disk of it already.
    existing: HashMap<Identity, PathBuf>,
}

impl Files {
    fn new(root: PathBuf, base: PathBuf, whole: bool) -> Self {
        Self {
            root,
            base,
            paths: HashSet::new(),
            above: HashSet::new(),
            whole,
            existing: HashMap::new(),
        }
    }

    fn push(&mut self, path: PathBuf) {
        let above = path.ancestors().skip(1);
        let new = above.take_while(|dir| *dir != self.root && dir.starts_with(&self.root));
        self.above.extend(new.map(Path::to_path_buf));
        self.paths.insert(path);
    }

    /// The files of a `.torrent` in `save_path`, `rels` in it, and refuse one
    /// that would lie outside `download_dir`, or over what is there and is no
    /// plain file of its own.
    pub(crate) fn of_torrent(
        download_dir: &Path,
        save_path: &Path,
        hashes: &[InfoHash],
        rels: &[String],
    ) -> Result<Self, Refusal> {
        let (root, base) = confine(download_dir, save_path)?;
        let mut files = Self::new(root, base, false);
        let mut resolver = Resolver::default();
        let parts: Vec<String> = hashes.iter().map(part_file).collect();
        for rel in rels.iter().chain(&parts) {
            let path = resolver.resolve(&files.base.join(rel));
            let inside = path.strip_prefix(&files.root).ok();
            if inside.is_none_or(|p| reserved(p) || p.as_os_str().is_empty()) {
                return Err(Refusal::NotConfined(format!(
                    "the torrent's file {rel:?} would be written outside the profile's \
                     download_dir, or over what the daemon keeps in it"
                )));
            }
            if let Some(id) = own_file(&files.base.join(rel))? {
                files.existing.insert(id, path.clone());
            }
            files.push(path);
        }
        Ok(files)
    }

    /// A magnet's files, which are known once its metadata arrives: until
    /// then, all of `save_path`. That may not be the `download_dir` itself,
    /// and what is there already may be nothing but plain files of its own.
    pub(crate) fn of_magnet(download_dir: &Path, save_path: &Path) -> Result<Self, Refusal> {
        let (root, base) = confine(download_dir, save_path)?;
        if base == root {
            return Err(Refusal::NotConfined(
                "a magnet's files are not known until its metadata arrives, so its save_path must \
                 be a directory of its own below the profile's download_dir"
                    .to_owned(),
            ));
        }
        let mut files = Self::new(root, base, true);
        let mut dirs = vec![files.base.clone()];
        let mut seen = 0;
        while let Some(dir) = dirs.pop() {
            let unread = |e: std::io::Error| {
                Refusal::Overlap(format!("{} could not be read: {e}", dir.display()))
            };
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(unread(e)),
            };
            for entry in entries {
                let entry = entry.map_err(unread)?;
                seen += 1;
                if seen > MAX_ENTRIES {
                    return Err(Refusal::Overlap(format!(
                        "{} holds more than {MAX_ENTRIES} files already; give the magnet a \
                         save_path of its own",
                        files.base.display()
                    )));
                }
                let path = entry.path();
                if entry.file_type().map_err(unread)?.is_dir() {
                    dirs.push(path);
                } else if let Some(id) = own_file(&path)? {
                    files.existing.insert(id, path);
                }
            }
        }
        Ok(files)
    }

    /// The first file of these that `other`, the torrent `ih`, has too, or
    /// may have.
    fn shared_with(&self, ih: &InfoHash, other: &LiveTorrent) -> Option<PathBuf> {
        let base = resolve_creatable(&other.save_path);
        let Some(rels) = &other.files else {
            let theirs = |p: &PathBuf| p.starts_with(&base);
            if self.whole {
                let nested = self.base.starts_with(&base) || base.starts_with(&self.base);
                return nested.then_some(base);
            }
            return self.paths.iter().find(|p| theirs(p)).cloned();
        };
        let mut resolver = Resolver::default();
        let part = part_file(ih);
        for rel in rels.iter().chain([&part]) {
            let path = resolver.resolve(&base.join(rel));
            let hit = (self.whole && path.starts_with(&self.base))
                || self.paths.contains(&path)
                || self.above.contains(&path)
                || path.ancestors().any(|dir| self.paths.contains(dir))
                || (!self.existing.is_empty()
                    && identity(&path).is_some_and(|id| self.existing.contains_key(&id)));
            if hit {
                return Some(path);
            }
        }
        None
    }
}

fn identity(path: &Path) -> Option<Identity> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// `download_dir` and `save_path` resolved, where the second is in the first.
fn confine(download_dir: &Path, save_path: &Path) -> Result<(PathBuf, PathBuf), Refusal> {
    let plain =
        save_path.is_absolute() && !save_path.components().any(|c| c == Component::ParentDir);
    let (root, base) = (
        resolve_creatable(download_dir),
        resolve_creatable(save_path),
    );
    let inside = base.strip_prefix(&root).ok();
    if !plain || inside.is_none_or(reserved) {
        return Err(Refusal::NotConfined(
            "a download's save_path must be an absolute path inside its profile's download_dir, \
             with no `..` in it, and not in its trash"
                .to_owned(),
        ));
    }
    Ok((root, base))
}

/// Whether `path`, relative to a `download_dir`, is the daemon's or the
/// operator's own there.
fn reserved(path: &Path) -> bool {
    let first = path.components().next();
    first.is_some_and(|c| c.as_os_str() == TRASH_DIR || c.as_os_str() == MARKER)
}

/// The identity of what is at `path`, where a download may write to it: a
/// plain file with one name. Anything else leads to, or is, a file of someone
/// else's.
fn own_file(path: &Path) -> Result<Option<Identity>, Refusal> {
    let why = match std::fs::symlink_metadata(path) {
        Ok(md) if md.is_file() && md.nlink() == 1 => return Ok(Some((md.dev(), md.ino()))),
        Ok(md) if md.is_file() => "has another name (a hard link)".to_owned(),
        Ok(_) => "is not a regular file".to_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => format!("could not be read: {e}"),
    };
    Err(Refusal::Overlap(format!(
        "{} is there already, and {why}, so writing the download there could change a file that \
         is not its own",
        path.display()
    )))
}

/// [`resolve_creatable`] for the files of one torrent, which share their
/// directories.
#[derive(Default)]
struct Resolver(HashMap<PathBuf, PathBuf>);

impl Resolver {
    fn resolve(&mut self, path: &Path) -> PathBuf {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return resolve_creatable(path);
        };
        let symlink = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
        if symlink {
            return resolve_creatable(path);
        }
        if let Some(dir) = self.0.get(dir) {
            return dir.join(name);
        }
        let resolved = resolve_creatable(dir);
        let path = resolved.join(name);
        self.0.insert(dir.to_path_buf(), resolved);
        path
    }
}

/// Which other torrent has one of `files`, or cannot be told not to: a
/// sentence saying so, or `None`.
///
/// Every torrent the registry assigns or a session holds, but `own`, and
/// every file the pool index says a torrent claims. One a session holds is
/// read from it. One no session does is judged by the save path and the
/// `.torrent` recorded for it, and where no save path is, cannot be told.
///
/// No configured directory holds a `download_dir`, or is in one, so only a
/// torrent whose save path is related to this one's is compared file by file.
/// Blocking: it asks each session of each torrent it holds.
pub(crate) fn conflict(s: &AppState, own: &InfoHash, files: &Files) -> Option<String> {
    let root = identity(&files.root);
    let mut related: HashMap<PathBuf, bool> = HashMap::new();
    let mut is_related = |save_path: &Path| {
        if let Some(known) = related.get(save_path) {
            return *known;
        }
        let base = resolve_creatable(save_path);
        // By identity too: a bind mount shows the same directory elsewhere.
        let answer = base.starts_with(&files.root)
            || files.root.starts_with(&base)
            || base
                .ancestors()
                .any(|dir| root.is_some() && identity(dir) == root);
        related.insert(save_path.to_path_buf(), answer);
        answer
    };
    // A download whose add alert is still to come is in no other map with its
    // handle.
    let adding: HashMap<InfoHash, (ProfileId, TorrentHandle)> = s
        .state
        .downloads()
        .into_iter()
        .filter_map(|d| d.handle.map(|h| (h.infohash, (d.profile_id, h))))
        .collect();
    let mut others: HashMap<InfoHash, Option<ProfileId>> = HashMap::new();
    others.extend(
        s.registry
            .entries()
            .into_iter()
            .map(|(ih, p)| (ih, Some(p))),
    );
    for ih in s.state.infohashes() {
        others.entry(ih).or_default();
    }
    others.remove(own);
    for (ih, assigned) in &others {
        let held = match s.state.get(ih) {
            Some(st) => Some((st.profile_id, st.handle)),
            None => adding.get(ih).cloned(),
        };
        let read = match held {
            Some((profile, h)) => read_held(s, &profile, h, &mut is_related),
            None => match assigned {
                Some(profile) => read_recorded(s, profile, ih, &mut is_related),
                None => continue,
            },
        };
        match read {
            Ok(None) => {}
            Ok(Some(other)) => {
                if let Some(path) = files.shared_with(ih, &other) {
                    return Some(format!(
                        "torrent {ih} has, or may write, a file at {}",
                        path.display()
                    ));
                }
            }
            Err(why) => {
                return Some(format!(
                    "where torrent {ih} keeps its files cannot be told ({why}), so whether it \
                     shares one is unknown; retry once it is loaded or removed"
                ));
            }
        }
    }
    claimed(s, files)
}

/// Where the session of `profile` says its torrent `h` keeps its files, or
/// `None` where that is nowhere near.
fn read_held(
    s: &AppState,
    profile: &ProfileId,
    h: TorrentHandle,
    is_related: &mut dyn FnMut(&Path) -> bool,
) -> Result<Option<LiveTorrent>, String> {
    let engine = s
        .source
        .engine_for(profile)
        .ok_or_else(|| format!("profile {profile} has no session"))?;
    let details = engine.torrent_details(h).map_err(|e| e.to_string())?;
    let save_path = PathBuf::from(details.save_path);
    if !is_related(&save_path) {
        return Ok(None);
    }
    let files = engine.torrent_files(h).map_err(|e| e.to_string())?;
    Ok(Some(LiveTorrent {
        save_path,
        files: files.map(|fs| fs.into_iter().map(|f| f.path).collect()),
    }))
}

/// Where the stores say `profile`'s torrent `ih`, which no session holds,
/// keeps its files, or `None` where that is nowhere near.
fn read_recorded(
    s: &AppState,
    profile: &ProfileId,
    ih: &InfoHash,
    is_related: &mut dyn FnMut(&Path) -> bool,
) -> Result<Option<LiveTorrent>, String> {
    let recorded = s
        .torrents
        .read_save_path(profile, ih)
        .map_err(|e| e.to_string())?
        .ok_or("no session holds it, and no save path is recorded for it")?;
    let save_path = PathBuf::from(recorded);
    if !is_related(&save_path) {
        return Ok(None);
    }
    let torrent = s
        .torrents
        .read(profile, ih)
        .map_err(|e| e.to_string())?
        .and_then(|bytes| torrent_metadata(&bytes).ok());
    Ok(Some(LiveTorrent {
        save_path,
        files: torrent.map(|t| t.files.into_iter().map(|f| f.path).collect()),
    }))
}

/// Which claimed file of the pool index is one of `files` already on disk.
fn claimed(s: &AppState, files: &Files) -> Option<String> {
    let pool = s.pool.as_ref()?;
    for (id, path) in &files.existing {
        let claims = match pool.with_reader(|st| st.claimed_files_with_identity(id.0, id.1)) {
            Ok(claims) => claims,
            Err(e) => return Some(format!("the pool index could not be read: {e}")),
        };
        // An indexed identity may be older than a reboot; the disk decides.
        let live = claims
            .iter()
            .map(|(root, rel)| root.join(rel))
            .find(|claimed| identity(claimed) == Some(*id));
        if let Some(claimed) = live {
            return Some(format!(
                "{} is the same file as {}, which a torrent claims in the pool index",
                path.display(),
                claimed.display()
            ));
        }
    }
    None
}

/// The payload of a torrent in its profile's `download_dir`, proven its own.
#[derive(Debug)]
pub(crate) struct DownloadPayload {
    infohash: InfoHash,
    root: PathBuf,
    base: PathBuf,
    /// Relative to `root`.
    rels: Vec<String>,
}

/// Why [`prove_trashable`] refused.
#[derive(Debug)]
pub(crate) enum Untrashable {
    /// Another torrent has one of the files, or may have.
    Shared(String),
    Unproven(String),
}

/// `ih`'s `download_dir` and save path where it is loaded and the second is in
/// the first: a download, finished or not. Blocking.
pub(crate) fn in_download_dir(s: &AppState, ih: &InfoHash) -> Option<PathBuf> {
    let st = s.state.get(ih)?;
    let downloads = s.profile_config(&st.profile_id)?.downloads.as_ref()?;
    let details = s
        .source
        .engine_for(&st.profile_id)?
        .torrent_details(st.handle)
        .ok()?;
    confine(&downloads.dir, Path::new(&details.save_path)).ok()?;
    Some(downloads.dir.clone())
}

/// Prove that every file of `profile`'s torrent `h`, in `download_dir`, is a
/// plain file there, and no other torrent's. Changes nothing. Blocking.
pub(crate) fn prove_trashable(
    s: &AppState,
    engine: &dyn TorrentEngine,
    download_dir: &Path,
    profile: &ProfileId,
    h: TorrentHandle,
) -> Result<DownloadPayload, Untrashable> {
    let unproven = |e: &dyn std::fmt::Display| Untrashable::Unproven(e.to_string());
    if !matches!(
        s.state.download_gate(profile),
        Gate::Open | Gate::Held(Hold::LowSpace)
    ) {
        // Its files would be taken for never written.
        return Err(unproven(
            &"the profile's download_dir is missing or not marked as one: its disk may not be \
              mounted",
        ));
    }
    let details = engine.torrent_details(h).map_err(|e| unproven(&e))?;
    let mut rels: Vec<String> = engine
        .torrent_files(h)
        .map_err(|e| unproven(&e))?
        .unwrap_or_default()
        .into_iter()
        .map(|f| f.path)
        .collect();
    // Under each hash the part file may be named by: a hybrid's is its v2
    // one, and the torrent is known by its v1 one.
    let ih = h.infohash;
    let torrent = s.torrents.read(profile, &ih).map_err(|e| unproven(&e))?;
    let hashes = torrent.and_then(|bytes| info_hashes_from_torrent(&bytes).ok());
    let mut hashes: Vec<InfoHash> = hashes.map(|h| h.keys().collect()).unwrap_or_default();
    if !hashes.contains(&ih) {
        hashes.push(ih);
    }
    rels.extend(hashes.iter().map(part_file));

    let (root, base) =
        confine(download_dir, Path::new(&details.save_path)).map_err(|e| unproven(&e))?;
    let mut files = Files::new(root, base, false);
    let mut resolver = Resolver::default();
    let mut own = Vec::with_capacity(rels.len());
    for rel in &rels {
        let path = files.base.join(rel);
        if resolver.resolve(&path) != path {
            return Err(Untrashable::Unproven(format!(
                "{} is reached through a symlink",
                path.display()
            )));
        }
        let inside = path.strip_prefix(&files.root).ok();
        let Some(inside) = inside.filter(|p| !reserved(p)).and_then(Path::to_str) else {
            return Err(Untrashable::Unproven(format!(
                "{} is not a file the daemon can name inside the profile's download_dir",
                path.display()
            )));
        };
        own.push(inside.to_owned());
        match std::fs::symlink_metadata(&path) {
            Ok(md) if md.is_file() => {
                files.existing.insert((md.dev(), md.ino()), path.clone());
            }
            Ok(_) => {
                return Err(Untrashable::Unproven(format!(
                    "{} is not a regular file",
                    path.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Untrashable::Unproven(format!(
                    "stat {}: {e}",
                    path.display()
                )))
            }
        }
        files.push(path);
    }
    if let Some(why) = conflict(s, &ih, &files) {
        return Err(Untrashable::Shared(why));
    }
    Ok(DownloadPayload {
        infohash: ih,
        root: files.root,
        base: files.base,
        rels: own,
    })
}

/// How long a removal waits for its session to be done with the files. A test
/// that waits all of it out waits less.
pub(crate) const SETTLE: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 20 });

/// Wait until the removal of `profile`'s torrent `h` has been settled:
/// libtorrent confirms one once the last write it queued is done, and a write
/// after the move would make the file again. `false` if `within` passes first.
pub(crate) fn settled(
    state: &StateMap,
    profile: &ProfileId,
    h: TorrentHandle,
    within: Duration,
) -> bool {
    let deadline = Instant::now() + within;
    loop {
        if !state.tracks(h, profile) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

impl DownloadPayload {
    /// Its save path.
    pub(crate) fn dir(&self) -> &Path {
        &self.base
    }

    pub(crate) fn file_count(&self) -> usize {
        self.rels.len()
    }

    /// Move what there is of the payload into
    /// `<download_dir>/.torrentd-trash/<bucket>/`, and remove the directories
    /// that leaves empty: those of the torrent's own, and the one named by its
    /// info-hash that a magnet is given. Stops at the first file that will not
    /// move. The torrent is out of its session ([`settled`]).
    pub(crate) fn trash(&self, bucket: &str) -> TrashOutcome {
        let mut out = TrashOutcome {
            trash: Vec::new(),
            moved: 0,
            failed: None,
        };
        let mut dirs: HashSet<PathBuf> = HashSet::new();
        for rel in &self.rels {
            let path = self.root.join(rel);
            let moved = match std::fs::symlink_metadata(&path) {
                Ok(md) => {
                    let stamp = torrentd_pool::scan::content_stamp(&md);
                    move_into_trash(&self.root, &path, rel, stamp, None, bucket)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => Err(StepFailure::Failed(format!("stat: {e}"))),
            };
            if !matches!(moved, Err(StepFailure::Failed(_))) {
                out.moved += 1;
                let above = path.ancestors().skip(1);
                dirs.extend(
                    above
                        .take_while(|dir| *dir != self.base && dir.starts_with(&self.base))
                        .map(Path::to_path_buf),
                );
            }
            if let Err(StepFailure::Failed(e) | StepFailure::Unknown(e)) = moved {
                out.failed = Some((path, e));
                break;
            }
        }
        if out.moved > 0 {
            out.trash = vec![self.root.join(TRASH_DIR).join(bucket)];
            info!(
                target: "torrentd::http",
                infohash = %self.infohash,
                moved = out.moved,
                path = %self.base.display(),
                "moved a removed download's files to the trash",
            );
        }
        if self.base == self.root.join(self.infohash.to_hex()) {
            dirs.insert(self.base.clone());
        }
        let mut dirs: Vec<PathBuf> = dirs.into_iter().collect();
        // The deepest first.
        dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
        for dir in dirs {
            match std::fs::remove_dir(&dir) {
                Ok(()) => {}
                // Something else is in it, or it was never made.
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::DirectoryNotEmpty | std::io::ErrorKind::NotFound
                    ) => {}
                Err(e) => warn!(
                    target: "torrentd::http",
                    infohash = %self.infohash,
                    path = %dir.display(),
                    error.cause = %e,
                    "could not remove an empty directory a removed download left",
                ),
            }
        }
        out
    }
}
