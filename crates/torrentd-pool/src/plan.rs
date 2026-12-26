//! Building mutation plans.
//!
//! torrentd has write authority over its managed roots, which means a mistake
//! here destroys data. Every rule below exists to make that survivable:
//!
//! * **Plan, then apply.** Computing the steps touches nothing. The operator
//!   sees the exact diff before anything moves.
//! * **Refuse on overlap.** A file two torrents claim cannot be moved or
//!   deleted for one of them without silently breaking the other.
//! * **Refuse on drift.** If the payload changed since the scan, the plan was
//!   computed against a world that no longer exists.
//! * **Never overwrite.** A step whose destination already exists is refused,
//!   not resolved.
//! * **Orphans must be provably unclaimed.** Deletion only ever targets files
//!   with no claim from any torrent in the library, and only inside the
//!   subtree the operator named. Not where a torrent the matcher could not
//!   fully place expects its files, never a file the size of one it is
//!   still missing, and nowhere near any copy of a torrent whose payload is
//!   on disk complete more than once. A deleted file goes to [`TRASH_DIR`],
//!   not away.
//! * **Never touch a download in progress.** Its torrent is not moved, nor
//!   any torrent one of whose files it is writing, and such a file is not
//!   deleted ([`crate::downloads`]).
//! * **Every path stays inside its managed root.** Destinations arrive from
//!   the API as root-relative strings, so a `..` component in one would have
//!   the daemon write payload wherever the caller pointed it.

use std::collections::HashSet;
use std::path::Path;
use std::path::PathBuf;

use serde::Deserialize;
use serde::Serialize;
use tracing::warn;

use crate::downloads::InProgress;
use crate::model::ops;
use crate::model::AdoptionState;
use crate::model::PlanStep;
use crate::model::PoolError;
use crate::store::join_rel;
use crate::store::PoolStore;

/// What the operator asked for. Persisted with the plan so a resumed apply can
/// re-validate against the world as it is then, not as it was.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanSpec {
    /// Move one torrent's payload to a new directory under a managed root.
    Relocate {
        infohash: String,
        dest_root_id: i64,
        /// Destination directory, relative to the root.
        dest_rel: String,
    },
    /// Delete every file under a subtree that no torrent claims.
    DeleteOrphans { root_id: i64, prefix: String },
}

impl PlanSpec {
    pub fn kind(&self) -> &'static str {
        match self {
            PlanSpec::Relocate { .. } => "relocate",
            PlanSpec::DeleteOrphans { .. } => "delete_orphans",
        }
    }
}

/// A refusal, with the reason the operator needs to act on it.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refused(pub String);

pub type BuildResult = Result<Vec<PlanStep>, Refused>;

/// Compute the steps for `spec` without touching anything: [`prepare`] and
/// then [`Prepared::finish`], both against `store`, with no download in
/// progress.
///
/// This runs the disk checks with `store` borrowed. A caller that borrows it
/// under a lock calls the two halves itself, and finishes with an
/// [`IndexReads`] that takes a lock only for each read.
pub fn build(
    store: &PoolStore,
    spec: &PlanSpec,
    root_path_of: impl Fn(i64) -> Option<PathBuf>,
) -> Result<BuildResult, PoolError> {
    let downloads = InProgress::none();
    match prepare(store, spec, &downloads, root_path_of)? {
        Ok(prepared) => prepared.finish(store, &downloads),
        Err(refused) => Ok(Err(refused)),
    }
}

/// Every check [`build`] makes of the index that decides which steps are
/// candidates, with the disk checks still to run.
///
/// [`Prepared::finish`] runs the disk checks, and makes the index reads they
/// need through whatever [`IndexReads`] it is handed: the daemon answers
/// each read on its reader, so the disk checks hold neither the writer lock
/// nor the reader's. Two disk checks grow with the files involved: a
/// relocate's walk of its source directory, and a delete's stat of every
/// orphan under its prefix to tell a claimed file's hard link from a
/// stranger. Holding the writer lock across either would stall every scan
/// and every other plan, and holding the reader's every request that reads
/// the index, for as long as it takes.
///
/// `downloads` are those in progress; the same are handed to `finish`.
#[tracing::instrument(name = "pool.plan_prepare", level = "info", skip_all, fields(kind = spec.kind()), err(level = "info"))]
pub fn prepare(
    store: &PoolStore,
    spec: &PlanSpec,
    downloads: &InProgress,
    root_path_of: impl Fn(i64) -> Option<PathBuf>,
) -> Result<Result<Prepared, Refused>, PoolError> {
    if let Some(why) = downloads.unknown() {
        return Ok(Err(Refused(format!(
            "the files of a download in progress could not all be read, so what it is writing \
             is unknown: {why}"
        ))));
    }
    Ok(match spec {
        PlanSpec::Relocate {
            infohash,
            dest_root_id,
            dest_rel,
        } => build_relocate(
            store,
            infohash,
            *dest_root_id,
            dest_rel,
            downloads,
            root_path_of,
        )?,
        PlanSpec::DeleteOrphans { root_id, prefix } => {
            build_delete_orphans(store, *root_id, prefix, root_path_of)?.map(|orphans| Prepared {
                steps: Vec::new(),
                walk: None,
                orphans: Some(orphans),
            })
        }
    })
}

/// A plan whose index checks passed, from [`prepare`].
#[derive(Debug)]
pub struct Prepared {
    steps: Vec<PlanStep>,
    /// A relocate's source directory, its root-relative path, and what the
    /// index lists there as this torrent's, as of [`prepare`].
    walk: Option<(PathBuf, String, Listed)>,
    /// A delete's candidates, as of [`prepare`]; their steps are built by
    /// [`Prepared::finish`].
    orphans: Option<Orphans>,
}

/// A delete plan's root and every unclaimed file under its prefix.
#[derive(Debug)]
struct Orphans {
    root: PathBuf,
    files: Vec<Orphan>,
}

/// An unclaimed file a delete plan may take: its root-relative path, its
/// indexed `(dev, ino)`, and whether its size is one a torrent in the
/// library has not found.
#[derive(Debug)]
struct Orphan {
    rel: String,
    indexed: (u64, u64),
    wanted_size: bool,
}

/// The index reads [`Prepared::finish`] makes, each one on its own.
///
/// `finish` interleaves these with disk checks. A [`PoolStore`] answers them
/// directly; the daemon answers each one on its reader, taking the reader's
/// lock for that read alone, so the disk checks between them hold no lock
/// and stall nothing else that reads the index.
pub trait IndexReads {
    /// [`PoolStore::claimed_identities`].
    fn claimed_identities(&self) -> Result<HashSet<(u64, u64)>, PoolError>;
    /// [`PoolStore::claimed_files_with_identity`].
    fn claimed_files_with_identity(
        &self,
        dev: u64,
        ino: u64,
    ) -> Result<Vec<(PathBuf, String)>, PoolError>;
}

impl IndexReads for PoolStore {
    fn claimed_identities(&self) -> Result<HashSet<(u64, u64)>, PoolError> {
        PoolStore::claimed_identities(self)
    }

    fn claimed_files_with_identity(
        &self,
        dev: u64,
        ino: u64,
    ) -> Result<Vec<(PathBuf, String)>, PoolError> {
        PoolStore::claimed_files_with_identity(self, dev, ino)
    }
}

impl Prepared {
    /// Run the disk checks [`prepare`] left, and the index reads they need
    /// through `index`, and return the plan's steps or the refusal.
    ///
    /// `index` need not read the connection [`prepare`] read, and need not
    /// hold the writer lock: the daemon reads on its reader, one read at a
    /// time, which sees the index as of [`prepare`] or later. What a delete
    /// plan reads here only leaves out a claimed file's twin, which the
    /// delete step would refuse, and that step checks every file again
    /// before it trashes it.
    #[tracing::instrument(
        name = "pool.plan_finish",
        level = "info",
        skip_all,
        err(level = "info")
    )]
    pub fn finish(
        self,
        index: &impl IndexReads,
        downloads: &InProgress,
    ) -> Result<BuildResult, PoolError> {
        // The index is a snapshot and the move is of the directory itself,
        // so the index checks see only what the last scan listed. The disk
        // is asked too.
        if let Some((src_dir, src_base, listed)) = &self.walk {
            if let Some(entry) = unlisted_entry(src_dir, src_base, listed) {
                return Ok(Err(Refused(format!(
                    "{src_base} holds {entry}; moving the directory would take it too"
                ))));
            }
        }
        if let Some(orphans) = self.orphans {
            return finish_delete_orphans(index, orphans, downloads);
        }
        Ok(Ok(self.steps))
    }
}

fn build_relocate(
    store: &PoolStore,
    infohash: &str,
    dest_root_id: i64,
    dest_rel: &str,
    downloads: &InProgress,
    root_path_of: impl Fn(i64) -> Option<PathBuf>,
) -> Result<Result<Prepared, Refused>, PoolError> {
    let Some(torrent) = store.torrent(infohash)? else {
        return Ok(Err(Refused("torrent is not in the library".into())));
    };
    let at = crate::adopt::save_path_of(store, infohash, &root_path_of)?;
    if let Some(why) = move_refusal(store, infohash, at.as_deref(), downloads)? {
        return Ok(Err(Refused(why)));
    }
    let state = store.adoption_state(infohash)?;
    match state {
        Some(AdoptionState::Adopted) | Some(AdoptionState::Matched) => {}
        Some(AdoptionState::Overlap) | Some(AdoptionState::Shared) => {
            return Ok(Err(Refused(
                "another torrent claims the same files; moving them would break it".into(),
            )))
        }
        Some(AdoptionState::Drifted) => {
            return Ok(Err(Refused(
                "payload changed since the last scan; rescan and verify before moving".into(),
            )))
        }
        other => {
            return Ok(Err(Refused(format!(
                "torrent is {}, not relocatable",
                other.map(|s| s.as_str()).unwrap_or("unknown"),
            ))))
        }
    }

    // A held adopted torrent keeps `adopted` across a rescan that finds its
    // payload partial or gone, which would read `partial` or `missing` had
    // nothing held it. A move of a payload that is not all there is refused
    // the same way for both.
    if state == Some(AdoptionState::Adopted) && has_unplaced_files(store, infohash)? {
        return Ok(Err(Refused(
            "its payload is not all present as of the last rescan; rescan once it is back \
             before moving it"
                .into(),
        )));
    }

    // An adopted torrent keeps `adopted` across a rescan that finds another
    // torrent over its files, so the state alone does not rule sharing out.
    if store.shares_claims(infohash)? {
        return Ok(Err(Refused(
            "another torrent claims the same files; moving them would break it".into(),
        )));
    }

    let Some((src_root_id, src_base)) = store.adoption_base(infohash)? else {
        return Ok(Err(Refused("no source location recorded".into())));
    };
    let (Some(src_root), Some(dest_root)) = (root_path_of(src_root_id), root_path_of(dest_root_id))
    else {
        return Ok(Err(Refused(
            "source or destination root is not configured".into(),
        )));
    };

    // The matcher admits the root itself as a placement candidate, so a torrent
    // whose files sit directly under a root records an empty base. A relocate
    // from there would rename the managed root — every torrent in it, plus
    // everything that is not a torrent at all.
    if src_base.trim_matches('/').is_empty() {
        return Ok(Err(Refused(
            "this torrent is matched at the root itself, so there is no directory to move \
             that is not the whole root; move it into a subdirectory first"
                .into(),
        )));
    }

    // A move step is a directory rename, so anything else living under that
    // directory travels with it without ever appearing in the plan. Refuse
    // unless the directory holds this torrent's payload and nothing else.
    let foreign = store.foreign_files_under(src_root_id, &src_base, infohash, 3)?;
    if !foreign.is_empty() {
        return Ok(Err(Refused(format!(
            "{} is not exclusively this torrent's payload — it also holds {}{}; \
             moving it would take those too",
            src_base,
            foreign.join(", "),
            if foreign.len() == 3 { " and more" } else { "" },
        ))));
    }

    let dest_rel = dest_rel.trim_matches('/');
    // `src_base` is the matcher's own record so it is already root-relative;
    // `dest_rel` is caller-supplied and is the one that must be checked.
    let src_dir = match resolve_under(&src_root, &src_base) {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    let dest_dir = match resolve_under(&dest_root, dest_rel) {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    if src_dir == dest_dir {
        return Ok(Err(Refused("destination is the current location".into())));
    }

    if let Some(rel) = existing_destination_file(store, infohash, &dest_dir)? {
        return Ok(Err(Refused(format!("destination already contains {rel}"))));
    }

    // One step. libtorrent moves the payload itself so the session's storage
    // state cannot diverge from what is on disk; doing it behind libtorrent's
    // back is how a seeding torrent starts serving from a path that no longer
    // exists.
    // ignore-result: a row, not a result; this plan needs only its presence.
    let _ = torrent;
    let listed = listed_under(store, infohash, src_root_id, &src_base)?;
    Ok(Ok(Prepared {
        steps: vec![PlanStep {
            op: ops::MOVE_TORRENT.to_string(),
            src: src_dir.to_string_lossy().into_owned(),
            dst: Some(dest_dir.to_string_lossy().into_owned()),
        }],
        walk: Some((src_dir, src_base, listed)),
        orphans: None,
    }))
}

/// Why `downloads` keep the payload of `infohash`, which is under `dir`, from
/// being moved, if they do. The planner asks when the plan is built, and the
/// executor again just before the move.
pub fn move_refusal(
    store: &PoolStore,
    infohash: &str,
    dir: Option<&Path>,
    downloads: &InProgress,
) -> Result<Option<String>, PoolError> {
    if downloads.contains(infohash) {
        return Ok(Some(
            "torrent is still downloading; it cannot be moved until it completes".to_owned(),
        ));
    }
    let Some(dir) = dir else {
        return Ok(None);
    };
    let written = crate::adopt::file_being_written(store, infohash, dir, downloads)?;
    Ok(written.map(|(rel, writer)| {
        format!(
            "{rel} is the same file on disk as one download {writer}, still in progress, is \
             writing; wait for it to complete, then rescan"
        )
    }))
}

/// The first of `infohash`'s files, its part file included, that already has
/// an entry under `dest_dir`, as its torrent-relative path.
///
/// A relocate refuses on one rather than merging: an existing destination
/// file is either a different copy of this payload or someone else's data,
/// and both are reasons to stop and let a person look. The planner asks when
/// the plan is built and the executor asks again just before the move, since
/// a file can land there in between and libtorrent's `dont_replace` skips it
/// silently, leaving the payload split between the two places.
///
/// Any directory entry counts, a dangling symlink included: a move onto one
/// replaces it, which is still an overwrite. So does a path that cannot be
/// examined for any reason but its absence, since nothing then shows the way
/// is clear.
pub fn existing_destination_file(
    store: &PoolStore,
    infohash: &str,
    dest_dir: &Path,
) -> Result<Option<String>, PoolError> {
    let files = store.torrent_files(infohash)?.into_iter();
    let payload = files.filter(|f| f.is_on_disk()).map(|f| f.rel_path);
    for rel in payload.chain(store.part_file_names(infohash)?) {
        match dest_dir.join(&rel).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Ok(Some(rel)),
        }
    }
    Ok(None)
}

fn build_delete_orphans(
    store: &PoolStore,
    root_id: i64,
    prefix: &str,
    root_path_of: impl Fn(i64) -> Option<PathBuf>,
) -> Result<Result<Orphans, Refused>, PoolError> {
    let Some(root) = root_path_of(root_id) else {
        return Ok(Err(Refused("root is not configured".into())));
    };
    let prefix = prefix.trim_matches('/');

    // "Unclaimed" means no torrent placed it — which is not the same as no
    // torrent wants it. A torrent the matcher could not fully place has files
    // it is looking for and did not find, and those may be sitting right here
    // under another name or base. Two guards, because neither alone is
    // enough:
    //
    // * a delete under (or over) the base of a torrent that is not fully
    //   placed is refused outright — its missing files would be expected
    //   exactly there;
    // * anywhere else, an unclaimed file whose size equals one the library is
    //   still missing is left alone, since a size match is how the matcher
    //   itself recognises a file that moved.
    let unresolved = unresolved_payload(store, root_id, &root)?;
    if let Some((ih, base)) = unresolved
        .areas
        .iter()
        .find(|(_, area)| prefixes_overlap(prefix, area))
    {
        return Ok(Err(Refused(format!(
            "torrent {ih} is not fully present and expects its payload under {:?}; files it \
             failed to find may be among these. Rescan, or remove it from the library, before \
             deleting here",
            if base.is_empty() { "/" } else { base.as_str() },
        ))));
    }
    if let Some((ih, area)) = unresolved
        .copies
        .iter()
        .find(|(_, area)| prefixes_overlap(prefix, area))
    {
        return Ok(Err(Refused(copies_refusal(ih, area))));
    }

    let mut files = Vec::new();
    for (rel, size, indexed) in store.orphan_files_sized(root_id, prefix)? {
        // `.torrentd-trash` is where deleted files go; it is never indexed,
        // but an index from before that rule may still list it.
        if rel == TRASH_DIR || rel.starts_with(&format!("{TRASH_DIR}/")) {
            continue;
        }
        files.push(Orphan {
            rel,
            indexed,
            wanted_size: unresolved.sizes.contains(&size),
        });
    }
    Ok(Ok(Orphans { root, files }))
}

/// The delete plan's steps for `orphans`, from [`Prepared::finish`]: the
/// part of the planning that stats each orphan, so it runs off the writer
/// lock.
fn finish_delete_orphans(
    index: &impl IndexReads,
    Orphans { root, files }: Orphans,
    downloads: &InProgress,
) -> Result<BuildResult, PoolError> {
    // A file unclaimed by path can still be a claimed file reached another
    // way: a hard link, or the claimed file seen through a second root that
    // aliases the first. The executor refuses those steps, and a refused step
    // stops the plan, so they are left out here rather than emitted to fail.
    let claimed = index.claimed_identities()?;
    let mut held_back = 0usize;
    let mut aliased = 0usize;
    let mut written = 0usize;
    let mut orphans: Vec<String> = Vec::new();
    for Orphan {
        rel,
        indexed,
        wanted_size,
    } in files
    {
        // A download in progress may be in no library, so its files are no
        // torrent's claim.
        if downloads.writer_at(&root.join(&rel)).is_some() {
            written += 1;
            continue;
        }
        if is_claimed_twin(index, &claimed, &root, &rel, indexed)? {
            aliased += 1;
            continue;
        }
        if wanted_size {
            held_back += 1;
            continue;
        }
        orphans.push(rel);
    }
    if orphans.is_empty() {
        return Ok(Err(Refused(if held_back + aliased + written > 0 {
            format!(
                "no unclaimed file under that path is provably unwanted: {held_back} have the \
                 size of a file a torrent in the library has not found, {aliased} are the same \
                 file (device and inode) as one a torrent claims, and {written} the same as one \
                 a download in progress is writing"
            )
        } else {
            "no unclaimed files under that path".into()
        })));
    }

    // These come from the index, so they are root-relative by construction —
    // but a step is a path the executor will act on, and every one of those is
    // resolved the same way.
    let mut steps = Vec::with_capacity(orphans.len());
    for rel in orphans {
        match resolve_under(&root, &rel) {
            Ok(p) => steps.push(PlanStep {
                op: ops::DELETE_FILE.to_string(),
                src: p.to_string_lossy().into_owned(),
                dst: None,
            }),
            Err(e) => return Ok(Err(e)),
        }
    }
    Ok(Ok(steps))
}

/// Whether the orphan at `rel` under `root`, indexed as `indexed`, is a
/// claimed file reached by another path: a hard link, or the claimed file
/// through an aliased root.
///
/// `claimed` is every claimed file's indexed identity. An indexed identity
/// can be older than the disk (a rescan carries a row it could not re-read
/// forward, and a reboot renumbers devices and inodes), on either side: the
/// orphan's own row can be stale, and so can a claimed file's. So, as the
/// delete step decides it, the orphan is stat'd, and every claimed file
/// whose indexed identity is the orphan's live or indexed one is only a
/// candidate. Each candidate is stat'd, and the orphan is a twin only if
/// one's live identity is the orphan's live identity: a stale claimed row
/// that merely collides keeps the orphan in the plan, and a hard link whose
/// own row is stale is still found through the claimed file's current row.
/// One gone from its path is not the orphan. Where a candidate cannot be
/// stat'd for another reason than being gone, the two cannot be told apart
/// and the orphan is a twin: the delete step would refuse it, and a refused
/// step stops the plan. Where the orphan itself cannot be stat'd, it is a
/// twin when its indexed identity is a claimed one, for the same reason.
fn is_claimed_twin(
    index: &impl IndexReads,
    claimed: &HashSet<(u64, u64)>,
    root: &Path,
    rel: &str,
    indexed: (u64, u64),
) -> Result<bool, PoolError> {
    use std::os::unix::fs::MetadataExt;

    let gone = |e: &std::io::Error| {
        matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        )
    };
    let orphan = root.join(rel);
    let live = match orphan.symlink_metadata() {
        Ok(md) => (md.dev(), md.ino()),
        Err(e) => {
            let twin = claimed.contains(&indexed);
            if !gone(&e) {
                warn!(
                    path = %orphan.display(),
                    error.cause = %e,
                    kept_as_claimed = twin,
                    "cannot stat an orphan the delete plan considers; deciding whether it \
                     is a claimed file's twin from its indexed identity alone",
                );
            }
            return Ok(twin);
        }
    };
    let mut candidates = vec![live];
    if indexed != live {
        candidates.push(indexed);
    }
    candidates.retain(|id| claimed.contains(id));
    for (dev, ino) in candidates {
        for (claimed_root, claimed_rel) in index.claimed_files_with_identity(dev, ino)? {
            let candidate = claimed_root.join(&claimed_rel);
            match candidate.symlink_metadata() {
                Ok(md) if (md.dev(), md.ino()) == live => return Ok(true),
                Ok(_) => {}
                Err(e) if gone(&e) => {}
                Err(e) => {
                    warn!(
                        path = %candidate.display(),
                        orphan = %orphan.display(),
                        error.cause = %e,
                        "cannot stat a claimed file sharing an orphan's identity; keeping the \
                         orphan out of the delete plan, since the two cannot be told apart",
                    );
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Where a delete plan puts the files it removes, relative to their root.
///
/// Deleting moves a file here instead of unlinking it, so a plan that was
/// wrong costs a `mv` back rather than the data. The scanner never indexes
/// it, so trashed files neither read as orphans again nor match a torrent;
/// emptying it is the operator's call.
pub const TRASH_DIR: &str = ".torrentd-trash";

/// The delete planner's two guards for unresolved payload, as of one read of
/// the index, for the executor to re-run against each file it is about to
/// trash.
///
/// The plan is a stored record and the index moves under it: a rescan
/// between building and applying can leave a torrent partial or missing
/// whose files the plan now holds. The confirm token changes with that
/// rescan, but an operator who re-reads it and applies gets the same steps,
/// so the guards have to hold at apply time, not only at plan time.
#[derive(Debug)]
pub struct DeleteGuard(Unresolved);

impl DeleteGuard {
    /// Read the guards for `root_id`, whose path is `root`.
    pub fn load(store: &PoolStore, root_id: i64, root: &Path) -> Result<Self, PoolError> {
        unresolved_payload(store, root_id, root).map(Self)
    }

    /// Why the file at `rel` (root-relative), `size` bytes, must not be
    /// deleted, or `None` when neither guard holds it.
    pub fn refusal(&self, rel: &str, size: u64) -> Option<String> {
        if let Some((ih, area)) = self
            .0
            .areas
            .iter()
            .find(|(_, area)| prefixes_overlap(rel, area))
        {
            return Some(format!(
                "torrent {ih} is not fully present and expects its payload under {:?}, where \
                 this file is; rescan, or remove it from the library, and rebuild the plan",
                if area.is_empty() { "/" } else { area.as_str() },
            ));
        }
        if let Some((ih, area)) = self
            .0
            .copies
            .iter()
            .find(|(_, area)| prefixes_overlap(rel, area))
        {
            return Some(format!("{}; rebuild the plan", copies_refusal(ih, area)));
        }
        if self.0.sizes.contains(&size) {
            return Some(
                "it has the size of a file a torrent in the library has not found, so it is \
                 not provably unwanted; rebuild the plan"
                    .to_owned(),
            );
        }
        None
    }
}

/// What the library is still looking for and has not found, and the copies
/// of complete payload it cannot tell apart.
#[derive(Debug, Default)]
struct Unresolved {
    /// The size of every file a torrent expects and the matcher did not place.
    sizes: HashSet<u64>,
    /// `(infohash, root-relative path)` for the content root — the torrent's
    /// directory, or its single file — of every torrent with an unplaced file
    /// in this root: where those files are expected to be.
    areas: Vec<(String, String)>,
    /// `(infohash, root-relative path)` for the content root of every
    /// complete copy, in this root, of a torrent the index holds more than
    /// one complete copy of. Which copy a session serves is not in the index,
    /// and the matcher claims only one, so the others read as orphans: none
    /// of them is provably unwanted.
    copies: Vec<(String, String)>,
}

/// Why nothing under `area`, one of several complete copies of `ih`, is
/// deleted.
fn copies_refusal(ih: &str, area: &str) -> String {
    format!(
        "torrent {ih} has more than one complete copy under the managed roots, one of them under \
         {:?}, and which one is being seeded is not provable from the index; remove the copy you \
         do not want by hand and rescan before deleting here",
        if area.is_empty() { "/" } else { area },
    )
}

/// Whether the last rescan left any of `infohash`'s on-disk files unclaimed.
///
/// The adoption state alone does not say: a held `adopted` torrent keeps
/// `adopted` across a rescan that finds its payload partial or gone, and then
/// claims only what resolved, or nothing. A rescan rebuilds the claim table
/// from one placement per torrent, one claim per file it found, so fewer
/// claims than on-disk files is exactly a file it did not find.
pub fn has_unplaced_files(store: &PoolStore, infohash: &str) -> Result<bool, PoolError> {
    let on_disk = store
        .torrent_files(infohash)?
        .iter()
        .filter(|f| f.is_on_disk())
        .count();
    Ok(store.claims_of(infohash)?.len() < on_disk)
}

/// Collect [`Unresolved`] for `root_id`.
///
/// `partial`, `missing` and `overlap` torrents can have unplaced files. No
/// other state proves there are none, so [`has_unplaced_files`] tells them
/// apart: a session holds an `adopted` torrent through a rescan that finds
/// its payload partial or gone, and that one can become `drifted` in a drift
/// check, or `matched` when it is released, with files still unplaced. The
/// complete ones are where a second complete copy can be, and every copy of
/// each such torrent is collected.
fn unresolved_payload(
    store: &PoolStore,
    root_id: i64,
    root: &Path,
) -> Result<Unresolved, PoolError> {
    let mut out = Unresolved::default();
    for t in store.torrents()? {
        let state = store.adoption_state(&t.infohash)?;
        let incomplete = match state {
            None
            | Some(AdoptionState::Partial)
            | Some(AdoptionState::Missing)
            | Some(AdoptionState::Overlap) => true,
            Some(
                AdoptionState::Adopted
                | AdoptionState::Matched
                | AdoptionState::Shared
                | AdoptionState::Drifted,
            ) => has_unplaced_files(store, &t.infohash)?,
        };
        if !incomplete {
            // Complete: nothing unplaced, but possibly more than one copy.
            let files = store.torrent_files(&t.infohash)?;
            let copies = crate::matcher::complete_copies(store, &t, &files)?;
            if copies.len() > 1 {
                let tops = content_tops(&files);
                for (_, b) in copies.iter().filter(|(r, _)| *r == root_id) {
                    for top in &tops {
                        out.copies.push((t.infohash.clone(), join_rel(b, top)));
                    }
                }
            }
            continue;
        }
        let claimed: HashSet<(i64, String)> = store.claims_of(&t.infohash)?.into_iter().collect();
        // Where it is placed, or else where the previous client said it was.
        let base = match store.adoption_base(&t.infohash)? {
            Some(b) => Some(b),
            None => t.declared_save_path.as_deref().and_then(|sp| {
                Path::new(sp)
                    .strip_prefix(root)
                    .ok()
                    .map(|rel| (root_id, rel.to_string_lossy().trim_matches('/').to_owned()))
            }),
        };
        let mut tops: HashSet<String> = HashSet::new();
        for f in store.torrent_files(&t.infohash)? {
            if !f.is_on_disk() {
                continue;
            }
            let placed = base
                .as_ref()
                .is_some_and(|(r, b)| claimed.contains(&(*r, join_rel(b, &f.rel_path))));
            if placed {
                continue;
            }
            out.sizes.insert(f.size);
            if let Some(top) = f.rel_path.trim_matches('/').split('/').next() {
                tops.insert(top.to_owned());
            }
        }
        if let Some((r, b)) = &base {
            if *r == root_id {
                for top in tops {
                    out.areas.push((t.infohash.clone(), join_rel(b, &top)));
                }
            }
        }
    }
    Ok(out)
}

/// The first path component of every on-disk file in `files`: the torrent's
/// directory, or its single file.
fn content_tops(files: &[crate::model::TorrentFileRow]) -> HashSet<String> {
    files
        .iter()
        .filter(|f| f.is_on_disk())
        .filter_map(|f| f.rel_path.trim_matches('/').split('/').next())
        .map(str::to_owned)
        .collect()
}

/// Whether deleting under `prefix` can touch anything under `area`, or the
/// other way round. Both are root-relative; an empty prefix is the whole root.
fn prefixes_overlap(prefix: &str, area: &str) -> bool {
    let (p, a) = (prefix.trim_matches('/'), area.trim_matches('/'));
    p.is_empty()
        || a.is_empty()
        || p == a
        || a.starts_with(&format!("{p}/"))
        || p.starts_with(&format!("{a}/"))
}

/// The root-relative paths a torrent's payload occupies under one root, as
/// [`listed_under`] reads them from the index.
#[derive(Clone, Debug, Default)]
pub struct Listed {
    /// The paths the torrent claims.
    pub claimed: HashSet<String>,
    /// The paths of the torrent's declared empty files under its base. The
    /// matcher claims no file without bytes, so these are the torrent's own
    /// as long as they are still empty.
    pub empty: HashSet<String>,
    /// The paths directly under its base at which libtorrent keeps the
    /// torrent's part file ([`PoolStore::part_file_names`]).
    pub parts: HashSet<String>,
}

/// What `infohash` occupies under root `root_id`, whose payload is based at
/// the root-relative `base`.
pub fn listed_under(
    store: &PoolStore,
    infohash: &str,
    root_id: i64,
    base: &str,
) -> Result<Listed, PoolError> {
    let claimed = store
        .claims_of(infohash)?
        .into_iter()
        .filter(|(r, _)| *r == root_id)
        .map(|(_, rel)| rel)
        .collect();
    let empty = store
        .torrent_files(infohash)?
        .into_iter()
        .filter(|f| f.size == 0 && !f.pad_file)
        .map(|f| join_rel(base, &f.rel_path))
        .collect();
    let parts = store
        .part_file_names(infohash)?
        .into_iter()
        .map(|name| join_rel(base, &name))
        .collect();
    Ok(Listed {
        claimed,
        empty,
        parts,
    })
}

/// The first entry under `dir` (whose root-relative path is `base`) that a
/// relocate would carry without the plan showing it, described for a refusal;
/// `None` when every entry is a directory or one of `listed`'s.
///
/// A relocate renames the whole directory, and the index lists only what the
/// last scan saw. So the directory is walked with `symlink_metadata` and
/// every entry has to be accounted for: a regular file in `listed.claimed`,
/// an empty regular file in `listed.empty`, one in `listed.parts`, or a
/// directory whose own entries are. A symlink, a name that is not UTF-8, a FIFO, socket or device, a file
/// the scan never saw or this torrent does not claim, and a directory that
/// cannot be listed all refuse, since none of them can be shown to belong to
/// the payload being moved.
pub fn unlisted_entry(dir: &Path, base: &str, listed: &Listed) -> Option<String> {
    match std::fs::symlink_metadata(dir) {
        Ok(md) if md.file_type().is_dir() => {}
        Ok(_) => {
            return Some(format!(
                "{} itself, which is not a directory",
                dir.display()
            ))
        }
        Err(e) => return Some(format!("{}, which cannot be examined ({e})", dir.display())),
    }
    let mut pending = vec![(dir.to_path_buf(), base.trim_matches('/').to_owned())];
    while let Some((path, rel)) = pending.pop() {
        let unlistable =
            |e: std::io::Error| format!("{}, which cannot be listed ({e})", path.display());
        let entries = match std::fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(e) => return Some(unlistable(e)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => return Some(unlistable(e)),
            };
            let child = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Some(format!("{}, whose name is not UTF-8", child.display()));
            };
            let child_rel = join_rel(&rel, &name);
            let md = match std::fs::symlink_metadata(&child) {
                Ok(md) => md,
                Err(e) => return Some(format!("{child_rel}, which cannot be examined ({e})")),
            };
            let kind = md.file_type();
            if kind.is_dir() {
                pending.push((child, child_rel));
            } else if kind.is_symlink() {
                return Some(format!("{child_rel}, a symlink"));
            } else if !kind.is_file() {
                return Some(format!("{child_rel}, which is not a regular file"));
            } else if !listed.claimed.contains(&child_rel)
                && !listed.parts.contains(&child_rel)
                && !(md.len() == 0 && listed.empty.contains(&child_rel))
            {
                return Some(format!(
                    "{child_rel}, which the index does not list as this torrent's"
                ));
            }
        }
    }
    None
}

/// Resolve a root-relative path, refusing anything that escapes its root.
///
/// `dest_rel` comes straight from the API, and `Path::join` does not normalise:
/// `root.join("../../etc")` is a path that resolves outside `root` the moment
/// the filesystem sees it. Both executors would then act on it — `move_storage`
/// relocates the payload there, and `move_directory` creates the destination's
/// parents anywhere on the disk — so containment is enforced here, at the only
/// point where a caller-supplied path becomes a plan step.
///
/// The lexical pass rejects traversal (`..`, absolute components). It is not
/// sufficient on its own: `Path::starts_with` compares components, so
/// `root/tv/x` is lexically inside `root` even when `root/tv` is a symlink to
/// another volume — and media pools routinely symlink into other volumes.
/// [`contains`] therefore follows the links that actually exist, and the
/// executor re-runs the same check before acting.
fn resolve_under(root: &Path, rel: &str) -> Result<PathBuf, Refused> {
    let rel = rel.trim_matches('/');
    if rel.is_empty() {
        return Ok(root.to_path_buf());
    }
    // A leading `/` was trimmed above, so an absolute-looking `dest_rel` is
    // read as root-relative rather than refused. That is the pre-existing
    // behaviour and it is contained; only traversal has to be rejected.
    for c in Path::new(rel).components() {
        match c {
            std::path::Component::Normal(_) | std::path::Component::CurDir => {}
            _ => {
                return Err(Refused(format!(
                    "{rel:?} would resolve outside the managed root",
                )))
            }
        }
    }
    let joined = root.join(rel);
    if !contains(root, &joined) {
        return Err(Refused(format!(
            "{rel:?} resolves outside the managed root once symlinks are followed",
        )));
    }
    Ok(joined)
}

/// Whether `candidate` really lies inside `root`, following symlinks.
///
/// A plan destination usually does not exist yet, so the deepest ancestor that
/// *does* exist is canonicalized and the remaining components are appended
/// lexically. That is the most that can be established without creating
/// anything, and it closes the case the purely lexical check misses: a
/// symlinked directory inside the root pointing somewhere else entirely.
///
/// When the root itself does not exist there is no symlink to follow, so the
/// lexical comparison is the whole answer and is used as-is. That keeps a root
/// on a filesystem that is not mounted yet from being reported as an escape —
/// a confusing verdict for an unrelated problem. The case this exists to catch
/// is a symlink *inside* a root, and there the root necessarily exists.
///
/// A candidate carrying any component other than a plain name — `..`, or a
/// leading `.` — is refused outright, before anything is resolved. The
/// non-existent tail is re-appended *lexically*, so a `..` in it is never
/// resolved by the filesystem: `root/nx/../../../etc`, with `nx` absent,
/// canonicalized `root` and re-appended `nx/../../../etc`, which
/// `starts_with` then read as inside the root. Every caller hands this an
/// absolute path built from a root and a relative name, so a traversal
/// component there is never legitimate.
pub fn contains(root: &Path, candidate: &Path) -> bool {
    use std::path::Component;
    if !candidate.components().all(|c| {
        matches!(
            c,
            Component::Normal(_) | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return false;
    }
    let Ok(root_real) = root.canonicalize() else {
        return candidate.starts_with(root);
    };
    // The destination usually does not exist yet: canonicalize the deepest
    // ancestor that does, then re-append the rest lexically.
    let mut existing = candidate;
    let mut trailing = PathBuf::new();
    loop {
        // `symlink_metadata`, not `exists()`. `exists()` follows links and
        // reports `false` for a *dangling* one, so the walk would step past
        // `root/link` and canonicalize `root` instead — concluding that
        // `root/link/x` is contained when the link points anywhere at all.
        // A broken symlink is exactly the escape this function exists to
        // catch, so the ancestor walk has to stop at the link itself.
        if existing.symlink_metadata().is_ok() {
            break;
        }
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
            return candidate.starts_with(root);
        };
        trailing = Path::new(name).join(&trailing);
        existing = parent;
    }
    let Ok(mut real) = existing.canonicalize() else {
        return candidate.starts_with(root);
    };
    real.push(&trailing);
    real.starts_with(&root_real)
}

/// A stable token the caller must echo back to apply a destructive plan.
///
/// Derived from the plan's own contents, so it changes if the plan changes.
/// The point is not secrecy — it is that deleting data takes a second,
/// deliberate call carrying something only the dry-run could have produced.
///
/// `generation` is the index generation ([`PoolStore::index_generation`]) the
/// caller saw the plan at. A rescan moves it, so a token read before the
/// index was rebuilt no longer applies: the operator re-reads the plan against
/// the index as it is now, rather than confirming a list of "unclaimed" files
/// that a newer scan may since have placed.
pub fn confirm_token(plan_id: i64, generation: i64, steps: &[crate::model::PlanStepRow]) -> String {
    let mut acc: u64 = 1469598103934665603; // FNV-1a offset basis
    confirm_preimage(plan_id, generation, steps, &mut |b| {
        for byte in b {
            acc ^= u64::from(*byte);
            acc = acc.wrapping_mul(1099511628211);
        }
    });
    format!("{acc:016x}")
}

/// Feeds `emit` the bytes [`confirm_token`] hashes: one encoding per plan, and
/// a different one for any plan that differs. Streamed rather than collected,
/// so a plan of millions of steps costs no buffer the size of its paths.
///
/// Every variable-length field is prefixed with its length, and `dst` with a
/// tag telling `None` from `Some("")`. Concatenating the fields bare made
/// `("ab", "c")` and `("a", "bc")` the same plan, and so the same token.
fn confirm_preimage(
    plan_id: i64,
    generation: i64,
    steps: &[crate::model::PlanStepRow],
    emit: &mut dyn FnMut(&[u8]),
) {
    fn field(emit: &mut dyn FnMut(&[u8]), s: &str) {
        emit(&(s.len() as u64).to_le_bytes());
        emit(s.as_bytes());
    }
    emit(&plan_id.to_le_bytes());
    emit(&generation.to_le_bytes());
    emit(&(steps.len() as u64).to_le_bytes());
    for s in steps {
        field(emit, &s.op);
        field(emit, &s.src);
        match &s.dst {
            None => emit(&[0]),
            Some(d) => {
                emit(&[1]);
                field(emit, d);
            }
        }
    }
}

/// Whether a plan kind destroys data and therefore needs the confirm token.
pub fn is_destructive(kind: &str) -> bool {
    kind == "delete_orphans"
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::path::PathBuf;

    use super::resolve_under;

    fn root() -> PathBuf {
        PathBuf::from("/data/pool")
    }

    #[test]
    fn a_plain_relative_path_resolves_under_the_root() {
        assert_eq!(
            resolve_under(&root(), "shows/S01").unwrap(),
            Path::new("/data/pool/shows/S01"),
        );
        assert_eq!(resolve_under(&root(), "").unwrap(), root());
        assert_eq!(
            resolve_under(&root(), "/leading/").unwrap(),
            Path::new("/data/pool/leading")
        );
    }

    /// The one that matters: `dest_rel` arrives from the API, and `Path::join`
    /// does not normalise, so without this the daemon would relocate payload
    /// to wherever the caller pointed it.
    #[test]
    fn a_parent_traversal_is_refused() {
        for bad in [
            "../escape",
            "../../../var/tmp/evil",
            "shows/../../escape",
            "./../escape",
        ] {
            assert!(
                resolve_under(&root(), bad).is_err(),
                "{bad:?} should have been refused",
            );
        }
    }

    /// The invariant the whole function exists for, stated directly: whatever
    /// comes back is inside the root, or nothing comes back at all.
    ///
    /// `starts_with` alone cannot express that — it is lexical, so
    /// `/data/pool/../escape` satisfies it. The absence of a `ParentDir`
    /// component is what makes the prefix meaningful, so both are asserted.
    /// Each input states whether it is accepted, so a resolver that refused
    /// everything, or accepted a traversal, fails here rather than passing
    /// vacuously.
    #[test]
    fn anything_accepted_is_inside_the_root() {
        for (input, accepted) in [
            ("", true),
            ("shows/S01", true),
            ("/etc/cron.d", true),
            ("./here", true),
            ("..hidden", true),
            ("../escape", false),
            ("a/../../../b", false),
            ("/../../etc", false),
        ] {
            match resolve_under(&root(), input) {
                Ok(p) => {
                    assert!(accepted, "{input:?} was accepted as {p:?}");
                    assert!(
                        p.starts_with(root()),
                        "{input:?} resolved to {p:?}, outside the root",
                    );
                    assert!(
                        !p.components().any(|c| c == std::path::Component::ParentDir),
                        "{input:?} resolved to {p:?}, which walks back out",
                    );
                }
                Err(e) => assert!(!accepted, "{input:?} was refused: {e:?}"),
            }
        }
    }

    /// An absolute-looking destination is read as root-relative, not refused —
    /// it is contained, which is what matters.
    #[test]
    fn an_absolute_looking_destination_is_taken_as_root_relative() {
        assert_eq!(
            resolve_under(&root(), "/etc/cron.d").unwrap(),
            Path::new("/data/pool/etc/cron.d"),
        );
    }

    /// The escape the lexical re-append allowed: a non-existent directory
    /// followed by enough `..` to walk out of the root. Nothing past `nx`
    /// exists, so the tail was appended without being resolved.
    #[test]
    fn contains_refuses_a_traversal_through_a_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("torrents");
        std::fs::create_dir(&root).unwrap();

        for bad in [
            root.join("nx/../../../etc"),
            root.join("nx/../.."),
            root.join(".."),
            root.join("a/b/../../../outside"),
            PathBuf::from("./relative"),
        ] {
            assert!(!super::contains(&root, &bad), "{bad:?} should be refused");
        }
        // A missing root takes the lexical branch, which is refused the same way.
        let gone = dir.path().join("not-mounted");
        assert!(!super::contains(&gone, &gone.join("nx/../../etc")));

        assert!(super::contains(&root, &root.join("nx/deeper")));
        assert!(super::contains(&root, &root.join("..hidden/x")));
    }

    fn step(op: &str, src: &str, dst: Option<&str>) -> crate::model::PlanStepRow {
        crate::model::PlanStepRow {
            seq: 0,
            op: op.into(),
            src: src.into(),
            dst: dst.map(Into::into),
            status: "pending".into(),
            error: None,
        }
    }

    /// A destination file that cannot be examined, here for want of search
    /// permission on its directory, is reported as in the way: nothing shows
    /// the way is clear.
    #[test]
    fn a_destination_that_cannot_be_examined_is_in_the_way() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("dest");
        std::fs::create_dir_all(dest.join("T")).unwrap();
        let mut store = crate::PoolStore::open_in_memory().unwrap();
        store
            .upsert_torrent(
                &crate::model::PoolTorrent {
                    infohash: "aa".into(),
                    infohash_v1: Some("aa".into()),
                    infohash_v2: None,
                    name: "T".into(),
                    total_size: 64,
                    num_files: 1,
                    source_path: PathBuf::from("/library/aa.torrent"),
                    fastresume_path: None,
                    declared_save_path: None,
                    category: None,
                    tags: vec![],
                    profile: None,
                },
                0,
            )
            .unwrap();
        store
            .replace_torrent_files(
                "aa",
                &[crate::model::TorrentFileRow {
                    infohash: "aa".into(),
                    idx: 0,
                    rel_path: "T/a.bin".into(),
                    size: 64,
                    pieces_root: None,
                    pad_file: false,
                }],
            )
            .unwrap();
        assert_eq!(
            super::existing_destination_file(&store, "aa", &dest).unwrap(),
            None
        );
        crate::scan::with_unlistable(&dest.join("T"), || {
            assert_eq!(
                super::existing_destination_file(&store, "aa", &dest).unwrap(),
                Some("T/a.bin".to_string())
            );
        });
    }

    /// Plans that differ only in where one field ends and the next begins, or
    /// in a `dst` that is absent rather than empty, are different plans and
    /// get different tokens. Each pair here hashed the same bytes before the
    /// fields were length-prefixed.
    #[test]
    fn a_token_tells_apart_plans_that_concatenate_alike() {
        use super::confirm_token;
        let pairs = [
            (
                vec![step("move", "ab", Some("c"))],
                vec![step("move", "a", Some("bc"))],
            ),
            (
                vec![step("delete_file", "x", None)],
                vec![step("delete_file", "x", Some(""))],
            ),
            (
                vec![
                    step("delete_file", "a", None),
                    step("delete_file", "b", None),
                ],
                vec![
                    step("delete_file", "a", Some("delete_file")),
                    step("b", "", None),
                ],
            ),
        ];
        for (a, b) in pairs {
            assert_ne!(
                confirm_token(1, 1, &a),
                confirm_token(1, 1, &b),
                "{a:?} and {b:?} share a token"
            );
        }
    }

    /// The encoding the token hashes is injective: over every plan of up to
    /// two steps built from a small alphabet of fields, chosen so field
    /// boundaries can shift (`""`, `"a"`, `"aa"`) and `dst` can be absent or
    /// empty, no two distinct plans encode the same.
    #[test]
    fn the_token_preimage_is_injective() {
        let texts = ["", "a", "aa", "b"];
        let dsts = [None, Some(""), Some("a"), Some("aa")];
        let mut one = Vec::new();
        for op in texts {
            for src in texts {
                for dst in dsts {
                    one.push(step(op, src, dst));
                }
            }
        }
        let mut plans: Vec<Vec<crate::model::PlanStepRow>> = vec![Vec::new()];
        plans.extend(one.iter().map(|s| vec![s.clone()]));
        for a in &one {
            for b in &one {
                plans.push(vec![a.clone(), b.clone()]);
            }
        }
        let mut seen = std::collections::HashMap::new();
        for (plan_id, generation) in [(1, 1), (1, 2), (2, 1)] {
            for steps in &plans {
                let mut bytes = Vec::new();
                super::confirm_preimage(plan_id, generation, steps, &mut |b| {
                    bytes.extend_from_slice(b)
                });
                if let Some(prev) = seen.insert(bytes, (plan_id, generation, steps)) {
                    panic!(
                        "{prev:?} and {:?} encode alike",
                        (plan_id, generation, steps)
                    );
                }
            }
        }
        assert_eq!(seen.len(), 3 * plans.len());
    }

    #[test]
    fn a_dotdot_inside_a_name_is_not_a_traversal() {
        // `..foo` and `foo..bar` are ordinary filenames, not parent refs.
        assert_eq!(
            resolve_under(&root(), "..hidden/foo..bar").unwrap(),
            Path::new("/data/pool/..hidden/foo..bar"),
        );
    }

    mod props {
        use std::path::Component;

        use proptest::prelude::*;

        use super::super::contains;
        use super::super::prefixes_overlap;
        use super::*;

        /// A root-relative path as the API may send one: plain names,
        /// names that merely contain dots, traversals, empties and roots.
        fn rel() -> impl Strategy<Value = String> {
            (
                any::<bool>(),
                prop::collection::vec(
                    prop::sample::select(vec!["a", "shows", "..hidden", "x..y", "..", ".", ""]),
                    0..6,
                ),
            )
                .prop_map(|(lead, parts)| {
                    format!("{}{}", if lead { "/" } else { "" }, parts.join("/"))
                })
        }

        fn has_parent(p: &str) -> bool {
            Path::new(p).components().any(|c| c == Component::ParentDir)
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(512))]

            /// What comes back is inside the root and never walks back out;
            /// a path with a `..` in it never comes back at all.
            #[test]
            fn a_resolved_path_is_inside_the_root(rel in rel()) {
                match resolve_under(&root(), &rel) {
                    Ok(p) => {
                        prop_assert!(!has_parent(&rel), "{:?} was accepted as {:?}", rel, p);
                        prop_assert!(p.starts_with(root()), "{:?} resolved to {:?}", rel, p);
                        prop_assert!(!p.components().any(|c| c == Component::ParentDir));
                    }
                    Err(_) => prop_assert!(has_parent(&rel), "{:?} was refused", rel),
                }
            }

            /// `contains` refuses any candidate holding a `..` or a leading
            /// `.`, whether the root exists or not. The leading-`.` case is
            /// rooted at `.` itself, where the candidate does resolve under
            /// the root, so only the component guard can refuse it.
            #[test]
            fn a_traversal_is_never_contained(rel in rel()) {
                let dir = tempfile::tempdir().unwrap();
                let candidate = PathBuf::from(format!("{}/{rel}", dir.path().display()));
                if has_parent(&rel) {
                    prop_assert!(!contains(dir.path(), &candidate), "{:?}", candidate);
                    prop_assert!(!contains(&root(), &root().join(rel.trim_start_matches('/'))));
                }
                prop_assert!(!contains(Path::new("."), &Path::new(".").join(rel.trim_start_matches('/'))));
            }

            /// A path under a symlink that leaves the root resolves outside
            /// it, and is refused; the same path under a real directory is
            /// not.
            #[test]
            fn a_symlink_out_of_the_root_is_refused(
                via_link in any::<bool>(),
                rest in prop::collection::vec("[a-z]{1,6}", 0..4),
            ) {
                let dir = tempfile::tempdir().unwrap();
                let (root, outside) = (dir.path().join("root"), dir.path().join("outside"));
                std::fs::create_dir_all(root.join("in")).unwrap();
                std::fs::create_dir(&outside).unwrap();
                std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
                let top = if via_link { "out" } else { "in" };
                let rel = [vec![top.to_owned()], rest].concat().join("/");
                prop_assert_eq!(resolve_under(&root, &rel).is_ok(), !via_link, "{}", rel);
            }

            /// Whether two delete areas overlap does not depend on which is
            /// asked about first, and an area always overlaps itself and
            /// anything under it.
            #[test]
            fn overlap_is_symmetric_and_covers_descendants(
                a in "(/?[a-z]{1,3}){0,3}/?",
                b in "(/?[a-z]{1,3}){0,3}/?",
                below in "[a-z]{1,3}",
            ) {
                prop_assert_eq!(prefixes_overlap(&a, &b), prefixes_overlap(&b, &a));
                prop_assert!(prefixes_overlap(&a, &a));
                let under = format!("{}/{below}", a.trim_end_matches('/'));
                prop_assert!(prefixes_overlap(&a, &under), "{:?} under {:?}", under, a);
            }
        }
    }
}
