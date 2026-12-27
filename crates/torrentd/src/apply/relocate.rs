//! The relocate step: an adopted torrent's payload moved through
//! libtorrent, an unadopted directory renamed, each re-checked against the
//! index and the disk as they are when the step runs.

use std::path::Path;
use std::sync::Arc;

use torrentd_engine::AlertSource;
use torrentd_engine::MoveFlags;
use torrentd_engine::StateMap;
use torrentd_engine::StorageMove;
use torrentd_pool::model::PlanStepRow;
use torrentd_pool::AdoptionState;
use torrentd_pool::PlanSpec;
use tracing::info;
use tracing::warn;

use super::fsat;
use super::index_location;
use super::unknown_outcome_remedy;
use super::StepFailure;
use super::StopCheck;
use crate::live_torrent::read_live_torrent;
use crate::live_torrent::LiveReadError;
use crate::pool_service::PoolService;

#[cfg(test)]
mod tests;

/// Relocate an adopted torrent by asking libtorrent to move its storage,
/// waiting for libtorrent's verdict until `stop` says to give up on it.
pub(super) fn move_torrent(
    pool: &PoolService,
    source: &Arc<dyn AlertSource>,
    state: &StateMap,
    step: &PlanStepRow,
    stop: StopCheck<'_>,
) -> Result<(), MoveFailure> {
    let dst = step
        .dst
        .as_deref()
        .ok_or("move_torrent step has no destination")?;
    // Containment is re-checked here for the same reason `delete_file` re-checks
    // its claim: a plan is a stored record that may be applied minutes or days
    // after it was built, by a process whose configured roots have since
    // changed. The planner refuses an escaping destination, so reaching this is
    // either a stale plan or a row edited underneath us — both worth refusing
    // rather than handing to `move_storage`.
    let Some(root) = managed_root_of(pool, Path::new(dst)) else {
        return Err(format!("destination {dst} is outside every managed root").into());
    };
    // The infohash is recovered from the claim rather than carried in the step,
    // so a resumed apply re-resolves against the current index instead of a
    // stale copy.
    let infohash = torrent_at(pool, Path::new(&step.src))?;

    // Every refusal the planner made has to hold now, not when the plan was
    // drafted. A rescan or a `POST /v1/pool/drift-check` between the two can turn a
    // relocatable torrent into an overlapping or drifted one, and the whole
    // point of those states is that moving the payload breaks something.
    recheck_relocatable(pool, &infohash, Path::new(&step.src))?;

    let hash = libtorrent_safe::InfoHash::from_hex(&infohash).ok_or("bad infohash")?;
    let Some(st) = state.get(&hash) else {
        // Not loaded. Only a torrent nothing owns - the `matched but not
        // adopted` case - may have its files moved by torrentd itself. One a
        // profile owns but did not load (its VPN failed at boot, say) still
        // has its resume data, recorded save path and any queued adoption
        // naming the source; renaming under them strands the payload when
        // the profile comes back.
        if let Some(why) = pool.unloaded_owner(&infohash)? {
            return Err(format!(
                "torrent {infohash} is not loaded, but {why}; it can be relocated only \
                 while its session serves it, so bring its profile up and apply again"
            )
            .into());
        }
        refuse_live_files_under(source, state, Path::new(&step.src))?;
        let moved = move_directory(Path::new(&step.src), Path::new(dst), root);
        // An unknown outcome is one whose rename happened: the payload is at
        // `dst` now, so the base follows it as it does a move that is done.
        if !matches!(moved, Err(StepFailure::Failed(_))) {
            record_new_base(pool, &infohash, Path::new(dst));
        }
        return Ok(moved?);
    };
    let engine = source
        .engine_for(&st.profile_id)
        .ok_or("no engine for the torrent's profile")?;

    // The planner's destination check, re-run now. A file of this torrent
    // that landed at the destination after the plan was built is one
    // `DontReplace` would skip without a word: libtorrent leaves the source
    // copy behind, reports the move done, and rechecks against the file it
    // found, so the payload ends up split between the two places.
    if let Some(rel) = pool
        .with_store(|s| {
            torrentd_pool::plan::existing_destination_file(s, &infohash, Path::new(dst))
        })
        .map_err(|e| e.to_string())?
    {
        return Err(format!(
            "destination {dst} now already contains {rel}; refusing to move onto it"
        )
        .into());
    }

    // `move_storage` moves from wherever the session holds the torrent, not
    // from `step.src`, and libtorrent skips every source file that does not
    // exist and still reports the move done. A session that disagrees with the
    // index - a crash before the resume save after an earlier relocate, a
    // rescan that re-placed the torrent - would move nothing, and the base and
    // save path below would then point at an empty destination while the
    // payload sat unclaimed at the source.
    let src = Path::new(&step.src);
    let held_at = engine
        .torrent_details(st.handle)
        .map_err(|e| format!("could not read where the session holds torrent {infohash}: {e}"))?
        .save_path;
    if !same_directory(Path::new(&held_at), src) {
        return Err(format!(
            "the session serves torrent {infohash} from {held_at}, but the plan moves it \
             from {}; refusing, since libtorrent would move nothing from there. Reconcile \
             the two (rescan, or move the torrent back), then build a new plan",
            step.src,
        )
        .into());
    }
    // What the move has to carry. Checked again at the destination once
    // libtorrent reports the move done, since that report alone does not
    // prove a single file travelled.
    let parts = pool
        .with_store(|s| s.part_file_names(&infohash))
        .map_err(|e| format!("could not read torrent {infohash}'s part file names: {e}"))?;
    let mut present = files_present_under(pool, &infohash, src)?;
    if present.is_empty() {
        return Err(format!(
            "none of torrent {infohash}'s files is at {}; refusing to record a move of a \
             payload that is not there",
            step.src,
        )
        .into());
    }

    // DontReplace stays as the last line against a file that lands between
    // the check above and libtorrent's own; a skip it makes is caught after
    // the move by `left_behind`.
    state.update(&hash, |s| s.storage_move = Some(StorageMove::Pending));
    engine
        .move_storage(st.handle, dst, MoveFlags::DontReplace)
        .map_err(|e| e.to_string())?;

    info!(
        target: "torrentd::pool::apply",
        infohash = %infohash,
        dst = %dst,
        "move_storage requested; waiting for libtorrent's verdict",
    );

    // `move_storage` returns as soon as the move is queued. Treating that as
    // success reported a *failed* move as a completed plan step, and the
    // resume path then never retried it because the step said done.
    let held_at = || session_held(&*engine, &st);
    let moved_to = match await_storage_move(state, &hash, &step.src, dst, &held_at, stop) {
        Ok(moved_to) => moved_to,
        Err(MoveFailure::Step(StepFailure::Failed(why))) => {
            let claimant = |copy: &Path| other_claimant(pool, &infohash, copy);
            let dst = Path::new(dst);
            return Err(after_failed_move(&present, &parts, src, dst, why, &claimant, stop).into());
        }
        Err(e) => return Err(e),
    };
    record_moved(pool, &st.profile_id, &infohash, &moved_to);
    // libtorrent serves from the new path either way, so the base and save
    // path above follow it; but a file it skipped is still at the source and
    // the step is not the move the plan asked for.
    left_behind(pool, &infohash, src, dst)?;
    arrived(&present, src, dst)?;
    present.extend(carry_part_files(parts, src, Path::new(dst))?);
    // Across devices the shim made each copy durable before libtorrent
    // removed its source. A rename has nothing behind it yet, and the
    // executor journals the step done as soon as this returns.
    Ok(make_durable(&present, src, Path::new(dst), root)?)
}

/// How a relocate step did not succeed.
#[derive(Debug)]
pub(super) enum MoveFailure {
    /// As any step's.
    Step(StepFailure),
    /// A shutdown ended the wait while libtorrent was still moving the
    /// payload. The step stays `in_progress` and the plan `applying`: the
    /// next boot's re-drive settles it ([`settle_interrupted`]).
    CutOff(String),
}

impl From<StepFailure> for MoveFailure {
    fn from(e: StepFailure) -> Self {
        MoveFailure::Step(e)
    }
}

impl From<String> for MoveFailure {
    fn from(e: String) -> Self {
        MoveFailure::Step(e.into())
    }
}

impl From<&str> for MoveFailure {
    fn from(e: &str) -> Self {
        MoveFailure::Step(e.into())
    }
}

/// What the step ends as once libtorrent reported that it could not move the
/// payload, for `why`, with its copies at `dst` removed.
///
/// libtorrent renames back what it had renamed, ignoring a rename it cannot
/// undo, and leaves what it had copied. A file it did not bring back is no
/// longer where a retry would move it from, so that is an unknown outcome,
/// and nothing is removed. With every file (`present`) at the source, what is
/// at `dst` is what it copied: none of the torrent's files was there before
/// the move. Left there, they hold the space a full target lacks, and refuse
/// every retry as a destination that already contains them.
///
/// Only a file shown to be such a copy, and that no other torrent claims
/// (`claimant`), is removed ([`remove_copy`]). One that is not is kept, and
/// the error counts them all and names the first [`KEPT_NAMED`]; the log
/// names every one.
fn after_failed_move(
    present: &[String],
    parts: &[String],
    src: &Path,
    dst: &Path,
    why: String,
    claimant: Claimant<'_>,
    stop: StopCheck<'_>,
) -> StepFailure {
    if let Some(rel) = present
        .iter()
        .find(|rel| src.join(rel).symlink_metadata().is_err())
    {
        return StepFailure::Unknown(format!(
            "outcome unknown: {why}; and {rel}, which was at {} before the move, is no longer \
             there. {}",
            src.display(),
            unknown_outcome_remedy(&src.display().to_string(), Some(&dst.display().to_string())),
        ));
    }
    let mut kept = Vec::new();
    for rel in present.iter().chain(parts) {
        if let Err(e) = remove_copy(&src.join(rel), &dst.join(rel), claimant, stop) {
            warn!(
                target: "torrentd::pool::apply",
                path = %dst.join(rel).display(),
                error.cause = %e,
                "could not remove what a failed move left at the destination",
            );
            kept.push(format!("{rel} ({e})"));
        }
    }
    if kept.is_empty() {
        return StepFailure::Failed(why);
    }
    StepFailure::Failed(format!(
        "{why}. The payload is still at {}, but {} of its files could not be removed from {}: \
         {}{}; remove them there before trying again",
        src.display(),
        kept.len(),
        dst.display(),
        kept[..kept.len().min(KEPT_NAMED)].join(", "),
        match kept.len().saturating_sub(KEPT_NAMED) {
            0 => String::new(),
            more => format!(", and {more} more, each named in the log"),
        },
    ))
}

/// How many kept files a failed move's error names: a torrent can have more
/// files than a stored error should hold.
const KEPT_NAMED: usize = 20;

/// Which torrent other than the one moving the index has claiming the file
/// at a path, if any: [`other_claimant`], or a stand-in for it.
type Claimant<'a> = &'a dyn Fn(&Path) -> Result<Option<String>, String>;

/// Remove `copy` where it is a copy of `of`, whole or cut short: another file
/// than `of`, no longer, whose bytes are those of `of` up to some point and
/// zero past it, as the shim's copy gives a file its size before its bytes.
/// Every byte removed is then one `of` still has. A `copy` that does not
/// exist is none to remove; any other is kept, and is an error.
///
/// The bytes are compared because nothing else tells libtorrent's copy from a
/// file someone put there while it ran, which it skips without a word.
///
/// A copy is also kept where it is more than a copy: a file with another
/// name, whose other name would still hold the bytes but not where its owner
/// looks for them, and one another torrent claims (`claimant`, asked once the
/// bytes are compared). A scan while the move ran may have placed another
/// torrent over it, and the bytes left at `of` are then the only ones that
/// torrent has, under a claim that is not its own.
///
/// The comparison holds only while `of` does, and reading both files can
/// take as long as the payload takes to read twice. So `of` is looked at
/// again last, just before the unlink: still at its path, the same file, its
/// size and its modification and change times what they were when the
/// comparison began. A source removed, replaced, written, truncated or
/// touched since then keeps the copy, whose bytes may be the only ones left
/// of what was compared. The times are as fine as the kernel keeps them: one
/// without fine-grained timestamps can stamp a write within a clock tick of
/// the comparison's start with the times it already had, and a write that
/// also keeps the size then goes unseen.
///
/// What remains is the instants between that look and the unlink. A check by
/// path followed by an unlink by path cannot be made atomic, and `unlink(2)`
/// removes a name, not a file it was shown: a change to the source in those
/// instants, or a file swapped in at the copy's name after its own look, is
/// not seen.
fn remove_copy(
    of: &Path,
    copy: &Path,
    claimant: Claimant<'_>,
    stop: StopCheck<'_>,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let kept = |why: &str| Err(std::io::Error::other(why.to_owned()));
    let there = match copy.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        md => md?,
    };
    if !there.is_file() || !of.symlink_metadata()?.is_file() {
        return kept("it and the source's are not both regular files");
    }
    let open = |p: &Path| {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(p)
    };
    let (source, found) = (open(of)?, open(copy)?);
    let (of_md, copy_md) = (source.metadata()?, found.metadata()?);
    let id = |md: &std::fs::Metadata| (md.dev(), md.ino());
    if id(&of_md) == id(&copy_md) {
        return kept("it is the source's own file");
    }
    let linked = "it has another name, a hard link elsewhere";
    if copy_md.nlink() > 1 {
        return kept(linked);
    }
    if copy_md.len() > of_md.len() {
        return kept("it is longer than the source's");
    }
    if !is_cut_short_copy(&source, &found, copy_md.len(), stop)? {
        return kept("it holds something the source's does not");
    }
    match claimant(copy) {
        Ok(None) => {}
        Ok(Some(other)) => return kept(&format!("torrent {other} claims it")),
        Err(e) => return kept(&e),
    }
    let now = copy.symlink_metadata()?;
    if id(&now) != id(&copy_md) {
        return kept("it was replaced while it was being compared");
    }
    if now.nlink() > 1 {
        return kept(linked);
    }
    let stamp = |md: &std::fs::Metadata| {
        let times = (md.mtime(), md.mtime_nsec(), md.ctime(), md.ctime_nsec());
        (id(md), md.len(), times)
    };
    match of.symlink_metadata() {
        Ok(now) if stamp(&now) == stamp(&of_md) => {}
        Ok(_) => return kept("the source's changed while it was being compared"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return kept("the source's is no longer at its path")
        }
        Err(e) => return kept(&format!("the source's could not be looked at again ({e})")),
    }
    std::fs::remove_file(copy)
}

/// A torrent other than `infohash` that the index has claiming the file at
/// `path`, if any.
///
/// Claims are by path, in the index's spelling of it: under the root as
/// configured, and with the directories above the file resolved, since the
/// scan indexes a file under the directories it is really in and a
/// destination may reach them through a symlink. Every root a spelling is
/// under is asked: roots do not nest, but a path reached through a symlink
/// can be under one root as configured and under another once resolved, and
/// the scan, which follows no symlink, indexes the file only under the
/// second. `infohash`'s own claims are not counted: they place its payload
/// at the source until the rescan that follows a relocate, and one placing it
/// at the destination would hold no byte the source does not.
fn other_claimant(
    pool: &PoolService,
    infohash: &str,
    path: &Path,
) -> Result<Option<String>, String> {
    let resolved = path
        .parent()
        .and_then(|dir| dir.canonicalize().ok())
        .zip(path.file_name())
        .map(|(dir, name)| dir.join(name));
    let mut spellings = Vec::new();
    for (root_id, root) in pool.roots() {
        let roots = [Some(root.clone()), root.canonicalize().ok()];
        for root in roots.iter().flatten() {
            for path in [Some(path), resolved.as_deref()].into_iter().flatten() {
                if let Ok(rel) = path.strip_prefix(root) {
                    spellings.push((*root_id, rel.to_string_lossy().into_owned()));
                }
            }
        }
    }
    spellings.sort_unstable();
    spellings.dedup();
    if spellings.is_empty() {
        return Err(
            "it is under no managed root, so whether a torrent claims it is unknown".into(),
        );
    }
    pool.with_store(|s| {
        for (root_id, rel) in &spellings {
            if let Some(other) = s
                .claimants(*root_id, rel)?
                .into_iter()
                .find(|c| c != infohash)
            {
                return Ok(Some(other));
            }
        }
        Ok(None)
    })
    .map_err(|e: torrentd_pool::model::PoolError| {
        format!("whether another torrent claims it could not be read ({e})")
    })
}

/// Whether the first `len` bytes of `copy` are those of `of` up to some point
/// and zero past it. An error once `stop` is latched: a payload can take far
/// longer to read than a shutdown waits.
fn is_cut_short_copy(
    of: &std::fs::File,
    copy: &std::fs::File,
    len: u64,
    stop: StopCheck<'_>,
) -> std::io::Result<bool> {
    use std::os::unix::fs::FileExt;
    let mut ours = vec![0; 1 << 20];
    let mut theirs = vec![0; 1 << 20];
    let mut cut = false;
    let mut at = 0;
    while at < len {
        if stop() {
            return Err(std::io::Error::other(
                "the daemon shut down before it was shown to be a copy",
            ));
        }
        let n = usize::try_from(len - at).map_or(ours.len(), |left| left.min(ours.len()));
        let (ours, theirs) = (&mut ours[..n], &mut theirs[..n]);
        of.read_exact_at(ours, at)?;
        copy.read_exact_at(theirs, at)?;
        let same = if cut {
            0
        } else {
            ours.iter()
                .zip(theirs.iter())
                .take_while(|(a, b)| a == b)
                .count()
        };
        cut |= same < n;
        if theirs[same..].iter().any(|b| *b != 0) {
            return Ok(false);
        }
        at += n as u64;
    }
    Ok(true)
}

/// Where the session of `st` says it holds the torrent, if it can say.
fn session_save_path(
    engine: &dyn torrentd_engine::TorrentEngine,
    st: &torrentd_engine::TorrentState,
) -> Option<String> {
    engine.torrent_details(st.handle).ok().map(|d| d.save_path)
}

/// What the session says of a torrent whose move it was asked for.
#[derive(Debug)]
pub(super) struct Held {
    /// Where it holds the torrent.
    pub(super) save_path: String,
    /// Whether it is still moving the storage; `None` where it could not
    /// say.
    pub(super) moving: Option<bool>,
}

/// [`Held`] for `st`, if the session can say where it holds the torrent.
///
/// Whether the move goes on is read first. libtorrent commits a successful
/// move's save path in the step that clears the flag, so a save path read
/// after a clear flag is that of the ended move, never one from before it.
fn session_held(
    engine: &dyn torrentd_engine::TorrentEngine,
    st: &torrentd_engine::TorrentState,
) -> Option<Held> {
    let moving = engine.moving_storage(st.handle).ok();
    session_save_path(engine, st).map(|save_path| Held { save_path, moving })
}

/// Record `dir` as where `infohash`'s payload now is: its adoption base, and
/// the save path beside its `.torrent`, where the boot scan re-adds a torrent
/// whose resume file is lost.
fn record_moved(
    pool: &PoolService,
    profile: &torrentd_engine::ProfileId,
    infohash: &str,
    dir: &str,
) {
    record_new_base(pool, infohash, Path::new(dir));
    pool.record_save_path(profile, infohash, dir);
}

/// What the disk says became of a relocate step a previous process left
/// `in_progress`.
#[derive(Debug)]
pub(super) enum Interrupted {
    /// The payload is at the destination, recorded there and durable.
    Landed,
    /// Nothing moved: the step can run as if it never started.
    NotMoved,
    /// A shutdown came first; the step stays as it is for the next boot.
    Stopped,
    /// Neither can be shown. A human has to look.
    Unknown(String),
}

/// Settle a relocate step the process that ran it did not live to record.
///
/// libtorrent removes a source only once every file is copied, and the shim
/// makes a copy durable before that, so a destination holding every file at
/// its full size, with nothing left at the source, is a move that landed. It
/// is finished here as [`move_torrent`] would have: recorded, checked and
/// made durable. Where the session still holds the torrent at the source (the
/// move's resume data was never saved), it is moved to the destination, where
/// libtorrent finds every file there already and rechecks them.
///
/// A source still whole, with nothing at the destination, never moved.
/// Anything between is not guessed at.
///
/// The torrent is the one `spec`, the plan's stored request, names. Neither
/// directory identifies it: the process may have died before or after the
/// base was recorded, and other torrents may be based at either.
pub(super) fn settle_interrupted(
    pool: &PoolService,
    source: &Arc<dyn AlertSource>,
    state: &StateMap,
    spec: &str,
    step: &PlanStepRow,
    stop: StopCheck<'_>,
) -> Interrupted {
    match settle(pool, source, state, spec, step, stop) {
        Ok(settled) => settled,
        Err(MoveFailure::CutOff(_)) => Interrupted::Stopped,
        Err(MoveFailure::Step(StepFailure::Failed(e) | StepFailure::Unknown(e))) => {
            Interrupted::Unknown(e)
        }
    }
}

fn settle(
    pool: &PoolService,
    source: &Arc<dyn AlertSource>,
    state: &StateMap,
    spec: &str,
    step: &PlanStepRow,
    stop: StopCheck<'_>,
) -> Result<Interrupted, MoveFailure> {
    let dst = step
        .dst
        .as_deref()
        .ok_or("move_torrent step has no destination")?;
    let (src_dir, dst_dir) = (Path::new(&step.src), Path::new(dst));
    let root = managed_root_of(pool, dst_dir)
        .ok_or_else(|| format!("destination {dst} is outside every managed root"))?;
    let Ok(PlanSpec::Relocate { infohash, .. }) = serde_json::from_str(spec) else {
        return Err("the plan's stored request names no torrent to relocate".into());
    };
    if pool.in_progress().contains(&infohash) {
        return Err(format!("torrent {infohash} was added again since, and is downloading").into());
    }
    let files: Vec<_> = pool
        .with_store(|s| s.torrent_files(&infohash))
        .map_err(|e| format!("could not read torrent {infohash}'s file list: {e}"))?
        .into_iter()
        .filter(|f| f.is_on_disk())
        .collect();
    let whole = |dir: &Path| {
        files.iter().all(|f| {
            dir.join(&f.rel_path)
                .symlink_metadata()
                .is_ok_and(|md| md.is_file() && md.len() == f.size)
        })
    };
    let none = |dir: &Path| {
        files.iter().all(|f| {
            matches!(
                dir.join(&f.rel_path).symlink_metadata(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            )
        })
    };
    if files.is_empty() {
        return Err(format!("torrent {infohash} has no files to look for").into());
    }
    if whole(src_dir) && none(dst_dir) {
        // Run again, the step moves whichever torrent is based at the source.
        if torrent_at(pool, src_dir)? != infohash {
            return Err(format!(
                "another torrent than {infohash}, which the plan relocates, is based at {}",
                src_dir.display()
            )
            .into());
        }
        return Ok(Interrupted::NotMoved);
    }
    if !(whole(dst_dir) && none(src_dir)) {
        return Err(format!(
            "the payload is not whole in exactly one of {} and {dst}",
            src_dir.display()
        )
        .into());
    }
    let mut present: Vec<String> = files.into_iter().map(|f| f.rel_path).collect();

    let hash = libtorrent_safe::InfoHash::from_hex(&infohash).ok_or("bad infohash")?;
    let Some(st) = state.get(&hash) else {
        // As in `move_torrent`: only a directory nothing owns was renamed by
        // torrentd. A torrent whose profile did not load has a session's
        // record of the source that cannot be brought along from here.
        if let Some(why) = pool.unloaded_owner(&infohash)? {
            return Err(format!("torrent {infohash} is not loaded, but {why}").into());
        }
        record_new_base(pool, &infohash, dst_dir);
        make_durable(&present, src_dir, dst_dir, root)?;
        return Ok(Interrupted::Landed);
    };
    let engine = source
        .engine_for(&st.profile_id)
        .ok_or("no engine for the torrent's profile")?;
    let held_at = session_save_path(&*engine, &st)
        .ok_or_else(|| format!("could not read where the session holds torrent {infohash}"))?;
    if !same_directory(Path::new(&held_at), dst_dir) {
        if !same_directory(Path::new(&held_at), src_dir) {
            return Err(format!(
                "the session serves torrent {infohash} from {held_at}, which is neither {} \
                 nor {dst}",
                src_dir.display()
            )
            .into());
        }
        state.update(&hash, |s| s.storage_move = Some(StorageMove::Pending));
        engine
            .move_storage(st.handle, dst, MoveFlags::DontReplace)
            .map_err(|e| e.to_string())?;
        let held_at = || session_held(&*engine, &st);
        await_storage_move(state, &hash, &step.src, dst, &held_at, stop)?;
    }
    record_moved(pool, &st.profile_id, &infohash, dst);
    let parts = pool
        .with_store(|s| s.part_file_names(&infohash))
        .map_err(|e| format!("could not read torrent {infohash}'s part file names: {e}"))?;
    present.extend(carry_part_files(parts, src_dir, dst_dir)?);
    make_durable(&present, src_dir, dst_dir, root)?;
    Ok(Interrupted::Landed)
}

/// Move whichever part file in `names` the storage move left at `src` to
/// `dst`, never replacing one there, and return the names now at `dst`.
///
/// libtorrent moves the part file with the payload only where the session
/// has it open and it holds pieces, and reports the move done either way. It
/// removes one that no longer holds any, so a name in neither place is no
/// loss. The payload has moved by now, so a failure is
/// [`StepFailure::Unknown`].
fn carry_part_files(
    names: Vec<String>,
    src: &Path,
    dst: &Path,
) -> Result<Vec<String>, StepFailure> {
    let mut there = Vec::new();
    for name in names {
        let at_dst = carry_part_file(&name, src, dst).map_err(|e| {
            StepFailure::Unknown(format!(
                "outcome unknown: libtorrent moved the torrent to {}, but its part file \
                 {name} could not be moved there from {} ({e}). {}",
                dst.display(),
                src.display(),
                unknown_outcome_remedy(
                    &src.display().to_string(),
                    Some(&dst.display().to_string()),
                ),
            ))
        })?;
        if at_dst {
            there.push(name);
        }
    }
    Ok(there)
}

/// Move `name` from `src` to `dst` where `src` has it, and say whether it is
/// at `dst` now.
fn carry_part_file(name: &str, src: &Path, dst: &Path) -> std::io::Result<bool> {
    let (src_path, dst_path) = (src.join(name), dst.join(name));
    match src_path.symlink_metadata() {
        Ok(md) if md.is_file() => {}
        Ok(_) => return Err(std::io::Error::other("it is not a regular file")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return dst_path.try_exists(),
        Err(e) => return Err(e),
    }
    let (from, to) = (std::fs::File::open(src)?, std::fs::File::open(dst)?);
    match fsat::rename_noreplace(&from, name, &to, name) {
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            copy_part_file(&src_path, &dst_path, &to)?
        }
        renamed => renamed?,
    }
    Ok(true)
}

/// Copy `src` to `dst`, which must not exist, in the directory `dst_dir`,
/// and remove `src` once the copy and its entry are durable. A copy cut
/// short is removed, and `src` kept.
fn copy_part_file(src: &Path, dst: &Path, dst_dir: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut from = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(src)?;
    let mode = std::os::unix::fs::MetadataExt::mode(&from.metadata()?) & 0o777;
    let mut to = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(dst)?;
    let copied = std::io::copy(&mut from, &mut to)
        .and_then(|_| fsat::fsync(&to))
        .and_then(|()| fsat::fsync(dst_dir));
    if let Err(e) = copied {
        if let Err(left) = std::fs::remove_file(dst) {
            warn!(
                target: "torrentd::pool::apply",
                path = %dst.display(),
                error.cause = %left,
                "could not remove a part file copy that was cut short",
            );
        }
        return Err(e);
    }
    std::fs::remove_file(src)
}

/// fsync every moved file at `dst`, then every directory from each file's
/// own up to `root` (or up to `dst`'s parent where `dst` reaches `root`
/// through a different spelling), so the payload survives a power loss
/// before the step is journaled done.
///
/// Across devices libtorrent copies each file and removes the source, and
/// the shim has made each copy and its directories durable before that, so
/// the fsyncs here find nothing dirty but what was carried afterwards (a part
/// file). Inside one filesystem the move is a rename with no fsync behind
/// it: without this, a power loss after the journal write could undo it, and
/// leave the payload somewhere the journal says it left. A failure here
/// comes after the move
/// happened, so it is [`StepFailure::Unknown`], never `failed`, which would
/// invite a retry over a payload that already left the source.
fn make_durable(
    present: &[String],
    src: &Path,
    dst: &Path,
    root: &Path,
) -> Result<(), StepFailure> {
    let stop = if dst.starts_with(root) {
        root
    } else {
        dst.parent().unwrap_or(dst)
    };
    let mut dirs = std::collections::BTreeSet::new();
    let files = present.iter().map(|rel| dst.join(rel));
    for file in files.clone() {
        for dir in file.ancestors().skip(1) {
            if !dirs.insert(dir.to_path_buf()) || dir == stop {
                break;
            }
        }
    }
    let unknown = |path: &Path, e: std::io::Error| {
        StepFailure::Unknown(format!(
            "outcome unknown: libtorrent moved the torrent to {}, but fsync {} failed ({e}), \
             so the moved payload may not survive a crash. {}",
            dst.display(),
            path.display(),
            unknown_outcome_remedy(&src.display().to_string(), Some(&dst.display().to_string())),
        ))
    };
    // Deepest first: `BTreeSet` orders a directory before everything under it.
    for path in files.chain(dirs.into_iter().rev()) {
        std::fs::File::open(&path)
            .and_then(|f| fsat::fsync(&f))
            .map_err(|e| unknown(&path, e))?;
    }
    Ok(())
}

/// Whether two spellings name the same directory: component-wise equal, or
/// resolving to the same place once symlinks are followed.
pub(super) fn same_directory(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(x), Ok(y)) if x == y
        )
}

/// The torrent's files, torrent-relative, that have an entry under `dir`.
fn files_present_under(
    pool: &PoolService,
    infohash: &str,
    dir: &Path,
) -> Result<Vec<String>, String> {
    let files = pool
        .with_store(|s| s.torrent_files(infohash))
        .map_err(|e| format!("could not read torrent {infohash}'s file list: {e}"))?;
    Ok(files
        .into_iter()
        .filter(|f| f.is_on_disk() && dir.join(&f.rel_path).symlink_metadata().is_ok())
        .map(|f| f.rel_path)
        .collect())
}

/// Whether every file that was at the source before the move is now at the
/// destination.
///
/// `storage_moved_alert` is posted even when libtorrent found nothing to move,
/// so the report alone is not the move. A file missing here is an unknown
/// outcome rather than a failure: libtorrent has already re-pointed the
/// session, and a retry would move from a place the payload may have left.
fn arrived(present: &[String], src: &Path, dst: &str) -> Result<(), StepFailure> {
    let Some(rel) = present
        .iter()
        .find(|rel| Path::new(dst).join(rel).symlink_metadata().is_err())
    else {
        return Ok(());
    };
    Err(StepFailure::Unknown(format!(
        "outcome unknown: libtorrent reported the torrent moved to {dst}, but {rel}, which \
         was at {} before the move, is not there. {}",
        src.display(),
        unknown_outcome_remedy(&src.display().to_string(), Some(dst)),
    )))
}

/// Whether a storage move libtorrent reported done left any of the torrent's
/// files at the source.
///
/// `storage_moved_alert` is posted for a `need_full_check` outcome exactly as
/// for a clean one, and under `DontReplace` that outcome means a destination
/// file already existed: libtorrent skipped it, left the source copy where it
/// was, and started a recheck against the file it found. The only trace is
/// the source file still being there. That is recorded as an unknown outcome,
/// not done and not failed: the step must not be retried over a payload now
/// split between two places, and a human has to decide which copy is right.
fn left_behind(
    pool: &PoolService,
    infohash: &str,
    src: &Path,
    dst: &str,
) -> Result<(), StepFailure> {
    // The move has happened by now, so not being able to look is not a
    // failure either: `failed` would invite a retry of a move that landed.
    let files = pool
        .with_store(|s| s.torrent_files(infohash))
        .map_err(|e| {
            StepFailure::Unknown(format!(
                "outcome unknown: libtorrent moved the torrent to {dst}, but its file list \
                 could not be read to confirm nothing was left at {}: {e}. {}",
                src.display(),
                unknown_outcome_remedy(&src.display().to_string(), Some(dst)),
            ))
        })?;
    let Some(rel) = files.into_iter().find_map(|f| {
        let still = f.is_on_disk() && src.join(&f.rel_path).symlink_metadata().is_ok();
        still.then_some(f.rel_path)
    }) else {
        return Ok(());
    };
    Err(StepFailure::Unknown(format!(
        "outcome unknown: libtorrent moved the torrent to {dst} but left {rel} at {}, \
         most likely because a file of that name was already at the destination. The \
         payload is split between the two places and libtorrent is rechecking against \
         the destination. {}",
        src.display(),
        unknown_outcome_remedy(&src.display().to_string(), Some(dst)),
    )))
}

/// Point the torrent's adoption at where its payload now is.
///
/// The adoption base is what `save_path_of`, a later relocate, drift and
/// `torrent_at` all resolve against, and left at the old directory every one
/// of them looked where the payload no longer is until the next rescan. The
/// claims and the file index still describe the old paths; the rescan that
/// follows a relocate rebuilds both.
fn record_new_base(pool: &PoolService, infohash: &str, dir: &Path) {
    let Some((root_id, _, rel)) = index_location(pool, dir) else {
        warn!(
            target: "torrentd::pool::apply",
            infohash,
            dir = %dir.display(),
            "the payload moved outside every managed root; its adoption base is unchanged",
        );
        return;
    };
    let written = pool.with_store(|s| {
        let Some(state) = s.adoption_state(infohash)? else {
            return Ok(());
        };
        let drift_at = s.drift_at(infohash)?;
        s.set_adoption(
            infohash,
            state,
            Some(root_id),
            Some(rel.trim_matches('/')),
            None,
            drift_at,
            None,
        )
    });
    if let Err(e) = written {
        pool.note_store_error("set_adoption", &e);
    }
}

/// How long a move may go unreported before the session itself is asked
/// where it holds the torrent, and how often after that.
///
/// Not a limit on the move. One inside one filesystem is a rename and lands
/// almost immediately; across filesystems libtorrent copies, for as long as
/// the payload takes, and a wait that gave up on it left a move that then
/// landed with nothing recorded. Asking the session is for a report that
/// was dropped: its save path changes only once a move is done, and its
/// `moving_storage` clears only once the move ended, landed or not. A save
/// path still away from the destination with the flag clear is a move that
/// failed, whose report was lost.
///
/// An overflow that dropped a storage-move report marks the move
/// ([`StorageMove::ReportMaybeDropped`]), and the session is asked at once
/// rather than at the next of these. This cadence is for a report lost
/// where nothing marked it, and to warn of a move still copying.
const STORAGE_MOVE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(600);
const STORAGE_MOVE_POLL: std::time::Duration = std::time::Duration::from_millis(250);

/// How much longer a move is waited for once a shutdown is latched.
///
/// The latch is set as the server sees the stop, and teardown gives pool work
/// the HTTP drain and then `POOL_WORK_DRAIN` (20 s) before closing the
/// sessions under it. A move that lands in this window is recorded done; one
/// still copying at its end is cut off, recorded as such, and its step
/// released before the teardown gives up on it.
const STORAGE_MOVE_STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

/// Block until libtorrent reports the move from `src` done or failed, the
/// session says the move ended (`held_at`, asked every
/// [`STORAGE_MOVE_DEADLINE`] and whenever the move's report may have been
/// dropped), the torrent is removed, or a shutdown latched in `stop`
/// outlasts [`STORAGE_MOVE_STOP_GRACE`]. `Ok` carries the save path
/// libtorrent reported, or the session gave.
///
/// A move the session says ended away from `dst` is a failure, as its
/// report would have said. One it says goes on, or cannot say of, is never
/// taken for one that ended.
fn await_storage_move(
    state: &StateMap,
    hash: &libtorrent_safe::InfoHash,
    src: &str,
    dst: &str,
    held_at: &dyn Fn() -> Option<Held>,
    stop: StopCheck<'_>,
) -> Result<String, MoveFailure> {
    await_storage_move_within(
        state,
        hash,
        src,
        dst,
        STORAGE_MOVE_DEADLINE,
        STORAGE_MOVE_STOP_GRACE,
        held_at,
        stop,
    )
}

#[allow(clippy::too_many_arguments)]
fn await_storage_move_within(
    state: &StateMap,
    hash: &libtorrent_safe::InfoHash,
    src: &str,
    dst: &str,
    within: std::time::Duration,
    stop_grace: std::time::Duration,
    held_at: &dyn Fn() -> Option<Held>,
    stop: StopCheck<'_>,
) -> Result<String, MoveFailure> {
    let started = std::time::Instant::now();
    let mut ask_at = started + within;
    // When the grace a latched shutdown gives the move runs out; `None`
    // until the latch is seen.
    let mut cut_off_at: Option<std::time::Instant> = None;
    loop {
        // No report can arrive for a torrent that is gone.
        let Some(torrent) = state.get(hash) else {
            return Err(StepFailure::Unknown(format!(
                "outcome unknown: the torrent was removed while libtorrent was moving the \
                 payload from {src} to {dst}. {}",
                unknown_outcome_remedy(src, Some(dst)),
            ))
            .into());
        };
        match torrent.storage_move {
            Some(StorageMove::Moved { path }) => {
                info!(
                    target: "torrentd::pool::apply",
                    infohash = %hash,
                    save_path = %path,
                    "storage move confirmed",
                );
                return Ok(path);
            }
            Some(StorageMove::Failed { message }) => {
                return Err(StepFailure::Failed(format!(
                    "libtorrent could not move the payload to {dst}: {message}"
                ))
                .into());
            }
            // Back to pending before the session is asked, so an overflow
            // after the ask marks it again; a report landing meanwhile is
            // kept.
            Some(StorageMove::ReportMaybeDropped) => {
                state.update(hash, |s| {
                    if s.storage_move == Some(StorageMove::ReportMaybeDropped) {
                        s.storage_move = Some(StorageMove::Pending);
                    }
                });
                ask_at = started;
            }
            _ => {}
        }
        // The shutdown does not wait out a cross-device copy: teardown gives
        // pool work a bounded drain and then closes the session under it.
        // Waiting on regardless only meant the cut-off went unrecorded, the
        // step left `in_progress` with nothing saying why. Give the move a
        // short grace, then stop, say so, and leave the step `in_progress`
        // with the reason, for the next boot to settle.
        if cut_off_at.is_none() && stop() {
            cut_off_at = Some(std::time::Instant::now() + stop_grace);
            info!(
                target: "torrentd::pool::apply",
                infohash = %hash,
                dst,
                grace_secs = stop_grace.as_secs(),
                "shutting down while libtorrent is still moving the payload; waiting \
                 briefly for it to land",
            );
        }
        if cut_off_at.is_some_and(|at| std::time::Instant::now() >= at) {
            warn!(
                target: "torrentd::pool::apply",
                infohash = %hash,
                src,
                dst,
                "shutting down while libtorrent is still moving the payload; the wait is \
                 cut off, and the next boot settles the step by where the payload is",
            );
            return Err(MoveFailure::CutOff(format!(
                "outcome unknown: the daemon shut down while libtorrent was still moving the \
                 payload from {src} to {dst}, so the wait for it was cut off. The next boot \
                 finds where the payload is and settles the step; leave both as they are \
                 until then"
            )));
        }
        if std::time::Instant::now() >= ask_at {
            match held_at() {
                Some(Held { save_path, .. })
                    if same_directory(Path::new(&save_path), Path::new(dst)) =>
                {
                    info!(
                        target: "torrentd::pool::apply",
                        infohash = %hash,
                        save_path = %save_path,
                        "storage move confirmed by the session; its report never came",
                    );
                    return Ok(save_path);
                }
                Some(Held {
                    save_path,
                    moving: Some(false),
                }) => {
                    warn!(
                        target: "torrentd::pool::apply",
                        infohash = %hash,
                        save_path = %save_path,
                        dst,
                        "the session ended the storage move without landing it; the report \
                         of its failure never came",
                    );
                    return Err(StepFailure::Failed(format!(
                        "libtorrent could not move the payload to {dst}: the move ended with \
                         the torrent still held at {save_path}, and the report of why was lost \
                         to an alert queue overflow"
                    ))
                    .into());
                }
                Some(Held {
                    moving: Some(true), ..
                }) => warn!(
                    target: "torrentd::pool::apply",
                    infohash = %hash,
                    src,
                    dst,
                    waited_secs = started.elapsed().as_secs(),
                    "libtorrent is still moving the payload; waiting on",
                ),
                _ => warn!(
                    target: "torrentd::pool::apply",
                    infohash = %hash,
                    src,
                    dst,
                    waited_secs = started.elapsed().as_secs(),
                    "libtorrent has reported no outcome of the move, and the session could not \
                     say whether it is still moving the payload. If nothing is being written \
                     to the destination, restart the daemon, and the boot settles the step by \
                     where the payload is",
                ),
            }
            ask_at = std::time::Instant::now() + within;
        }
        std::thread::sleep(STORAGE_MOVE_POLL);
    }
}

/// Refuse renaming `src`, an unloaded torrent's directory, while any torrent
/// a session holds serves a file from under it.
///
/// The pool index cannot answer this: claims come from the matcher alone, so
/// a cross-seed added through `POST /v1/torrents` with a `save_path` over the
/// same files claims nothing, and `recheck_relocatable` sees neither a
/// co-claimant nor a foreign file. This reads every loaded torrent from its
/// session instead, as `DELETE ?delete_files=true` does. One whose session
/// cannot be read cannot be shown not to serve from `src`, so it refuses too.
fn refuse_live_files_under(
    source: &Arc<dyn AlertSource>,
    state: &StateMap,
    src: &Path,
) -> Result<(), String> {
    let mut loaded = state.infohashes();
    loaded.sort_unstable_by_key(libtorrent_safe::InfoHash::to_hex);
    for ih in &loaded {
        // Removed since the list was taken: it serves nothing any more.
        let Some(st) = state.get(ih) else { continue };
        let unprovable = |why: String| {
            format!(
                "torrent {ih} {why}, so whether it serves files from under {} cannot be \
                 ruled out; nothing was moved. Apply again once its session can be read, \
                 or once it is removed",
                src.display(),
            )
        };
        let live = read_live_torrent(source, &st).map_err(|e| match e {
            LiveReadError::NoSession => unprovable(format!(
                "is held by profile {}, which has no session",
                st.profile_id,
            )),
            LiveReadError::Engine(e) => {
                unprovable(format!("could not be read from its session ({e})"))
            }
        })?;
        if let Some(path) = live.file_under(src) {
            return Err(format!(
                "torrent {ih}, loaded in profile {}, serves {} from under {}, so renaming \
                 that directory would move its files away from it; nothing was moved. Remove \
                 that torrent or move it through its session first, then apply again",
                st.profile_id,
                path.display(),
                src.display(),
            ));
        }
    }
    Ok(())
}

/// Move a directory tree torrentd owns outright.
///
/// The move is `renameat2(RENAME_NOREPLACE)` between the two parents, so an
/// entry already at `dst` refuses it, an empty directory included, and one
/// that appears there after a check cannot be replaced either. Both parents
/// are then fsynced, so the rename survives a crash, and so is every directory
/// on the way to `dst`'s parent from `root` down, made here or found (a
/// concurrent step may have just made one and not fsynced it yet), and
/// every one above `root` that gained an entry when a missing ancestor was
/// made, so the path to the payload survives too; a failure there comes
/// after the rename happened, and is [`StepFailure::Unknown`] rather than
/// `failed`, which would say the payload is still at `src`.
fn move_directory(src: &Path, dst: &Path, root: &Path) -> Result<(), StepFailure> {
    fn named(p: &Path) -> Result<(&Path, &str), String> {
        let name = p.file_name().and_then(|n| n.to_str());
        p.parent()
            .zip(name)
            .ok_or_else(|| format!("{} is not a directory that can be renamed", p.display()))
    }
    let ((src_parent, src_name), (dst_parent, dst_name)) = (named(src)?, named(dst)?);
    let holders = fsat::create_dir_all(dst_parent, root)
        .map_err(|e| format!("create {}: {e}", dst_parent.display()))?;
    let open = |p: &Path| std::fs::File::open(p).map_err(|e| format!("open {}: {e}", p.display()));
    let (from, to) = (open(src_parent)?, open(dst_parent)?);
    match fsat::rename_noreplace(&from, src_name, &to, dst_name) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            return Err(format!("destination {} already exists", dst.display()).into())
        }
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            return Err(format!(
                "cross-device directory move is not attempted automatically \
                 ({} → {}); move the data and rescan",
                src.display(),
                dst.display(),
            )
            .into())
        }
        Err(e) => return Err(format!("rename {} → {}: {e}", src.display(), dst.display()).into()),
    }
    let on_the_way = holders.iter().map(|(p, d)| (d, p.as_path()));
    for (dir, path) in [(&from, src_parent), (&to, dst_parent)]
        .into_iter()
        .chain(on_the_way)
    {
        fsat::fsync(dir).map_err(|e| {
            StepFailure::Unknown(format!(
                "outcome unknown: {} was renamed to {}, but fsync {} failed ({e}), so the \
                 rename may not survive a crash. {}",
                src.display(),
                dst.display(),
                path.display(),
                unknown_outcome_remedy(
                    &src.display().to_string(),
                    Some(&dst.display().to_string()),
                ),
            ))
        })?;
    }
    Ok(())
}

/// The configured managed root `path` lies inside, if any.
///
/// Shares the planner's check, which follows the symlinks that exist rather
/// than comparing components lexically. The lexical form let a symlinked
/// directory inside a root carry a destination onto another volume while still
/// looking contained, and this is the last gate before `move_storage` or
/// `create_dir_all` acts on it.
fn managed_root_of<'a>(pool: &'a PoolService, path: &Path) -> Option<&'a Path> {
    pool.roots()
        .iter()
        .find(|(_, root)| torrentd_pool::plan::contains(root, path))
        .map(|(_, root)| root.as_path())
}

/// Which torrent's payload sits at `dir`.
///
/// Resolved from the index at apply time rather than carried in the step, so a
/// plan resumed after a restart re-binds to the current state of the world
/// instead of a snapshot that may no longer hold.
///
/// Refuses when more than one torrent answers to the same base directory.
/// Returning the first match would bind the move to an arbitrary torrent — not
/// necessarily the one the plan was built for — and then move the directory
/// out from under all the others.
fn torrent_at(pool: &PoolService, dir: &Path) -> Result<String, String> {
    let mut found: Vec<String> = Vec::new();
    pool.with_store(|store| {
        let torrents = match store.torrents() {
            Ok(t) => t,
            Err(e) => return Err(e.to_string()),
        };
        for t in torrents {
            let Ok(Some((root_id, base))) = store.adoption_base(&t.infohash) else {
                continue;
            };
            let Some(root) = pool.root_path_of(root_id) else {
                continue;
            };
            let base = base.trim_matches('/');
            let full = if base.is_empty() {
                root
            } else {
                root.join(base)
            };
            if full == dir {
                found.push(t.infohash);
                if found.len() > 1 {
                    break;
                }
            }
        }
        Ok(())
    })?;
    match found.len() {
        0 => Err(format!(
            "no torrent in the library is based at {}",
            dir.display(),
        )),
        1 => Ok(found.remove(0)),
        _ => Err(format!(
            "more than one torrent is based at {}; refusing to guess which one this plan meant",
            dir.display(),
        )),
    }
}

/// Re-run the planner's relocate refusals against the index as it is now.
fn recheck_relocatable(pool: &PoolService, infohash: &str, src: &Path) -> Result<(), String> {
    let downloads = pool.in_progress();
    if let Some(why) = downloads.unknown() {
        return Err(format!(
            "the files of a download in progress could not all be read, so whether it is writing \
             this torrent's is unknown: {why}"
        ));
    }
    pool.with_store(|store| {
        let writing = torrentd_pool::plan::move_refusal(store, infohash, Some(src), &downloads)
            .map_err(|e| e.to_string())?;
        if let Some(why) = writing {
            return Err(why);
        }
        match store.adoption_state(infohash).map_err(|e| e.to_string())? {
            Some(AdoptionState::Adopted) | Some(AdoptionState::Matched) => {}
            Some(AdoptionState::Overlap) | Some(AdoptionState::Shared) => {
                return Err(
                    "another torrent now claims these files; moving them would break it".into(),
                )
            }
            Some(AdoptionState::Drifted) => {
                return Err("payload changed since the plan was built; rescan and verify".into())
            }
            other => {
                return Err(format!(
                    "torrent is now {}, not relocatable",
                    other.map(|s| s.as_str()).unwrap_or("unknown"),
                ))
            }
        }

        // A held `adopted` torrent survives a rescan that finds its payload
        // partial or gone, so completeness is asked of the claim table too.
        if torrentd_pool::plan::has_unplaced_files(store, infohash).map_err(|e| e.to_string())? {
            return Err(
                "its payload is no longer all present as of the last rescan; rescan once it is \
                 back and rebuild the plan"
                    .into(),
            );
        }

        // `adopted` survives a rescan that finds another torrent over the
        // same files, so sharing is asked of the claim table directly.
        if store.shares_claims(infohash).map_err(|e| e.to_string())? {
            return Err(
                "another torrent now claims these files; moving them would break it".into(),
            );
        }

        // The source is a directory rename, so it still has to hold this
        // torrent's payload and nothing else.
        let Some((root_id, base)) = store.adoption_base(infohash).map_err(|e| e.to_string())? else {
            return Err("no source location recorded".into());
        };
        if base.trim_matches('/').is_empty() {
            return Err("torrent is matched at the root itself; refusing to move a whole root".into());
        }
        let foreign = store
            .foreign_files_under(root_id, &base, infohash, 3)
            .map_err(|e| e.to_string())?;
        if !foreign.is_empty() {
            return Err(format!(
                "{} now holds files this torrent does not claim ({}); moving it would take those too",
                src.display(),
                foreign.join(", "),
            ));
        }
        let listed = torrentd_pool::plan::listed_under(store, infohash, root_id, &base)
            .map_err(|e| e.to_string())?;
        Ok((base, listed))
    })
    .and_then(|(base, listed)| {
        // The disk, asked again: anything that landed under the source since
        // the plan was built would travel with the rename unseen. `src` is
        // this base under its root, as `torrent_at` resolved it. Walked
        // outside the store, which a large directory would otherwise hold.
        match torrentd_pool::plan::unlisted_entry(src, &base, &listed) {
            Some(entry) => Err(format!(
                "{} now holds {entry}; moving it would take that too",
                src.display(),
            )),
            None => Ok(()),
        }
    })
}
