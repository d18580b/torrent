//! Download intent: which torrents may take payload from peers, and how far
//! each has got.
//!
//! Every torrent the daemon adds is in upload mode unless it was added through
//! this module. An opted-in torrent has three records, and all must agree
//! before it downloads:
//!
//! * the shim's own opt-in, for the torrent's life in its session;
//! * a [`Download`] in the state map, which the alert loop's handlers read to
//!   leave the torrent out of upload mode, and which is bound to the handle
//!   its add returned, so a torrent added under the same info-hash since is
//!   not covered by it;
//! * an `<infohash>.download` file beside its `.torrent`
//!   ([`TorrentStore::record_download`]), which is what the next boot reads.
//!   Resume data never grants the opt-in, whatever it carries.
//!
//! The file is written after the session took the torrent and removed before
//! anything else of a removed one, so a crash in between leaves a torrent that
//! does not download rather than one that does.
//!
//! # Completion
//!
//! A torrent that has all it wants goes back to upload mode for good, in an
//! order that loses nothing to a power cut ([`DownloadStage`]): downloading
//! stops at once; the session is seen to have no disk write outstanding; resume
//! data is saved, after the payload it claims is flushed; and once that file is
//! durable the `.download` record is removed and the opt-in ended. A crash
//! before the last step boots a torrent that still opts in, from resume data
//! that claims no more than the disk holds.
//!
//! One whose writes may have been lost ([`Download::recheck`]) is checked
//! before the first step. Resume data saved before that check may claim a lost
//! piece, so the `.download` record says a check is due before any is, and the
//! next boot makes it.
//!
//! # Waiting for a selection
//!
//! A download may be added to wait until its files are chosen
//! ([`Start::OnceSelected`]): it fetches a magnet's metadata and nothing else,
//! with every file skipped, until [`start`]. Which files were chosen is in its
//! resume data alone, so the `.download` record goes on saying that it waits
//! until resume data naming them is on disk ([`Choice`]), and only then that it
//! was started. A crash before that boots it waiting, with nothing lost but the
//! start, rather than fetching other files than were chosen.
//!
//! # The gate
//!
//! A download takes payload only while its profile's [`Gate`] is open:
//! [`set_gate`] stops and restarts them. Nothing is added as a download to a
//! profile that has none, or whose download directory is missing.

mod gate;
mod watch;

use std::sync::OnceLock;

pub(crate) use gate::drive;
pub use gate::set_gate;
pub use gate::Gate;
pub use gate::Hold;
use libtorrent_safe::alert::TorrentStatusView;
use libtorrent_safe::AddParams;
use libtorrent_safe::InfoHash;
use libtorrent_safe::ResumeFlags;
use libtorrent_safe::TorrentFlags;
use libtorrent_safe::TorrentHandle;
use thiserror::Error;
use tracing::error;
use tracing::info;
use tracing::warn;
pub use watch::Doing;
pub(crate) use watch::Watch;
pub use watch::DOWNLOAD_STATES;
pub use watch::STALLED_AFTER;

use crate::engine::EngineError;
use crate::engine::TorrentEngine;
use crate::handlers::metadata::file_priorities;
use crate::handlers::HandlerCtx;
use crate::metrics::MetricsSink;
use crate::profile::ProfileId;
use crate::resume_store::Payload;
use crate::resume_store::ResumeStore;
use crate::source::AlertSource;
use crate::state::StateMap;
use crate::state::TorrentPhase;
use crate::torrent_store::Selection;
use crate::torrent_store::TorrentStore;
use crate::torrent_store::TorrentStoreError;

/// How far an opted-in torrent has got.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DownloadStage {
    /// Taking payload, or waiting to.
    Fetching,
    /// Has all it wants, and has stopped. Its last blocks may still be queued
    /// for the disk: libtorrent counts a piece once its hash passes, which can
    /// precede its write, and resume data for a torrent with every piece
    /// claims them all.
    Flushing,
    /// The session was seen with nothing queued for the disk since. `accepted`
    /// once resume data answered after that was handed to the resume store.
    Saving { accepted: bool },
}

/// Why an opted-in torrent stopped taking payload before it had it all.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WriteStop {
    /// The filesystem is full (`ENOSPC`).
    NoSpace,
    /// The quota is used up (`EDQUOT`).
    Quota,
    /// Any other refused write: read-only, not permitted, file too large.
    Refused,
}

impl WriteStop {
    /// Whether space coming back is what ends it.
    pub fn is_disk_full(self) -> bool {
        matches!(self, Self::NoSpace | Self::Quota)
    }

    /// What a `file_error_alert`'s error code stops, if anything: the codes
    /// libtorrent answers a failed write with by setting upload mode
    /// (`torrent::handle_disk_error`), and `EDQUOT`, which it pauses on.
    pub(crate) fn of(error_code: i32) -> Option<Self> {
        match error_code {
            libc::ENOSPC => Some(Self::NoSpace),
            libc::EDQUOT => Some(Self::Quota),
            libc::EROFS | libc::EACCES | libc::EPERM | libc::EFBIG => Some(Self::Refused),
            _ => None,
        }
    }
}

/// Whether resume data on disk says which files a download was started with.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Choice {
    /// It does, and the `.download` record says so. Also of a download that
    /// never waited, or still does.
    Settled,
    /// Not that anyone knows.
    Unsaved,
    /// Resume data that says so was handed to the resume store.
    Accepted,
}

/// One opted-in torrent, as the state map holds it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Download {
    pub profile_id: ProfileId,
    /// The torrent the opt-in belongs to; `None` while its add is running.
    pub handle: Option<TorrentHandle>,
    /// The `.download` file is on disk.
    pub recorded: bool,
    pub stage: DownloadStage,
    /// Waits for its files to be chosen: [`start`] ends it.
    pub selecting: bool,
    /// What is on disk of the files it was started with.
    pub choice: Choice,
    /// Set while a failed write keeps it in upload mode.
    pub stopped: Option<WriteStop>,
    /// A write failed since the payload was last checked. libtorrent may have
    /// passed a piece's hash from memory before its write failed, and counts
    /// it, so the payload is checked before the torrent may complete.
    pub recheck: bool,
    /// The `.download` file says so too. It goes on saying so once the payload
    /// was checked, until the download completes: resume data from before the
    /// check may still be on disk, or about to be.
    pub recheck_recorded: bool,
    /// Its profile's gate put it in upload mode, and has not let it out.
    pub held: bool,
    /// The gate let it out, and no status has shown it out yet: one that
    /// shows upload mode may be from before.
    pub reopened: bool,
}

impl Download {
    pub(crate) fn new(profile_id: ProfileId, check: bool, selecting: bool) -> Self {
        Self {
            profile_id,
            handle: None,
            recorded: false,
            stage: DownloadStage::Fetching,
            selecting,
            choice: Choice::Settled,
            stopped: None,
            recheck: check,
            recheck_recorded: check,
            held: false,
            reopened: false,
        }
    }

    /// Whether this is `profile`'s torrent `h`'s.
    pub(crate) fn covers(&self, profile: &ProfileId, h: TorrentHandle) -> bool {
        self.profile_id == *profile && self.handle.is_none_or(|own| own == h)
    }

    /// Whether the torrent should be out of upload mode now, as far as it is
    /// concerned: its profile's [`Gate`] may still keep it in.
    pub fn is_taking(&self) -> bool {
        self.stage == DownloadStage::Fetching && !self.selecting && self.stopped.is_none()
    }
}

/// When a download [`add`] takes begins to fetch payload.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Start {
    AtOnce,
    /// At [`start`], once the files it is to fetch have been chosen.
    OnceSelected,
}

/// Why [`add`] or [`add_at_boot`] did not add a download.
#[derive(Debug, Error)]
pub enum AddDownloadError {
    /// The profile's [`Gate`] is off. The torrent is not in the session.
    #[error("the profile does not download: it names no download_dir")]
    Off,
    /// The profile's download directory is missing. The torrent is not in the
    /// session.
    #[error("the profile's download_dir is missing or not marked")]
    DirMissing,
    /// The info-hash is loaded, or is being added. A torrent never gains the
    /// opt-in after its add.
    #[error("the torrent is already loaded")]
    AlreadyLoaded,
    #[error(transparent)]
    Engine(#[from] EngineError),
    /// The session keyed the torrent by another info-hash than the one it was
    /// added as. It is in the session, under upload mode.
    #[error("the session keys the torrent by another info-hash, {}", .0.infohash)]
    Rekeyed(TorrentHandle),
    /// The torrent is in the session, under upload mode: its intent could not
    /// be recorded, so no boot would know it.
    #[error("the download's intent could not be recorded: {1}")]
    NotRecorded(TorrentHandle, #[source] TorrentStoreError),
}

/// Refuse a download `profile` may not have at all now. One it may have and
/// not write yet, for want of space, is taken and waits.
fn admit(state: &StateMap, profile: &ProfileId) -> Result<(), AddDownloadError> {
    match state.download_gate(profile) {
        Gate::Off => Err(AddDownloadError::Off),
        Gate::Held(Hold::DirMissing) => Err(AddDownloadError::DirMissing),
        Gate::Open | Gate::Held(Hold::LowSpace) => Ok(()),
    }
}

/// Add `ih` to `profile`'s session as a download that starts `when`, and
/// record that it is one.
pub fn add(
    engine: &dyn TorrentEngine,
    state: &StateMap,
    torrents: &dyn TorrentStore,
    profile: &ProfileId,
    ih: InfoHash,
    params: AddParams,
    when: Start,
) -> Result<TorrentHandle, AddDownloadError> {
    admit(state, profile)?;
    let selecting = when == Start::OnceSelected;
    if state.contains(&ih) || !state.begin_download(profile, ih, false, selecting) {
        return Err(AddDownloadError::AlreadyLoaded);
    }
    let h = add_opted_in(engine, state, profile, ih, params, selecting)?;
    if h.infohash != ih {
        return Err(AddDownloadError::Rekeyed(h));
    }
    // Before the record is written: a removal of the info-hash whose alert is
    // still to come would delete it.
    state.note_readded(profile, &ih);
    let recorded = match when {
        Start::AtOnce => torrents.record_download(profile, &ih),
        Start::OnceSelected => torrents.record_selection(profile, &ih, Selection::Pending),
    };
    let Err(e) = recorded else {
        // Completion waits for this, so no record is written after the one
        // a finished download removed.
        state.update_download(profile, h, |d| d.recorded = true);
        return Ok(h);
    };
    state.forget_download(&ih);
    end_opt_in(engine, h);
    // A write that failed may still have landed its file.
    if let Err(e) = torrents.clear_download(profile, &ih) {
        error!(
            target: "torrentd_engine::downloads",
            profile_id = %profile,
            infohash = %ih,
            error.cause = %e,
            "could not remove a download record whose write failed",
        );
    }
    Err(AddDownloadError::NotRecorded(h, e))
}

/// Why [`start`] did not start a torrent.
#[derive(Debug, Error)]
pub enum StartError {
    /// It was not added as a download, or has completed.
    #[error("the torrent is not a download")]
    NotADownload,
    #[error(transparent)]
    Engine(#[from] EngineError),
}

/// Start `profile`'s download `h`, which waits for its files to be chosen: it
/// takes payload from now on, once its profile's [`Gate`] is open. Does nothing
/// for one that does not wait, and lifts no pause.
///
/// The record says so only once the files chosen are on disk too
/// ([`settle_choice`]): a boot after a crash before that has it wait again.
/// Where the session refuses, it still waits, and may be started again.
pub fn start(
    engine: &dyn TorrentEngine,
    state: &StateMap,
    profile: &ProfileId,
    h: TorrentHandle,
) -> Result<(), StartError> {
    let d = state.download(profile, h).ok_or(StartError::NotADownload)?;
    if !d.selecting {
        return Ok(());
    }
    gate::start(engine, state, profile, h)?;
    state.queue_resume_save_now(h.infohash);
    Ok(())
}

/// Whether a torrent the boot is about to add is recorded as a download.
#[derive(Debug)]
pub enum Intent {
    Seed,
    /// `check`: its payload is to be checked before it completes, as a write
    /// may have been lost.
    Download {
        check: bool,
        selection: Selection,
    },
    /// The record could not be read.
    Unread(TorrentStoreError),
}

/// Read `ih`'s [`Intent`]. Read once for an add: where the torrent is loaded
/// from and how it is added must follow one answer.
pub fn read_intent(torrents: &dyn TorrentStore, profile: &ProfileId, ih: &InfoHash) -> Intent {
    match torrents.is_download(profile, ih) {
        Ok(false) => Intent::Seed,
        Ok(true) => match (
            torrents.download_needs_check(profile, ih),
            torrents.download_selection(profile, ih),
        ) {
            (Ok(check), Ok(selection)) => Intent::Download { check, selection },
            (Err(e), _) | (_, Err(e)) => Intent::Unread(e),
        },
        Err(e) => Intent::Unread(e),
    }
}

/// Add `ih` at boot: as a download where `intent`, which [`read_intent`] read,
/// says it is one, and under upload mode otherwise. Every boot path adds
/// through this.
///
/// A recorded download its profile may not have ([`AddDownloadError::Off`],
/// [`AddDownloadError::DirMissing`]) is not added at all: a torrent added
/// without its opt-in loses its record once its add alert is handled
/// ([`drop_unclaimed_record`]). A caller with a reason of its own not to let
/// one run must leave it out likewise. One whose record could not be read
/// keeps it, for the next boot to read.
pub fn add_at_boot(
    engine: &dyn TorrentEngine,
    state: &StateMap,
    torrents: &dyn TorrentStore,
    profile: &ProfileId,
    ih: InfoHash,
    params: AddParams,
    intent: Intent,
) -> Result<TorrentHandle, AddDownloadError> {
    let (check, selection) = match intent {
        Intent::Seed => return Ok(engine.add_torrent(params)?),
        Intent::Download { check, selection } => (check, selection),
        Intent::Unread(e) => {
            error!(
                target: "torrentd_engine::downloads",
                profile_id = %profile,
                infohash = %ih,
                error.cause = %e,
                "could not read whether the torrent is a download; loading it in upload mode \
                 until the next boot",
            );
            // Before the add: its alert may be handled before this returns.
            state.note_unread_intent(profile, ih, None);
            let h = engine
                .add_torrent(params)
                .inspect_err(|_| state.forget_unread_intent(&ih))?;
            state.note_unread_intent(profile, ih, Some(h));
            return Ok(h);
        }
    };
    admit(state, profile)?;
    let forgotten = selection == Selection::Made && !names_priorities(&params);
    if forgotten {
        warn!(
            target: "torrentd_engine::downloads",
            profile_id = %profile,
            infohash = %ih,
            "no resume data says which files of the download were chosen; it waits for them to be \
             chosen again",
        );
        // Before resume data is saved that names what is skipped meanwhile,
        // which the next boot would take for the choice.
        if let Err(e) = torrents.record_selection(profile, &ih, Selection::Pending) {
            error!(
                target: "torrentd_engine::downloads",
                profile_id = %profile,
                infohash = %ih,
                error.cause = %e,
                "could not record that a download waits for its files to be chosen; the next boot \
                 may start it with none",
            );
        }
    }
    let selecting = forgotten || selection == Selection::Pending;
    if !state.begin_download(profile, ih, check, selecting) {
        return Ok(engine.add_torrent(params)?);
    }
    let h = add_opted_in(engine, state, profile, ih, params, selecting)?;
    state.update_download(profile, h, |d| d.recorded = true);
    Ok(h)
}

/// Whether `params` say which files the torrent is to fetch: its resume data
/// does, once saved with the torrent's metadata there.
fn names_priorities(params: &AddParams) -> bool {
    match params {
        AddParams::Resume { bytes, .. } => file_priorities(bytes).is_some(),
        _ => false,
    }
}

/// Whether the resume data `data` names the priorities `h`'s files have in its
/// session now. libtorrent sets one on its disk thread, so data asked for after
/// a file was chosen may still not name it.
fn names_choice(data: &[u8], h: TorrentHandle, ctx: &HandlerCtx<'_>) -> bool {
    /// What libtorrent takes a file it names no priority for to have.
    const DEFAULT: i64 = 4;
    let Some(saved) = file_priorities(data) else {
        return false;
    };
    match ctx.engine.torrent_files(h) {
        Ok(Some(files)) => files.iter().all(|f| {
            let saved = saved.get(f.index as usize).copied();
            saved.unwrap_or(DEFAULT) == i64::from(f.priority)
        }),
        Ok(None) => false,
        Err(e) => {
            warn!(
                target: "torrentd_engine::downloads",
                infohash = %h.infohash,
                error.cause = %e,
                "could not read which files of a download were chosen; they are saved again",
            );
            false
        }
    }
}

/// Have `params` add the torrent stopped and with every file skipped, or not:
/// what [`TorrentEngine::add_torrent_download`] reads upload mode as.
fn hold(params: &mut AddParams, hold: bool) {
    let flags = match params {
        AddParams::File { flags, .. } | AddParams::Magnet { flags, .. } => flags,
        AddParams::Resume { flags_set, .. } => flags_set,
    };
    flags.set(TorrentFlags::UPLOAD_MODE, hold);
}

/// Add with the opt-in and bind the [`Download`] begun for `ih` to the
/// torrent. One the session keys otherwise keeps no opt-in: nothing the daemon
/// records under `ih` would name it.
fn add_opted_in(
    engine: &dyn TorrentEngine,
    state: &StateMap,
    profile: &ProfileId,
    ih: InfoHash,
    mut params: AddParams,
    selecting: bool,
) -> Result<TorrentHandle, EngineError> {
    hold(&mut params, selecting);
    let h = engine
        .add_torrent_download(params)
        .inspect_err(|_| state.forget_download(&ih))?;
    if h.infohash == ih {
        state.update_download(profile, h, |d| d.handle = Some(h));
        gate::settle_added(engine, state, profile, h);
    } else {
        state.forget_download(&ih);
        end_opt_in(engine, h);
    }
    Ok(h)
}

/// End a torrent's opt-in in its session. A failure is logged: the state map
/// no longer covers the torrent, so its next status re-asserts upload mode.
fn end_opt_in(engine: &dyn TorrentEngine, h: TorrentHandle) {
    if let Err(e) = engine.enforce_no_download(h) {
        error!(
            target: "torrentd_engine::downloads",
            infohash = %h.infohash,
            error.cause = %e,
            "could not end a torrent's download opt-in; its next status puts it under upload mode",
        );
    }
}

/// Remove a `.download` record no opt-in stands behind, for a torrent just
/// added without one: left by a removal whose delete failed, say. Kept, it
/// would turn this torrent into a download at the next boot. That of a torrent
/// whose record this boot could not read may be its own, and is left.
pub(crate) fn drop_unclaimed_record(h: TorrentHandle, ctx: &HandlerCtx<'_>) {
    if ctx.state.download(&ctx.profile_id, h).is_some()
        || ctx.state.intent_unread(&ctx.profile_id, h)
    {
        return;
    }
    let dropped = match ctx.torrents.is_download(&ctx.profile_id, &h.infohash) {
        Ok(false) => return,
        Ok(true) => ctx.torrents.clear_download(&ctx.profile_id, &h.infohash),
        Err(e) => Err(e),
    };
    match dropped {
        Ok(()) => warn!(
            target: "torrentd_engine::downloads",
            infohash = %h.infohash,
            "removed the download record of a torrent added without the opt-in",
        ),
        Err(e) => error!(
            target: "torrentd_engine::downloads",
            infohash = %h.infohash,
            error.cause = %e,
            "could not check for, or remove, the download record of a torrent added without the \
             opt-in; the next boot may load it as a download",
        ),
    }
}

/// The phase of a torrent libtorrent reports `downloading`, under its
/// profile's gate.
pub(crate) fn phase(download: Option<&Download>, gate: Gate) -> TorrentPhase {
    match download {
        Some(d) if d.stopped.is_some_and(WriteStop::is_disk_full) => TorrentPhase::DiskFull,
        Some(d) if d.is_taking() => match gate {
            Gate::Open => TorrentPhase::Downloading,
            Gate::Held(Hold::LowSpace) => TorrentPhase::DiskFull,
            Gate::Off | Gate::Held(Hold::DirMissing) => TorrentPhase::Incomplete,
        },
        _ => TorrentPhase::Incomplete,
    }
}

/// Act on an opted-in torrent's status: complete it, take a completion back,
/// or put its upload mode where its stage says it belongs. `wants_again`: it
/// was finished at the status before, and no longer is.
pub(crate) fn follow_status(
    s: &TorrentStatusView,
    mut d: Download,
    wants_again: bool,
    ctx: &HandlerCtx<'_>,
) {
    let h = s.handle;
    let flags = TorrentFlags::from_bits_truncate(s.flags);
    let upload_mode = flags.contains(TorrentFlags::UPLOAD_MODE);
    let forbidden = flags.intersects(crate::policy::forbidden());
    let running = s.state == 3 && !flags.contains(TorrentFlags::PAUSED) && !s.has_error;
    let open = ctx.state.download_gate(&ctx.profile_id) == Gate::Open;

    if d.reopened && !upload_mode {
        d.reopened = false;
        ctx.state
            .update_download(&ctx.profile_id, h, |d| d.reopened = false);
    }
    if s.is_finished && matches!(s.state, 4 | 5) {
        complete(h, ctx);
    } else if d.stage != DownloadStage::Fetching && d.stopped.is_none() {
        // A recheck found a piece it lacks, or is looking.
        ctx.state
            .update_download(&ctx.profile_id, h, |d| d.stage = DownloadStage::Fetching);
    } else if d.stopped.is_some() && running && !upload_mode {
        // libtorrent sets upload mode as it posts the failed write, so a later
        // status without it is of a torrent restarted since.
        ctx.state
            .update_download(&ctx.profile_id, h, |d| d.stopped = None);
    } else if d.is_taking()
        && open
        && !d.held
        && !d.reopened
        && running
        && upload_mode
        && !forbidden
    {
        // Upload mode nobody here set: the failed write's alert was lost.
        // Left alone, nothing would ever restart it.
        ctx.state.update_download(&ctx.profile_id, h, |d| {
            d.stopped = Some(WriteStop::Refused);
            d.recheck = true;
        });
    }
    match ctx.state.download(&ctx.profile_id, h) {
        Some(now) => d = now,
        None => return,
    }
    if d.stopped.is_some() && matches!(s.state, 3..=5) && !flags.contains(TorrentFlags::PAUSED) {
        // Only the retry restarts it, and the retry can have been disarmed
        // since the write failed: by its last check, or by a pause.
        let now = ctx.clock.now();
        ctx.state.update(&h.infohash, |st| {
            if !st.has_error {
                st.arm_restart(now);
            }
        });
    }
    let taking = d.is_taking() && open;
    // Stopped by libtorrent's own upload mode, or its pause; only a forbidden
    // flag, or an upload mode that should not be there or is not, is acted on.
    // A gate that is not open puts even a stopped one in upload mode: what
    // resumes it from its pause does not ask.
    //
    // One that wants a file again, a skipped one chosen or a piece a recheck
    // found missing, is started once more though nothing stopped it: only that
    // has the session dial the seeds it had no use for.
    let restart = wants_again && running && taking;
    if !forbidden && !restart && ((d.stopped.is_some() && open) || taking != upload_mode) {
        return;
    }
    if forbidden {
        ctx.metrics.inc_counter(
            "upload_mode_reasserts_total",
            &[("profile_id", ctx.profile_id.as_str())],
        );
        warn!(
            target: "torrentd_engine::downloads",
            infohash = %h.infohash,
            flags = ?flags,
            "a download's status showed a forbidden flag set; clearing it",
        );
    }
    set_download(h, taking, ctx);
}

fn set_download(h: TorrentHandle, enable: bool, ctx: &HandlerCtx<'_>) -> bool {
    let done = drive(ctx.engine.as_ref(), ctx.state, &ctx.profile_id, h, enable);
    if let Err(e) = &done {
        error!(
            target: "torrentd_engine::downloads",
            infohash = %h.infohash,
            enable,
            error.cause = %e,
            "could not start or stop a download; tried again at its next status",
        );
    }
    done.is_ok()
}

/// Stop an opted-in torrent that has all it wants, and start its completion.
/// Does nothing for any other torrent.
///
/// Asked again of the session, because a torrent that wants nothing is
/// `finished` too: one whose files are all deselected has not completed. It
/// is also what tells a report from before a check of the payload from one
/// after it: a check takes back every piece as it is asked for, ahead of any
/// later question, and gives each back only once it has read it.
///
/// Not while the download directory is missing: neither a check nor a save
/// would find the payload. Its restart once the directory is back posts the
/// status that asks again.
pub(crate) fn complete(h: TorrentHandle, ctx: &HandlerCtx<'_>) {
    if ctx.state.download_gate(&ctx.profile_id) == Gate::Held(Hold::DirMissing) {
        return;
    }
    let Some(d) = ctx
        .state
        .download(&ctx.profile_id, h)
        .filter(|d| d.is_taking() && d.handle.is_some())
    else {
        return;
    };
    match ctx.engine.download_counters(h) {
        Ok(c) if c.total_wanted > 0 && c.total_wanted_done >= c.total_wanted => {}
        Ok(_) => return,
        Err(e) => {
            warn!(
                target: "torrentd_engine::downloads",
                infohash = %h.infohash,
                error.cause = %e,
                "could not read whether a finished download has all it wants; asked again at its \
                 next status",
            );
            return;
        }
    }
    if d.recheck {
        check_before_completing(h, &d, ctx);
        return;
    }
    // The opt-in is kept until the resume data is durable: a write that
    // still fails needs it back.
    if set_download(h, false, ctx) {
        ctx.state
            .update_download(&ctx.profile_id, h, |d| d.stage = DownloadStage::Flushing);
        info!(
            target: "torrentd_engine::downloads",
            infohash = %h.infohash,
            "download has all it wants; stopped",
        );
    }
}

/// Have the `.download` record say that `d`'s payload is to be checked, where
/// it is and the record does not yet. Returns `false` where it could not, and
/// where the record is still to be written, by the add that is running.
fn record_check(h: TorrentHandle, d: &Download, ctx: &HandlerCtx<'_>) -> bool {
    if !d.recheck || d.recheck_recorded {
        return true;
    }
    if !d.recorded {
        return false;
    }
    if let Err(e) = ctx
        .torrents
        .record_download_check(&ctx.profile_id, &h.infohash)
    {
        error!(
            target: "torrentd_engine::downloads",
            infohash = %h.infohash,
            error.cause = %e,
            "could not record that a download is to be checked before it completes; its resume \
             data is not saved until that is",
        );
        return false;
    }
    ctx.state
        .update_download(&ctx.profile_id, h, |d| d.recheck_recorded = true);
    true
}

/// Check a finished torrent that had a write fail, rather than complete it.
/// Not while it is paused: libtorrent would not check it, and the report that
/// follows its resume asks again.
fn check_before_completing(h: TorrentHandle, d: &Download, ctx: &HandlerCtx<'_>) {
    if ctx
        .state
        .get(&h.infohash)
        .is_none_or(|st| st.phase == TorrentPhase::Paused)
    {
        return;
    }
    // Resume data the session answered with before the check may be waiting to
    // be saved after it.
    if !record_check(h, d, ctx) {
        return;
    }
    if let Err(e) = ctx.engine.force_recheck(h) {
        error!(
            target: "torrentd_engine::downloads",
            infohash = %h.infohash,
            error.cause = %e,
            "could not check a finished download that had a write fail; tried again at its next \
             status",
        );
        return;
    }
    ctx.state
        .update_download(&ctx.profile_id, h, |d| d.recheck = false);
    ctx.state.update(&h.infohash, |st| {
        st.phase = TorrentPhase::Checking;
        st.is_finished = false;
    });
    info!(
        target: "torrentd_engine::downloads",
        infohash = %h.infohash,
        "checking a finished download that had a write fail before it completes",
    );
}

/// Note a `file_error_alert` against an opted-in torrent. Returns what it
/// stopped, or `None` where it stopped nothing.
pub(crate) fn note_file_error(
    h: TorrentHandle,
    error_code: i32,
    operation: &str,
    ctx: &HandlerCtx<'_>,
) -> Option<WriteStop> {
    let stop = WriteStop::of(error_code);
    // A read that fails says nothing about writing.
    if !stop.is_some_and(WriteStop::is_disk_full) && operation.contains("read") {
        return None;
    }
    ctx.state.update_download(&ctx.profile_id, h, |d| {
        // Whatever failed the write, the block is not on disk and may be
        // counted: a completion under way is taken back, and the payload
        // checked before the next. Any other error than those that stop it
        // pauses the torrent, for the retry to resume.
        d.recheck = true;
        d.stage = DownloadStage::Fetching;
        if stop.is_some() {
            d.stopped = stop;
        }
    })?;
    stop
}

/// The session's statistics show nothing queued for the disk: every block its
/// finished downloads took has been written, so a save asked for from here on
/// claims only what was.
///
/// Alerts arrive in the order the session posted them, and a download is
/// marked `Flushing` by an alert or a status of its own, so these statistics
/// are later than the last block it took.
pub(crate) fn on_session_stats(counters: &[i64], ctx: &HandlerCtx<'_>) {
    static QUEUED_WRITES: OnceLock<Option<usize>> = OnceLock::new();
    let idx = *QUEUED_WRITES.get_or_init(|| {
        let idx = libtorrent_safe::session_stats_metric_index("disk.queued_write_bytes");
        if idx.is_none() {
            error!(
                target: "torrentd_engine::downloads",
                "this libtorrent does not report disk.queued_write_bytes; finished downloads \
                 cannot be settled, and stay in upload mode with their record kept",
            );
        }
        idx
    });
    if let Some(queued) = idx.and_then(|i| counters.get(i)) {
        on_queued_writes(*queued, ctx);
    }
}

pub(crate) fn on_queued_writes(queued: i64, ctx: &HandlerCtx<'_>) {
    if queued != 0 {
        return;
    }
    for d in ctx.state.downloads() {
        let Some(h) = d.handle else { continue };
        if d.profile_id == ctx.profile_id && d.stage == DownloadStage::Flushing {
            ctx.state.update_download(&ctx.profile_id, h, |d| {
                d.stage = DownloadStage::Saving { accepted: false }
            });
            ctx.state.queue_resume_save_now(h.infohash);
        }
    }
}

/// What stands behind the resume data just produced for a torrent.
pub(crate) enum PayloadBehind {
    /// Not a download's, or of a torrent with no files yet: nothing to wait
    /// for.
    Settled,
    /// Every block it claims was written, and may not have been flushed.
    Unflushed(Payload),
    /// It may claim a block that has not been written, or one that was lost
    /// with no record that a check is due.
    Unwritten,
}

/// What has to happen before resume data just answered for `ih` is written.
///
/// libtorrent claims a piece in resume data once every block of it is written,
/// except in a torrent that has them all, which claims all of them as soon as
/// the last one's hash passes. Asking the session after the answer errs the
/// safe way: one that has not got them all now had not when it answered.
pub(crate) fn payload_behind(ih: &InfoHash, ctx: &HandlerCtx<'_>) -> PayloadBehind {
    let Some(h) = ctx.state.get(ih).map(|st| st.handle) else {
        return PayloadBehind::Settled;
    };
    let Some(d) = ctx.state.download(&ctx.profile_id, h) else {
        return PayloadBehind::Settled;
    };
    if !record_check(h, &d, ctx) {
        return PayloadBehind::Unwritten;
    }
    let read = || -> Result<PayloadBehind, EngineError> {
        let details = ctx.engine.torrent_details(h)?;
        let Some(files) = ctx.engine.torrent_files(h)? else {
            return Ok(PayloadBehind::Settled);
        };
        let mut has_nothing = false;
        if !matches!(d.stage, DownloadStage::Saving { .. }) {
            // Piece by piece, and pad files count on both sides: every file
            // is whole exactly where the torrent has every piece.
            if files.iter().all(|f| f.downloaded >= f.size) {
                return Ok(PayloadBehind::Unwritten);
            }
            // Nothing now, which is not to say the answer claims nothing: a
            // check asked for since took every piece back. What is there is
            // flushed all the same.
            has_nothing = ctx.engine.download_counters(h)?.total_done == 0;
        }
        let payload = Payload::new(details.save_path, files.into_iter().map(|f| f.path));
        Ok(PayloadBehind::Unflushed(if has_nothing {
            payload.or_unmade()
        } else {
            payload
        }))
    };
    read().unwrap_or_else(|e| {
        warn!(
            target: "torrentd_engine::downloads",
            infohash = %ih,
            error.cause = %e,
            "could not read a download's files; its resume data is not saved",
        );
        PayloadBehind::Unwritten
    })
}

/// Resume data for `ih`, `data`, was accepted for writing.
pub(crate) fn note_saved(ih: &InfoHash, data: &[u8], ctx: &HandlerCtx<'_>) {
    if let Some(st) = ctx.state.get(ih) {
        let unsettled = ctx
            .state
            .download(&ctx.profile_id, st.handle)
            .is_some_and(|d| d.choice != Choice::Settled);
        let choice = if unsettled && names_choice(data, st.handle, ctx) {
            Choice::Accepted
        } else {
            Choice::Unsaved
        };
        ctx.state.update_download(&ctx.profile_id, st.handle, |d| {
            if unsettled {
                d.choice = choice;
            }
            if let DownloadStage::Saving { accepted } = &mut d.stage {
                *accepted = true;
            }
        });
    }
}

/// Queue a save of every download still taking payload, so what a crash makes
/// it fetch again is bounded by
/// [`DOWNLOAD_SAVE_INTERVAL`](crate::alert_loop::DOWNLOAD_SAVE_INTERVAL)
/// rather than by the half-hourly sweep.
pub(crate) fn queue_saves(state: &StateMap) {
    for d in state.downloads() {
        let Some(h) = d.handle else { continue };
        if matches!(d.stage, DownloadStage::Saving { .. }) || d.choice == Choice::Unsaved {
            // Its save was refused, or its write failed, or it would have
            // settled by now. Or it did not name the files chosen yet.
            state.queue_resume_save(h.infohash, ResumeFlags::empty());
        } else if state
            .get(&h.infohash)
            .is_some_and(|st| st.needs_save_resume || st.resume_write_failed)
        {
            state.queue_resume_save(h.infohash, ResumeFlags::ONLY_IF_MODIFIED);
        }
    }
}

/// Record that `d` was started, once resume data naming the files it was
/// started with has reached the disk.
fn settle_choice(
    d: &Download,
    state: &StateMap,
    resume: &dyn ResumeStore,
    torrents: &dyn TorrentStore,
) {
    let (Some(h), Choice::Accepted, true) = (d.handle, d.choice, d.recorded) else {
        return;
    };
    let profile = &d.profile_id;
    // Read before the failure mark, as in `settle_completed`. A write that
    // failed is made again, and accepted again.
    let pending = resume.write_pending(profile, &h.infohash);
    let saved = state
        .get(&h.infohash)
        .is_some_and(|st| st.handle == h && !st.resume_write_failed);
    if pending || !saved {
        return;
    }
    let choice = match torrents.record_selection(profile, &h.infohash, Selection::Made) {
        Ok(()) => Choice::Settled,
        Err(e) => {
            warn!(
                target: "torrentd_engine::downloads",
                profile_id = %profile,
                infohash = %h.infohash,
                error.cause = %e,
                "could not record that a download was started; a restart before that is \
                 recorded has it wait for its files to be chosen again",
            );
            // Tried again after its next save.
            Choice::Unsaved
        }
    };
    state.update_download(profile, h, |d| d.choice = choice);
}

/// Record every started download whose choice of files has reached the disk
/// ([`settle_choice`]), and end every completed one whose resume data has:
/// remove its record, then its opt-in, and count it. Nothing opts it in again.
pub(crate) fn settle_completed(
    source: &dyn AlertSource,
    state: &StateMap,
    resume: &dyn ResumeStore,
    torrents: &dyn TorrentStore,
    metrics: &dyn MetricsSink,
) {
    for d in state.downloads() {
        settle_choice(&d, state, resume, torrents);
        let (Some(h), DownloadStage::Saving { accepted: true }) = (d.handle, d.stage) else {
            continue;
        };
        let profile = &d.profile_id;
        // Read before the failure mark, which the writer sets before it lets
        // go of the write.
        let pending = resume.write_pending(profile, &h.infohash);
        let saved = state
            .get(&h.infohash)
            .is_some_and(|st| st.handle == h && st.is_finished && !st.resume_write_failed);
        let Some(engine) = source.engine_for(profile) else {
            continue;
        };
        if pending || !saved || !d.recorded || d.stopped.is_some() {
            continue;
        }
        if let Err(e) = torrents.clear_download(profile, &h.infohash) {
            warn!(
                target: "torrentd_engine::downloads",
                profile_id = %profile,
                infohash = %h.infohash,
                error.cause = %e,
                "could not remove a completed download's record; trying again",
            );
            continue;
        }
        state.forget_download(&h.infohash);
        end_opt_in(engine.as_ref(), h);
        metrics.inc_counter(
            "downloads_completed_total",
            &[("profile_id", profile.as_str())],
        );
        info!(
            target: "torrentd_engine::downloads",
            profile_id = %profile,
            infohash = %h.infohash,
            "download completed; the torrent is in upload mode for good",
        );
    }
}

#[cfg(test)]
mod tests;
