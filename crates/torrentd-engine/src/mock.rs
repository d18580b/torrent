//! `MockEngine` — drives every Layer 1 unit test that needs a
//! `TorrentEngine` without touching libtorrent.
//!
//! Capabilities (matching ):
//!   - Pre-loaded alert queue: `push_alert(...)`.
//!   - Call recorder: every trait method records a `RecordedCall` so
//!     tests assert "this op was called with these args".
//!   - Per-method error injection: `inject_error("save_resume_data",
//!     EngineError::...)` makes the next call to that op fail.
//!   - Synthetic handle issuance: `register_handle(infohash)` returns a
//!     `TorrentHandle` the test can hold and pass back through the trait.
//!   - Per-handle query data: `set_torrent_details` / `set_torrent_files` /
//!     `set_torrent_trackers` preload what the matching query returns; an
//!     unset handle gets a metadata-less default.
//!   - Session counters: `set_alert_translate_errors(n)` sets the shim's
//!     count of alerts it could not translate.
//!   - Fault injection beyond errors: `inject_panic(op)` makes the next call
//!     to that op panic, and `stall_next_pop(d)` makes the next `pop_alerts`
//!     block for `d`, which wedges whatever loop is draining it.
//!   - In-flight calls: `hold_next(op)` parks the next call to that op until
//!     the test releases it, so a test can act while the call runs.
//!
//! The daemon's `fault-injection` build layers one of these over each real
//! session so an alert drill can queue libtorrent alerts, stall the alert
//! loop, or panic a task. A long-running process calls `pop_alerts` many
//! times a second, so that build turns the call recorder off with
//! `without_recording`.
//!
//! Compiled only for this crate's tests and under the `test-support` feature,
//! which `torrentd` enables for its own tests and for `fault-injection`. A
//! release daemon carries no test double.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use dashmap::DashMap;
use libtorrent_safe::alert::AlertHeader;
use libtorrent_safe::alert::TorrentStatusView;
use libtorrent_safe::AddParams;
use libtorrent_safe::Alert;
use libtorrent_safe::AlertKind;
use libtorrent_safe::DownloadCounters;
use libtorrent_safe::FilePage;
use libtorrent_safe::InfoHash;
use libtorrent_safe::MoveFlags;
use libtorrent_safe::ResumeData;
use libtorrent_safe::ResumeFlags;
use libtorrent_safe::Settings;
use libtorrent_safe::TorrentDetails;
use libtorrent_safe::TorrentFile;
use libtorrent_safe::TorrentFlags;
use libtorrent_safe::TorrentHandle;
use libtorrent_safe::TrackerEntry;
use parking_lot::Mutex;

use crate::engine::EngineError;
use crate::engine::TorrentEngine;

/// Trait-method invocation captured by `MockEngine`.
#[derive(Debug, Clone)]
pub enum RecordedCall {
    AddTorrent(AddParamsSummary),
    AddTorrentDownload(AddParamsSummary),
    RemoveTorrent {
        handle: TorrentHandle,
        delete_files: bool,
    },
    PauseTorrent(TorrentHandle),
    ResumeTorrent(TorrentHandle),
    SetUploadLimit {
        handle: TorrentHandle,
        bytes_per_sec: i32,
    },
    SetFilePriority {
        handle: TorrentHandle,
        file_idx: i32,
        priority: u8,
    },
    SaveResumeData {
        handle: TorrentHandle,
        flags: ResumeFlags,
    },
    PopAlerts,
    PostUpdates,
    PostStats,
    ForceRecheck(TorrentHandle),
    ForceReannounce(TorrentHandle),
    UnsetFlags {
        handle: TorrentHandle,
        flags: TorrentFlags,
    },
    EnforceNoDownload(TorrentHandle),
    SetDownload {
        handle: TorrentHandle,
        enable: bool,
    },
    MoveStorage {
        handle: TorrentHandle,
        new_path: String,
        flags: MoveFlags,
    },
    /// Boxed: `Settings` is several times larger than every other variant.
    ApplySettings(Box<Settings>),
    SessionState,
    PauseSession,
    ResumeSession,
    TorrentDetails(TorrentHandle),
    TorrentFiles(TorrentHandle),
    TorrentFilesPage {
        handle: TorrentHandle,
        start: u32,
        limit: u32,
    },
    TorrentTrackers(TorrentHandle),
    Close,
}

/// Stripped-down view of `AddParams` so we can derive Clone/Debug
/// without dragging the byte buffers into every test assertion.
#[derive(Debug, Clone)]
pub enum AddParamsSummary {
    File {
        save_path: String,
        byte_len: usize,
        flags_bits: u32,
        /// The trackers, by tier, that replace the `.torrent`'s own.
        trackers: Vec<Vec<String>>,
    },
    Magnet {
        uri: String,
        save_path: String,
        flags_bits: u32,
    },
    Resume {
        byte_len: usize,
        /// Whether `.torrent` bytes were supplied to repair missing metadata.
        has_torrent: bool,
        save_path: Option<String>,
        /// Set on top of the resume data's own flags.
        flags_set: u32,
        /// Cleared from them, after `flags_set`.
        flags_clear: u32,
    },
}

impl AddParamsSummary {
    /// The flags the add asserts: `flags` for a `.torrent` or magnet add,
    /// `flags_set` for a resume add.
    pub fn flags_set(&self) -> TorrentFlags {
        TorrentFlags::from_bits_retain(match self {
            Self::File { flags_bits, .. } | Self::Magnet { flags_bits, .. } => *flags_bits,
            Self::Resume { flags_set, .. } => *flags_set,
        })
    }

    /// The flags the add clears from what it starts from: nothing for a
    /// `.torrent` or magnet add, which starts from no flags at all.
    pub fn flags_clear(&self) -> TorrentFlags {
        match self {
            Self::File { .. } | Self::Magnet { .. } => TorrentFlags::empty(),
            Self::Resume { flags_clear, .. } => TorrentFlags::from_bits_retain(*flags_clear),
        }
    }

    /// Whether the add, as the caller asked for it, leaves the torrent in
    /// upload mode with no [`crate::policy::forbidden`] flag in force whatever
    /// its resume data carried.
    pub fn forbids_downloading(&self) -> bool {
        let forbidden = crate::policy::forbidden();
        self.flags_set().contains(TorrentFlags::UPLOAD_MODE)
            && !self.flags_set().intersects(forbidden)
            && match self {
                Self::Resume { .. } => self.flags_clear().contains(forbidden),
                Self::File { .. } | Self::Magnet { .. } => true,
            }
    }
}

impl From<&AddParams> for AddParamsSummary {
    fn from(p: &AddParams) -> Self {
        match p {
            AddParams::File {
                save_path,
                bytes,
                flags,
                trackers,
            } => AddParamsSummary::File {
                save_path: save_path.clone(),
                byte_len: bytes.len(),
                flags_bits: flags.bits(),
                trackers: trackers.clone(),
            },
            AddParams::Magnet {
                uri,
                save_path,
                flags,
            } => AddParamsSummary::Magnet {
                uri: uri.clone(),
                save_path: save_path.clone(),
                flags_bits: flags.bits(),
            },
            AddParams::Resume {
                bytes,
                torrent,
                save_path,
                flags_set,
                flags_clear,
            } => AddParamsSummary::Resume {
                byte_len: bytes.len(),
                has_torrent: torrent.as_ref().is_some_and(|t| !t.is_empty()),
                save_path: save_path.clone(),
                flags_set: flags_set.bits(),
                flags_clear: flags_clear.bits(),
            },
        }
    }
}

/// How long [`HeldCall::wait_entered`] waits for its call: far above the
/// milliseconds a call the code makes takes to reach, and far below the
/// per-mutant time limit cargo-mutants sets.
pub const HELD_CALL_BOUND: Duration = Duration::from_secs(30);

/// A call [`MockEngine::hold_next`] parked. Dropping it releases the call.
#[derive(Debug)]
pub struct HeldCall {
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
}

impl HeldCall {
    /// Block until the held call has been reached, panicking where it is not
    /// within [`HELD_CALL_BOUND`]. Unbounded, code that never makes the call
    /// (a mutant that pauses nothing, or a thread that already panicked)
    /// hung the test until cargo-mutants' time limit, which reports the
    /// mutant as timed out rather than caught.
    pub fn wait_entered(&self) {
        match self.entered.recv_timeout(HELD_CALL_BOUND) {
            Ok(()) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("the held call was not reached within {HELD_CALL_BOUND:?}")
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("the engine was dropped before the held call was reached")
            }
        }
    }

    /// Let the held call go on.
    pub fn release(&self) {
        // ignore-result: an engine already dropped has no held call to free.
        let _ = self.release.send(());
    }
}

#[derive(Debug)]
pub struct MockEngine {
    alerts: Mutex<VecDeque<Alert>>,
    /// When set, the alert queue holds at most this many alerts and drops the
    /// rest, reporting them on the next `pop_alerts` as one
    /// `Alert::AlertsDropped` — libtorrent's `alert_queue_size` behaviour.
    alert_capacity: Mutex<Option<usize>>,
    /// Types dropped since the last `pop_alerts`, as libtorrent's bitset.
    dropped_bits: Mutex<[u64; 2]>,
    calls: Mutex<Vec<RecordedCall>>,
    next_handle_id: AtomicU64,
    /// `op_name` → fixed error to return on the next call to that op.
    error_inject: DashMap<&'static str, EngineError>,
    /// Ops whose next call panics.
    panic_inject: DashMap<&'static str, ()>,
    /// How long the next `pop_alerts` blocks before draining.
    stall: Mutex<Option<Duration>>,
    /// Ops whose next call signals it was reached, then parks until the
    /// [`HeldCall`] releases it or is dropped.
    holds: DashMap<&'static str, (mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>)>,
    /// When clear, `calls()` stays empty. On by default.
    recording: AtomicBool,
    /// infohash → handle, so add/remove are consistent across calls.
    handles: DashMap<InfoHash, TorrentHandle>,
    /// When set, every successful `save_resume_data(h, _)` immediately
    /// pushes a synthetic `Alert::SaveResumeData` for `h` so callers can
    /// drive the alert loop's shutdown coordinator without orchestrating
    /// alerts manually. Defaults to off — tests that want full control
    /// keep their own alert script.
    auto_save_resume: AtomicBool,
    /// When set, `force_recheck` / `move_storage` synthesize their completion
    /// alert immediately, mirroring libtorrent's async behaviour.
    auto_check: AtomicBool,
    /// When set, every successful `add_torrent` queues the
    /// `Alert::AddTorrent` libtorrent posts for it.
    add_alerts: AtomicBool,
    /// infohash → what `torrent_details` returns. Unset: `default_details`.
    details: DashMap<InfoHash, TorrentDetails>,
    /// infohash → what `torrent_files` returns. Unset: `None` (no metadata).
    files: DashMap<InfoHash, Option<Vec<TorrentFile>>>,
    /// The most file entries one `torrent_files` or `torrent_files_page`
    /// call has copied out, which the real session copies under its lock.
    largest_files_copy: AtomicUsize,
    /// infohash → what `torrent_trackers` returns. Unset: empty.
    trackers: DashMap<InfoHash, Vec<TrackerEntry>>,
    /// infohash → the status `torrent_statuses` reports for it. Unset: the
    /// torrent is left out.
    statuses: DashMap<InfoHash, TorrentStatusView>,
    /// infohash → what `moving_storage` returns. Unset: `false`, no move.
    moving: DashMap<InfoHash, bool>,
    /// infohash → what `download_counters` returns. Unset: all zero.
    counters: DashMap<InfoHash, DownloadCounters>,
    /// The torrents `add_torrent_download` opted in, less those
    /// `enforce_no_download` has put back, as the shim records them.
    opted_in: DashMap<TorrentHandle, ()>,
    /// Whether `pause_session` is in force.
    session_paused: AtomicBool,
    /// What `alert_translate_errors` returns. See
    /// [`MockEngine::set_alert_translate_errors`].
    translate_errors: AtomicU64,
}

impl Default for MockEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MockEngine {
    pub fn new() -> Self {
        Self {
            alerts: Mutex::new(VecDeque::new()),
            alert_capacity: Mutex::new(None),
            dropped_bits: Mutex::new([0; 2]),
            calls: Mutex::new(Vec::new()),
            next_handle_id: AtomicU64::new(1),
            error_inject: DashMap::new(),
            panic_inject: DashMap::new(),
            stall: Mutex::new(None),
            holds: DashMap::new(),
            recording: AtomicBool::new(true),
            handles: DashMap::new(),
            auto_save_resume: AtomicBool::new(false),
            auto_check: AtomicBool::new(false),
            add_alerts: AtomicBool::new(false),
            details: DashMap::new(),
            files: DashMap::new(),
            largest_files_copy: AtomicUsize::new(0),
            trackers: DashMap::new(),
            statuses: DashMap::new(),
            moving: DashMap::new(),
            counters: DashMap::new(),
            opted_in: DashMap::new(),
            session_paused: AtomicBool::new(false),
            translate_errors: AtomicU64::new(0),
        }
    }

    /// Record no calls. For a mock that lives as long as a process, where the
    /// recorder would otherwise grow with every `pop_alerts`.
    pub fn without_recording(self) -> Self {
        self.recording.store(false, Ordering::SeqCst);
        self
    }

    /// Make every successful save_resume_data call enqueue a synthetic
    /// SaveResumeData alert for the same handle. Mirrors what libtorrent
    /// does asynchronously; useful for shutdown-coordinator tests.
    pub fn with_auto_save_resume(self, on: bool) -> Self {
        self.auto_save_resume.store(on, Ordering::SeqCst);
        self
    }
    pub fn set_auto_save_resume(&self, on: bool) {
        self.auto_save_resume.store(on, Ordering::SeqCst);
    }

    /// Synthesize `TorrentChecked` / `StorageMoved` completions.
    pub fn with_auto_check(self, on: bool) -> Self {
        self.auto_check.store(on, Ordering::SeqCst);
        self
    }
    pub fn set_auto_check(&self, on: bool) {
        self.auto_check.store(on, Ordering::SeqCst);
    }

    /// Queue an `AddTorrent` alert for every successful `add_torrent`, as
    /// libtorrent does, subject to the alert capacity like any other alert.
    pub fn with_add_alerts(self, on: bool) -> Self {
        self.add_alerts.store(on, Ordering::SeqCst);
        self
    }

    // --- test fixture helpers -----------------------------------------------

    /// Bound the alert queue at `n`, dropping what overflows it the way
    /// libtorrent does: silently, reported afterwards only as a bitset of the
    /// alert *types* lost. Saves and adds are the types mapped to their real
    /// bits (37/38 and 67, `alert_types.hpp`); any other lost type sets bit 0.
    pub fn with_alert_capacity(self, n: usize) -> Self {
        *self.alert_capacity.lock() = Some(n);
        self
    }

    /// Queue an alert that the next `pop_alerts` call will surface.
    pub fn push_alert(&self, a: Alert) {
        let mut q = self.alerts.lock();
        if self.alert_capacity.lock().is_some_and(|cap| q.len() >= cap) {
            let bit: u32 = match a.kind() {
                AlertKind::SaveResumeData => 37,
                AlertKind::SaveResumeDataFailed => 38,
                AlertKind::AddTorrent => 67,
                _ => 0,
            };
            self.dropped_bits.lock()[(bit / 64) as usize] |= 1u64 << (bit % 64);
            return;
        }
        q.push_back(a);
    }

    pub fn push_alerts(&self, alerts: impl IntoIterator<Item = Alert>) {
        let mut g = self.alerts.lock();
        for a in alerts {
            g.push_back(a);
        }
    }

    /// Inject a one-shot error for a specific trait method (by name).
    /// Recognized op names: `add_torrent`, `remove_torrent`, `pause_torrent`,
    /// `resume_torrent`, `save_resume_data`, `apply_settings`, `session_state`,
    /// `torrent_details`, `torrent_files`, `torrent_trackers` — in fact any
    /// trait method's name except `pop_alerts` / `post_updates` / `post_stats`.
    pub fn inject_error(&self, op: &'static str, err: EngineError) {
        self.error_inject.insert(op, err);
    }

    /// Make the next call to `op` panic, with a message naming it. Takes the
    /// same op names as `inject_error`, and is checked before them.
    pub fn inject_panic(&self, op: &'static str) {
        self.panic_inject.insert(op, ());
    }

    /// Make the next `pop_alerts` block for `d` before it drains the queue.
    /// A later call replaces an armed stall that has not been taken yet.
    pub fn stall_next_pop(&self, d: Duration) {
        *self.stall.lock() = Some(d);
    }

    /// Park the next call to `op` until the returned [`HeldCall`] releases
    /// it (or is dropped). Takes the same op names as `inject_error`, and is
    /// taken before them, so a held call can still fail once released.
    pub fn hold_next(&self, op: &'static str) -> HeldCall {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        self.holds.insert(op, (entered_tx, Mutex::new(release_rx)));
        HeldCall {
            entered: entered_rx,
            release: release_tx,
        }
    }

    pub fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().clone()
    }

    /// Pre-register a handle so `add_torrent`/lookups behave consistently.
    pub fn register_handle(&self, ih: InfoHash) -> TorrentHandle {
        if let Some(h) = self.handles.get(&ih) {
            return *h;
        }
        let id = self.next_handle_id.fetch_add(1, Ordering::SeqCst);
        let h = TorrentHandle { id, infohash: ih };
        self.handles.insert(ih, h);
        h
    }

    pub fn handle_count(&self) -> usize {
        self.handles.len()
    }

    /// What `alert_translate_errors` returns from now on: the shim's count of
    /// alerts it popped and could not translate. A test raises it to model
    /// alerts lost that way.
    pub fn set_alert_translate_errors(&self, n: u64) {
        self.translate_errors.store(n, Ordering::SeqCst);
    }

    /// What `torrent_details(h)` returns from now on.
    pub fn set_torrent_details(&self, h: TorrentHandle, details: TorrentDetails) {
        self.details.insert(h.infohash, details);
    }

    /// What `moving_storage(h)` returns from now on: whether libtorrent is
    /// still moving the torrent's storage.
    pub fn set_moving_storage(&self, h: TorrentHandle, moving: bool) {
        self.moving.insert(h.infohash, moving);
    }

    /// What `torrent_files(h)` returns from now on; `None` models a torrent
    /// whose metadata has not arrived.
    pub fn set_torrent_files(&self, h: TorrentHandle, files: Option<Vec<TorrentFile>>) {
        self.files.insert(h.infohash, files);
    }

    /// The most file entries any one `torrent_files` or `torrent_files_page`
    /// call has returned so far: what a real session would have copied
    /// while holding its lock.
    pub fn largest_files_copy(&self) -> usize {
        self.largest_files_copy.load(Ordering::SeqCst)
    }

    /// What `torrent_trackers(h)` returns from now on.
    pub fn set_torrent_trackers(&self, h: TorrentHandle, trackers: Vec<TrackerEntry>) {
        self.trackers.insert(h.infohash, trackers);
    }

    /// What `torrent_statuses` reports for `status.handle` from now on, for
    /// as long as the mock holds that handle.
    pub fn set_torrent_status(&self, status: TorrentStatusView) {
        self.statuses.insert(status.handle.infohash, status);
    }

    /// What `download_counters` returns for `h` from now on.
    pub fn set_download_counters(&self, h: TorrentHandle, counters: DownloadCounters) {
        self.counters.insert(h.infohash, counters);
    }

    /// What `torrent_details` returns for a handle nothing was preloaded for:
    /// a torrent that has no metadata yet, saved at `/`.
    pub fn default_details() -> TorrentDetails {
        TorrentDetails {
            name: None,
            has_metadata: false,
            total_size: None,
            save_path: "/".to_string(),
            upload_limit: None,
            added_at: None,
        }
    }

    // --- internal -----------------------------------------------------------

    fn add(&self, params: AddParams) -> Result<TorrentHandle, EngineError> {
        // The key the params name where libtorrent can read one, as the real
        // session reports it (`libtorrent_safe::add_info_hashes`), so a
        // caller comparing the handle's infohash with the one it filed the
        // torrent under sees what it would see live. Otherwise synthesized
        // from the params' bytes; tests that need a specific infohash should
        // pre-register via `register_handle` and push their own AddTorrent
        // alert.
        //
        // Resume data libtorrent cannot read — not bencode, or with a
        // `.torrent` naming another torrent than it does — is refused by the
        // real session's add, so it is refused here too rather than given a
        // handle a live daemon would never have had.
        let named = match libtorrent_safe::add_info_hashes(&params) {
            Ok(read) => read.hashes.key(),
            Err(e) if matches!(params, AddParams::Resume { .. }) => return Err(e.into()),
            Err(_) => None,
        };
        let ih = named.unwrap_or_else(|| {
            let bytes = match &params {
                AddParams::Resume { bytes, .. } | AddParams::File { bytes, .. } => bytes.as_slice(),
                AddParams::Magnet { uri, .. } => uri.as_bytes(),
            };
            let mut buf = [0u8; 20];
            for (i, b) in bytes.iter().take(20).enumerate() {
                buf[i] = *b;
            }
            InfoHash(buf)
        });
        let h = self.register_handle(ih);
        if self.add_alerts.load(Ordering::SeqCst) {
            self.push_alert(Alert::AddTorrent {
                hdr: AlertHeader {
                    kind: AlertKind::AddTorrent,
                    infohash: Some(ih),
                    handle: Some(h),
                    timestamp_us: 0,
                },
                error_code: 0,
                message: None,
            });
        }
        Ok(h)
    }

    fn record(&self, c: RecordedCall) {
        if self.recording.load(Ordering::SeqCst) {
            self.calls.lock().push(c);
        }
    }

    fn check_error(&self, op: &'static str) -> Result<(), EngineError> {
        if let Some((_, (entered, release))) = self.holds.remove(op) {
            // ignore-result: a dropped `HeldCall` waits for nobody.
            let _ = entered.send(());
            // Returns on a release and on a dropped `HeldCall` alike.
            // ignore-result: both mean the call goes on.
            let _ = release.lock().recv();
        }
        if self.panic_inject.remove(op).is_some() {
            panic!("mock injected panic on `{op}`");
        }
        if let Some((_, err)) = self.error_inject.remove(op) {
            return Err(err);
        }
        Ok(())
    }
}

impl TorrentEngine for MockEngine {
    fn add_torrent(&self, params: AddParams) -> Result<TorrentHandle, EngineError> {
        self.record(RecordedCall::AddTorrent((&params).into()));
        self.check_error("add_torrent")?;
        self.add(params)
    }

    fn add_torrent_download(&self, params: AddParams) -> Result<TorrentHandle, EngineError> {
        self.record(RecordedCall::AddTorrentDownload((&params).into()));
        self.check_error("add_torrent_download")?;
        let h = self.add(params)?;
        self.opted_in.insert(h, ());
        Ok(h)
    }

    fn remove_torrent(&self, h: TorrentHandle, delete_files: bool) -> Result<(), EngineError> {
        self.record(RecordedCall::RemoveTorrent {
            handle: h,
            delete_files,
        });
        self.check_error("remove_torrent")?;
        self.handles.remove(&h.infohash);
        Ok(())
    }

    fn pause_torrent(&self, h: TorrentHandle) -> Result<(), EngineError> {
        self.record(RecordedCall::PauseTorrent(h));
        self.check_error("pause_torrent")
    }

    fn resume_torrent(&self, h: TorrentHandle) -> Result<(), EngineError> {
        self.record(RecordedCall::ResumeTorrent(h));
        self.check_error("resume_torrent")
    }

    fn set_upload_limit(&self, h: TorrentHandle, bytes_per_sec: i32) -> Result<(), EngineError> {
        self.record(RecordedCall::SetUploadLimit {
            handle: h,
            bytes_per_sec,
        });
        self.check_error("set_upload_limit")
    }

    fn set_file_priority(
        &self,
        h: TorrentHandle,
        file_idx: i32,
        priority: u8,
    ) -> Result<(), EngineError> {
        self.record(RecordedCall::SetFilePriority {
            handle: h,
            file_idx,
            priority,
        });
        self.check_error("set_file_priority")
    }

    fn save_resume_data(&self, h: TorrentHandle, flags: ResumeFlags) -> Result<(), EngineError> {
        self.record(RecordedCall::SaveResumeData { handle: h, flags });
        self.check_error("save_resume_data")?;
        if self.auto_save_resume.load(Ordering::SeqCst) {
            self.push_alert(Alert::SaveResumeData {
                hdr: AlertHeader {
                    kind: AlertKind::SaveResumeData,
                    infohash: Some(h.infohash),
                    handle: Some(h),
                    timestamp_us: 0,
                },
                data: ResumeData::new(Vec::new()),
            });
        }
        Ok(())
    }

    fn force_recheck(&self, h: TorrentHandle) -> Result<(), EngineError> {
        self.record(RecordedCall::ForceRecheck(h));
        self.check_error("force_recheck")?;
        if self.auto_check.load(Ordering::SeqCst) {
            self.push_alert(Alert::TorrentChecked {
                hdr: AlertHeader {
                    kind: AlertKind::TorrentChecked,
                    infohash: Some(h.infohash),
                    handle: Some(h),
                    timestamp_us: 0,
                },
            });
        }
        Ok(())
    }

    fn force_reannounce(&self, h: TorrentHandle) -> Result<(), EngineError> {
        self.record(RecordedCall::ForceReannounce(h));
        self.check_error("force_reannounce")
    }

    fn unset_flags(&self, h: TorrentHandle, flags: TorrentFlags) -> Result<(), EngineError> {
        self.record(RecordedCall::UnsetFlags { handle: h, flags });
        self.check_error("unset_flags")?;
        // The session refuses every bit but the discovery guards; so does
        // the mock, so a test cannot pass on a call production would refuse.
        let clearable =
            TorrentFlags::DISABLE_PEX | TorrentFlags::DISABLE_DHT | TorrentFlags::DISABLE_LSD;
        if !clearable.contains(flags) {
            return Err(EngineError::Safe(libtorrent_safe::Error::InvalidInput(
                "only DISABLE_PEX, DISABLE_DHT and DISABLE_LSD can be cleared",
            )));
        }
        Ok(())
    }

    fn enforce_no_download(&self, h: TorrentHandle) -> Result<(), EngineError> {
        self.record(RecordedCall::EnforceNoDownload(h));
        self.check_error("enforce_no_download")?;
        self.opted_in.remove(&h);
        Ok(())
    }

    /// Refuses to enable a torrent that has not opted in, as the shim does.
    fn set_download(&self, h: TorrentHandle, enable: bool) -> Result<(), EngineError> {
        self.record(RecordedCall::SetDownload { handle: h, enable });
        self.check_error("set_download")?;
        if enable && !self.opted_in.contains_key(&h) {
            return Err(EngineError::Safe(libtorrent_safe::Error::TorrentNotFound(
                h.infohash,
            )));
        }
        Ok(())
    }

    /// What `set_download_counters` preloaded. Not recorded: it is a query.
    fn download_counters(&self, h: TorrentHandle) -> Result<DownloadCounters, EngineError> {
        self.check_error("download_counters")?;
        Ok(self
            .counters
            .get(&h.infohash)
            .map_or_else(Default::default, |c| *c))
    }

    fn move_storage(
        &self,
        h: TorrentHandle,
        new_path: &str,
        flags: MoveFlags,
    ) -> Result<(), EngineError> {
        self.record(RecordedCall::MoveStorage {
            handle: h,
            new_path: new_path.to_string(),
            flags,
        });
        self.check_error("move_storage")?;
        if self.auto_check.load(Ordering::SeqCst) {
            self.push_alert(Alert::StorageMoved {
                hdr: AlertHeader {
                    kind: AlertKind::StorageMoved,
                    infohash: Some(h.infohash),
                    handle: Some(h),
                    timestamp_us: 0,
                },
                path: new_path.to_string(),
            });
        }
        Ok(())
    }

    fn pop_alerts(&self) -> Vec<Alert> {
        self.record(RecordedCall::PopAlerts);
        // Taken out of the lock before sleeping, so arming another stall or
        // queueing an alert does not wait out this one.
        let stall = self.stall.lock().take();
        if let Some(d) = stall {
            std::thread::sleep(d);
        }
        let mut out: Vec<Alert> = self.alerts.lock().drain(..).collect();
        let bits = std::mem::take(&mut *self.dropped_bits.lock());
        if bits != [0; 2] {
            out.push(Alert::AlertsDropped {
                hdr: AlertHeader {
                    kind: AlertKind::AlertsDropped,
                    infohash: None,
                    handle: None,
                    timestamp_us: 0,
                },
                bits,
            });
        }
        out
    }

    fn post_updates(&self) {
        self.record(RecordedCall::PostUpdates);
    }
    fn post_stats(&self) {
        self.record(RecordedCall::PostStats);
    }

    fn apply_settings(&self, settings: &Settings) -> Result<(), EngineError> {
        self.record(RecordedCall::ApplySettings(Box::new(settings.clone())));
        self.check_error("apply_settings")
    }

    fn session_state(&self) -> Result<Vec<u8>, EngineError> {
        self.record(RecordedCall::SessionState);
        self.check_error("session_state")?;
        Ok(Vec::new())
    }

    fn pause_session(&self) -> Result<(), EngineError> {
        self.record(RecordedCall::PauseSession);
        self.check_error("pause_session")?;
        self.session_paused.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn resume_session(&self) -> Result<(), EngineError> {
        self.record(RecordedCall::ResumeSession);
        self.check_error("resume_session")?;
        self.session_paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn session_paused(&self) -> Result<bool, EngineError> {
        self.check_error("session_paused")?;
        Ok(self.session_paused.load(Ordering::SeqCst))
    }

    fn torrent_details(&self, h: TorrentHandle) -> Result<TorrentDetails, EngineError> {
        self.record(RecordedCall::TorrentDetails(h));
        self.check_error("torrent_details")?;
        Ok(self
            .details
            .get(&h.infohash)
            .map(|d| d.clone())
            .unwrap_or_else(Self::default_details))
    }

    /// What `set_moving_storage` last said for `h`, `false` where nothing
    /// did. Not recorded: it is a query.
    fn moving_storage(&self, h: TorrentHandle) -> Result<bool, EngineError> {
        self.check_error("moving_storage")?;
        Ok(self.moving.get(&h.infohash).is_some_and(|m| *m))
    }

    fn torrent_files(&self, h: TorrentHandle) -> Result<Option<Vec<TorrentFile>>, EngineError> {
        self.record(RecordedCall::TorrentFiles(h));
        self.check_error("torrent_files")?;
        let files = self.files.get(&h.infohash).and_then(|f| f.clone());
        let copied = files.as_ref().map_or(0, Vec::len);
        self.largest_files_copy.fetch_max(copied, Ordering::SeqCst);
        Ok(files)
    }

    /// Pages what `set_torrent_files` preloaded, by position. Shares
    /// `torrent_files`'s op name for `inject_error`, `inject_panic` and
    /// `hold_next`: both are the one session query.
    fn torrent_files_page(
        &self,
        h: TorrentHandle,
        start: u32,
        limit: u32,
    ) -> Result<Option<FilePage>, EngineError> {
        self.record(RecordedCall::TorrentFilesPage {
            handle: h,
            start,
            limit,
        });
        self.check_error("torrent_files")?;
        let Some(entry) = self.files.get(&h.infohash) else {
            return Ok(None);
        };
        let Some(all) = entry.as_ref() else {
            return Ok(None);
        };
        let first = (start as usize).min(all.len());
        let end = first.saturating_add(limit as usize).min(all.len());
        let files = all[first..end].to_vec();
        self.largest_files_copy
            .fetch_max(files.len(), Ordering::SeqCst);
        Ok(Some(FilePage {
            total: u32::try_from(all.len()).unwrap_or(u32::MAX),
            files,
        }))
    }

    fn torrent_trackers(&self, h: TorrentHandle) -> Result<Vec<TrackerEntry>, EngineError> {
        self.record(RecordedCall::TorrentTrackers(h));
        self.check_error("torrent_trackers")?;
        Ok(self
            .trackers
            .get(&h.infohash)
            .map(|t| t.clone())
            .unwrap_or_default())
    }

    /// Every handle `add_torrent` or `register_handle` issued that
    /// `remove_torrent` has not taken back. Not recorded: it is a query.
    fn torrents(&self) -> Result<Vec<TorrentHandle>, EngineError> {
        self.check_error("torrents")?;
        Ok(self.handles.iter().map(|e| *e.value()).collect())
    }

    /// The status `set_torrent_status` gave each handle the mock still
    /// holds; a held handle with none set is left out. Not recorded: it is a
    /// query.
    fn torrent_statuses(&self) -> Result<Vec<TorrentStatusView>, EngineError> {
        self.check_error("torrent_statuses")?;
        Ok(self
            .statuses
            .iter()
            .filter(|s| self.handles.get(s.key()).is_some_and(|h| *h == s.handle))
            .map(|s| s.value().clone())
            .collect())
    }

    /// What `set_alert_translate_errors` last set. Not recorded: the alert
    /// loop asks after every drain.
    fn alert_translate_errors(&self) -> u64 {
        self.translate_errors.load(Ordering::SeqCst)
    }

    fn close(&self) {
        self.record(RecordedCall::Close);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn pop_alerts_returns_pushed_alerts_in_order() {
        let m = MockEngine::new();
        let hdr = libtorrent_safe::alert::AlertHeader {
            kind: libtorrent_safe::AlertKind::TorrentFinished,
            infohash: Some(InfoHash([0u8; 20])),
            handle: None,
            timestamp_us: 0,
        };
        m.push_alert(Alert::TorrentFinished { hdr: hdr.clone() });
        m.push_alert(Alert::TorrentFinished { hdr });
        let drained = m.pop_alerts();
        assert_eq!(drained.len(), 2);
        assert!(m.pop_alerts().is_empty());
    }

    /// Issue #412: an add reports the key its params name where libtorrent
    /// can read one, as a real session does, and a synthesized one otherwise.
    #[test]
    fn add_torrent_reports_the_key_the_params_name() {
        let m = MockEngine::new();
        let v1 = [0x11u8; 20];
        let mut resume = b"d11:file-format22:libtorrent resume file12:file-versioni1e".to_vec();
        resume.extend_from_slice(b"9:info-hash20:");
        resume.extend_from_slice(&v1);
        resume.extend_from_slice(b"9:save_path4:/tmpe");
        let h = m.add_torrent(AddParams::resume(resume)).unwrap();
        assert_eq!(h.infohash, InfoHash(v1));

        let h = m
            .add_torrent(AddParams::Magnet {
                uri: format!("magnet:?xt=urn:btih:{}", "22".repeat(20)),
                save_path: "/tmp".into(),
                flags: libtorrent_safe::TorrentFlags::empty(),
            })
            .unwrap();
        assert_eq!(h.infohash, InfoHash([0x22u8; 20]));

        // A `.torrent` that is not bencode: the first 20 bytes.
        let h = m
            .add_torrent(AddParams::File {
                bytes: b"0123456789abcdefghijKLMN".to_vec(),
                save_path: "/tmp".into(),
                flags: libtorrent_safe::TorrentFlags::empty(),
                trackers: vec![],
            })
            .unwrap();
        assert_eq!(h.infohash, InfoHash(*b"0123456789abcdefghij"));
    }

    /// Real libtorrent refuses resume data it cannot decode, so the mock does
    /// too, and gives the bytes no handle.
    #[test]
    fn add_torrent_refuses_resume_data_that_is_not_bencode() {
        let m = MockEngine::new();
        let err = m
            .add_torrent(AddParams::resume(b"0123456789abcdefghijKLMN".to_vec()))
            .unwrap_err();
        assert!(matches!(err, EngineError::Safe(_)), "{err:?}");
        assert_eq!(m.handle_count(), 0);
        assert!(m.pop_alerts().is_empty(), "no add alert for a refused add");
    }

    #[test]
    fn inject_error_fires_once() {
        let m = MockEngine::new();
        let h = m.register_handle(InfoHash([1u8; 20]));
        m.inject_error("save_resume_data", EngineError::Shutdown);
        assert!(m
            .save_resume_data(h, ResumeFlags::ONLY_IF_MODIFIED)
            .is_err());
        // Second call: error consumed, succeeds.
        assert!(m.save_resume_data(h, ResumeFlags::ONLY_IF_MODIFIED).is_ok());
    }

    #[test]
    fn calls_recorder_captures_in_order() {
        let m = MockEngine::new();
        let h = m.register_handle(InfoHash([2u8; 20]));
        m.pause_torrent(h).unwrap();
        m.resume_torrent(h).unwrap();
        m.post_updates();
        let calls = m.calls();
        assert!(matches!(calls[0], RecordedCall::PauseTorrent(_)));
        assert!(matches!(calls[1], RecordedCall::ResumeTorrent(_)));
        assert!(matches!(calls[2], RecordedCall::PostUpdates));
    }

    #[test]
    fn inject_panic_panics_once_naming_the_op() {
        let m = MockEngine::new();
        m.inject_panic("apply_settings");
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            m.apply_settings(&Settings::default())
        }))
        .expect_err("the armed call panics");
        let msg = err.downcast_ref::<String>().cloned().unwrap_or_default();
        assert!(msg.contains("apply_settings"), "{msg}");
        assert!(m.apply_settings(&Settings::default()).is_ok());
    }

    #[test]
    fn a_stall_blocks_one_pop_then_drains_what_was_queued() {
        let m = MockEngine::new();
        m.push_alert(Alert::TorrentFinished {
            hdr: AlertHeader {
                kind: AlertKind::TorrentFinished,
                infohash: Some(InfoHash([3u8; 20])),
                handle: None,
                timestamp_us: 0,
            },
        });
        m.stall_next_pop(Duration::from_millis(150));
        let started = std::time::Instant::now();
        assert_eq!(m.pop_alerts().len(), 1);
        assert!(started.elapsed() >= Duration::from_millis(150));
        let started = std::time::Instant::now();
        assert!(m.pop_alerts().is_empty());
        assert!(started.elapsed() < Duration::from_millis(150));
    }

    #[test]
    fn torrent_queries_default_to_a_metadata_less_torrent() {
        let m = MockEngine::new();
        let h = m.register_handle(InfoHash([4u8; 20]));
        assert_eq!(m.torrent_details(h).unwrap(), MockEngine::default_details());
        assert_eq!(m.torrent_details(h).unwrap().save_path, "/");
        assert_eq!(m.torrent_files(h).unwrap(), None);
        assert!(m.torrent_trackers(h).unwrap().is_empty());
        let calls = m.calls();
        assert!(matches!(calls[0], RecordedCall::TorrentDetails(c) if c == h));
        assert!(matches!(calls[2], RecordedCall::TorrentFiles(c) if c == h));
        assert!(matches!(calls[3], RecordedCall::TorrentTrackers(c) if c == h));
    }

    #[test]
    fn torrent_queries_return_preloaded_data_per_handle() {
        let m = MockEngine::new();
        let a = m.register_handle(InfoHash([5u8; 20]));
        let b = m.register_handle(InfoHash([6u8; 20]));
        let details = TorrentDetails {
            name: Some("a".into()),
            has_metadata: true,
            total_size: Some(10),
            save_path: "/srv/a".into(),
            upload_limit: Some(1000),
            added_at: Some(1_700_000_000),
        };
        let files = vec![TorrentFile {
            index: 0,
            path: "a/x".into(),
            size: 10,
            downloaded: 10,
            priority: 4,
        }];
        let trackers = vec![TrackerEntry {
            url: "http://t/announce".into(),
            tier: 0,
            verified: true,
            updating: false,
            working: true,
            fails: 0,
            message: None,
            last_error: None,
            next_announce: Some(1_700_000_900),
            scrape_complete: Some(3),
            scrape_incomplete: None,
        }];
        m.set_torrent_details(a, details.clone());
        m.set_torrent_files(a, Some(files.clone()));
        m.set_torrent_trackers(a, trackers.clone());

        assert_eq!(m.torrent_details(a).unwrap(), details);
        assert_eq!(m.torrent_files(a).unwrap(), Some(files));
        assert_eq!(m.torrent_trackers(a).unwrap(), trackers);
        // Another handle still gets the defaults.
        assert_eq!(m.torrent_details(b).unwrap(), MockEngine::default_details());
        assert_eq!(m.torrent_files(b).unwrap(), None);
        assert!(m.torrent_trackers(b).unwrap().is_empty());

        // Preloading `None` models metadata that has not arrived.
        m.set_torrent_files(a, None);
        assert_eq!(m.torrent_files(a).unwrap(), None);
    }

    #[test]
    fn a_file_page_copies_only_its_slice_and_reports_the_total() {
        let m = MockEngine::new();
        let h = m.register_handle(InfoHash([8u8; 20]));
        assert_eq!(m.torrent_files_page(h, 0, 10).unwrap(), None);
        let files: Vec<TorrentFile> = (0..25)
            .map(|i| TorrentFile {
                index: i,
                path: format!("d/f{i}"),
                size: 1,
                downloaded: 0,
                priority: 4,
            })
            .collect();
        m.set_torrent_files(h, Some(files.clone()));

        let page = m.torrent_files_page(h, 20, 10).unwrap().unwrap();
        assert_eq!(page.total, 25);
        assert_eq!(page.files, files[20..]);
        let count = m.torrent_files_page(h, 0, 0).unwrap().unwrap();
        assert_eq!((count.total, count.files.len()), (25, 0));
        let past = m
            .torrent_files_page(h, u32::MAX, u32::MAX)
            .unwrap()
            .unwrap();
        assert_eq!((past.total, past.files.len()), (25, 0));
        assert_eq!(m.largest_files_copy(), 5);
        assert!(matches!(
            m.calls()[1],
            RecordedCall::TorrentFilesPage { handle, start: 20, limit: 10 } if handle == h
        ));
        // The whole list is the largest copy once it is read.
        m.torrent_files(h).unwrap();
        assert_eq!(m.largest_files_copy(), 25);
        // Shares `torrent_files`'s injection.
        m.inject_error("torrent_files", EngineError::Shutdown);
        assert!(matches!(
            m.torrent_files_page(h, 0, 1),
            Err(EngineError::Shutdown)
        ));
    }

    #[test]
    fn torrent_query_errors_inject_once_per_op() {
        let m = MockEngine::new();
        let h = m.register_handle(InfoHash([7u8; 20]));
        m.inject_error("torrent_details", EngineError::Shutdown);
        m.inject_error("torrent_files", EngineError::UnknownHandle(h.infohash));
        m.inject_error(
            "torrent_trackers",
            EngineError::Safe(libtorrent_safe::Error::TorrentNotFound(h.infohash)),
        );
        assert!(matches!(m.torrent_details(h), Err(EngineError::Shutdown)));
        assert!(matches!(
            m.torrent_files(h),
            Err(EngineError::UnknownHandle(_))
        ));
        assert!(matches!(
            m.torrent_trackers(h),
            Err(EngineError::Safe(libtorrent_safe::Error::TorrentNotFound(
                _
            )))
        ));
        assert!(m.torrent_details(h).is_ok());
        assert!(m.torrent_files(h).is_ok());
        assert!(m.torrent_trackers(h).is_ok());
    }

    #[test]
    fn without_recording_keeps_no_calls() {
        let m = MockEngine::new().without_recording();
        m.pop_alerts();
        m.post_updates();
        assert!(m.calls().is_empty());
    }

    /// `forbids_downloading` is what the daemon's no-download tests assert of
    /// every add, so each of its three conditions must be able to fail it.
    #[test]
    fn an_add_forbids_downloading_only_with_upload_mode_and_nothing_forbidden() {
        let upload = TorrentFlags::UPLOAD_MODE.bits();
        let forbidden = crate::policy::forbidden().bits();
        assert_ne!(forbidden, 0);
        let magnet = |flags_bits| AddParamsSummary::Magnet {
            uri: String::new(),
            save_path: String::new(),
            flags_bits,
        };
        assert!(magnet(upload).forbids_downloading());
        assert!(!magnet(0).forbids_downloading(), "no upload mode");
        assert!(!magnet(forbidden).forbids_downloading());
        assert!(!magnet(upload | forbidden).forbids_downloading());

        let resume = |flags_set, flags_clear| AddParamsSummary::Resume {
            byte_len: 0,
            has_torrent: false,
            save_path: None,
            flags_set,
            flags_clear,
        };
        assert!(resume(upload, forbidden).forbids_downloading());
        assert!(
            !resume(upload, 0).forbids_downloading(),
            "the resume data's own forbidden flags stand"
        );
        assert!(!resume(0, forbidden).forbids_downloading());
        assert!(!resume(upload | forbidden, forbidden).forbids_downloading());
    }

    #[test]
    fn auto_check_is_set_on_the_engine_it_is_asked_of() {
        let m = MockEngine::new();
        let h = m.register_handle(InfoHash([1u8; 20]));
        let m = m.with_auto_check(true);
        assert_eq!(m.handle_count(), 1, "the engine built so far is kept");
        m.force_recheck(h).unwrap();
        assert!(matches!(m.pop_alerts()[..], [Alert::TorrentChecked { .. }]));
        let m = m.with_auto_check(false);
        m.force_recheck(h).unwrap();
        assert!(m.pop_alerts().is_empty());
    }

    /// The daemon holds its sessions in an `Arc`, whose own `TorrentEngine`
    /// has to pass each request on.
    #[test]
    fn a_shared_engine_passes_a_stats_request_on() {
        let m = Arc::new(MockEngine::new());
        <Arc<MockEngine> as TorrentEngine>::post_stats(&m);
        assert!(matches!(m.calls()[..], [RecordedCall::PostStats]));
    }
}
