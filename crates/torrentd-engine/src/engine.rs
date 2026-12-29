//! `TorrentEngine` — the trait every business-logic component is written
//! against.
//!
//! Concrete implementations:
//!   - `crate::mock::MockEngine` — pre-loaded alert queue, call recorder,
//!     per-method error injection. Drives every Layer 1 unit test.
//!   - `RealEngine` (in `crate::real`) — delegates to a
//!     `libtorrent_safe::Session`.

use std::sync::Arc;

pub use libtorrent_safe::alert::TorrentStatusView;
pub use libtorrent_safe::AddParams;
pub use libtorrent_safe::Alert;
pub use libtorrent_safe::DownloadCounters;
pub use libtorrent_safe::FilePage;
pub use libtorrent_safe::InfoHash;
pub use libtorrent_safe::MoveFlags;
pub use libtorrent_safe::ResumeData;
pub use libtorrent_safe::ResumeFlags;
pub use libtorrent_safe::Settings;
pub use libtorrent_safe::TorrentDetails;
pub use libtorrent_safe::TorrentFile;
pub use libtorrent_safe::TorrentFlags;
pub use libtorrent_safe::TorrentHandle;
pub use libtorrent_safe::TrackerEntry;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error(transparent)]
    Safe(#[from] libtorrent_safe::Error),

    /// Caller asked for a torrent that is not in the engine's handle map.
    /// Distinct from `Safe(TorrentNotFound)` — this is the engine layer's
    /// view of registry/handle bookkeeping.
    #[error("torrent not registered with engine: {}", .0)]
    UnknownHandle(InfoHash),

    /// The engine has been shut down; further calls are rejected.
    #[error("engine shut down")]
    Shutdown,

    /// MockEngine: a method was called that the test injected an error for.
    #[error("mock injected error on `{op}`: {message}")]
    MockInjected { op: &'static str, message: String },
}

/// All operations the daemon's business logic performs against libtorrent.
///
/// Conventions:
///   - `add_torrent` returns the canonical handle the caller should keep;
///     duplicate adds resolve to the same handle (libtorrent and the shim
///     handle map enforce this).
///   - `save_resume_data` is asynchronous — the result lands as a
///     `Alert::SaveResumeData{Failed}` event. Callers that need to wait
///     should track an outstanding-save counter and watch the alert
///     stream.
///   - `pop_alerts` is non-blocking; an empty `Vec` means the queue is
///     drained.
///   - `post_updates` and `post_stats` trigger libtorrent to emit a
///     `state_update_alert` and `session_stats_alert` respectively.
pub trait TorrentEngine: Send + Sync + std::fmt::Debug {
    fn add_torrent(&self, params: AddParams) -> Result<TorrentHandle, EngineError>;
    /// Add a torrent with the download opt-in: out of upload mode, or, where
    /// `params`' own flags carry it, stopped and with every file skipped. Only
    /// [`crate::downloads`] calls this: it keeps the record of the opt-in
    /// that the alert loop and the next boot read, and a torrent added here
    /// without one is put back into upload mode by its first status.
    fn add_torrent_download(&self, params: AddParams) -> Result<TorrentHandle, EngineError>;
    fn remove_torrent(&self, h: TorrentHandle, delete_files: bool) -> Result<(), EngineError>;
    fn pause_torrent(&self, h: TorrentHandle) -> Result<(), EngineError>;
    fn resume_torrent(&self, h: TorrentHandle) -> Result<(), EngineError>;
    fn save_resume_data(&self, h: TorrentHandle, flags: ResumeFlags) -> Result<(), EngineError>;
    fn pop_alerts(&self) -> Vec<Alert>;
    fn post_updates(&self);
    fn post_stats(&self);
    fn set_upload_limit(&self, h: TorrentHandle, bytes_per_sec: i32) -> Result<(), EngineError>;
    fn set_file_priority(
        &self,
        h: TorrentHandle,
        file_idx: i32,
        priority: u8,
    ) -> Result<(), EngineError>;
    /// Re-hash the payload against the torrent's piece hashes. Asynchronous:
    /// completion lands as `Alert::TorrentChecked`. This is the daemon's only
    /// verification path — piece hashing is never reimplemented.
    fn force_recheck(&self, h: TorrentHandle) -> Result<(), EngineError>;
    /// Announce to every tracker now rather than at the next scheduled
    /// interval. Fire-and-forget: the outcome arrives as tracker alerts.
    fn force_reannounce(&self, h: TorrentHandle) -> Result<(), EngineError>;
    /// Clear `flags` on one torrent. Only the discovery guards
    /// (`DISABLE_PEX`, `DISABLE_DHT`, `DISABLE_LSD`) may be cleared; any
    /// other bit is refused and reaches no torrent. The change reaches resume
    /// data only with the next save, so a caller that must keep it across a
    /// restart queues one.
    fn unset_flags(&self, h: TorrentHandle, flags: TorrentFlags) -> Result<(), EngineError>;
    /// Put one torrent back under the add-time no-download invariant: clear
    /// [`crate::policy::forbidden`] and set `UPLOAD_MODE`. Takes no flags, so
    /// it can never lift upload mode. For a status that shows the invariant
    /// lapsed.
    fn enforce_no_download(&self, h: TorrentHandle) -> Result<(), EngineError>;
    /// Stop or restart the downloading of a torrent added with
    /// [`TorrentEngine::add_torrent_download`]; stopping keeps its opt-in.
    /// Restarting a torrent without the opt-in fails and changes nothing.
    fn set_download(&self, h: TorrentHandle, enable: bool) -> Result<(), EngineError>;
    /// What a torrent has downloaded and has left to download. Synchronous.
    fn download_counters(&self, h: TorrentHandle) -> Result<DownloadCounters, EngineError>;
    /// Relocate a torrent's payload via libtorrent, so its storage state stays
    /// consistent. Asynchronous: `Alert::StorageMoved{,Failed}`.
    fn move_storage(
        &self,
        h: TorrentHandle,
        new_path: &str,
        flags: MoveFlags,
    ) -> Result<(), EngineError>;
    fn apply_settings(&self, settings: &Settings) -> Result<(), EngineError>;
    fn session_state(&self) -> Result<Vec<u8>, EngineError>;
    /// Take the whole session offline: no announce, peer, or incoming
    /// connection for any torrent it holds or is given while paused. Each
    /// torrent's own paused flag is untouched, and resuming one torrent while
    /// the session is paused leaves it paused. Ordered with every other
    /// call, so a pause before an add covers the add. Idempotent.
    fn pause_session(&self) -> Result<(), EngineError>;
    /// Undo [`TorrentEngine::pause_session`]: each torrent goes back to what
    /// its own paused flag says. Idempotent.
    fn resume_session(&self) -> Result<(), EngineError>;
    /// Whether the session is paused.
    fn session_paused(&self) -> Result<bool, EngineError>;
    /// Name, size, save path, upload limit and added time of one torrent.
    /// Synchronous query; an unknown handle is `Safe(TorrentNotFound)`.
    fn torrent_details(&self, h: TorrentHandle) -> Result<TorrentDetails, EngineError>;
    /// Whether libtorrent is moving the torrent's storage now. Read after
    /// [`TorrentEngine::move_storage`] returned, `false` with the save path
    /// not at the move's destination is a move that ended without landing,
    /// whether or not its alert arrives: libtorrent clears it in the step
    /// that commits a successful move's save path, before either alert is
    /// posted. No default, so a wrapping engine cannot forget to forward it.
    fn moving_storage(&self, h: TorrentHandle) -> Result<bool, EngineError>;
    /// The torrent's files in index order, or `None` while its metadata has
    /// not arrived yet.
    fn torrent_files(&self, h: TorrentHandle) -> Result<Option<Vec<TorrentFile>>, EngineError>;
    /// At most `limit` of the torrent's files from index `start` on, with
    /// how many it has in all, or `None` while its metadata has not arrived.
    ///
    /// A listing pages with this rather than slicing
    /// [`TorrentEngine::torrent_files`]: only the page is copied out of the
    /// session, so a page of a 250,000-file torrent holds the session no
    /// longer than a page of a small one. `limit` 0 reads the count alone.
    fn torrent_files_page(
        &self,
        h: TorrentHandle,
        start: u32,
        limit: u32,
    ) -> Result<Option<FilePage>, EngineError>;
    /// The torrent's trackers, tier by tier, with their announce state.
    fn torrent_trackers(&self, h: TorrentHandle) -> Result<Vec<TrackerEntry>, EngineError>;
    /// Every torrent the session holds, as the handles
    /// [`TorrentEngine::add_torrent`] returned for them, in no order.
    ///
    /// Asked by the alert loop when libtorrent reports it dropped
    /// `add_torrent_alert`s: the state map learns of a torrent from that
    /// alert, so a torrent whose alert was lost would otherwise seed with
    /// nothing tracking it. A torrent whose removal the session accepted is
    /// not listed, though its `torrent_removed_alert` may still be queued.
    fn torrents(&self) -> Result<Vec<TorrentHandle>, EngineError>;
    /// Every torrent's status, read from the session now, as a
    /// `state_update_alert` would carry it, in no order.
    ///
    /// Asked by the alert loop when libtorrent reports it dropped a
    /// `state_update_alert`: libtorrent posts a torrent in one only when its
    /// status changed since the last post, and forgets the change once
    /// posted, so a paused or idle torrent whose update was lost would keep
    /// its stale phase in the state map until a restart. No default, so a
    /// wrapping engine cannot forget to forward it.
    fn torrent_statuses(&self) -> Result<Vec<TorrentStatusView>, EngineError>;
    /// How many alerts this session popped from libtorrent and then lost
    /// because the shim could not translate them. Each is dropped on its own
    /// and the rest of its batch still delivered, so a rise is alerts lost one
    /// at a time: possibly a `torrent_removed` or a `save_resume_data` answer
    /// the state map then never sees.
    ///
    /// Monotonic for the session's lifetime, and only a [`pop_alerts`] moves
    /// it. Never fails and never blocks behind other calls: the alert loop
    /// asks after every drain. Once the session is closed it stays at what it
    /// last read. No default, so a wrapping engine cannot forget to forward
    /// it and report zero.
    ///
    /// [`pop_alerts`]: TorrentEngine::pop_alerts
    fn alert_translate_errors(&self) -> u64;
    /// Destroy the session now, closing every peer and tracker socket, and
    /// answer every later call with [`EngineError::Shutdown`].
    ///
    /// The daemon's teardown calls this before it takes a tunnel down.
    /// Dropping the last `Arc` would destroy the session too, but only once
    /// every task holding a clone has let go, which a teardown cannot wait
    /// for or observe; a session outliving its tunnel is sockets bound to an
    /// address whose route is about to disappear. Idempotent. The default
    /// does nothing, for engines with no session to close.
    fn close(&self) {}
}

// Convenience: any Arc<dyn TorrentEngine> is itself a TorrentEngine.
impl<T: TorrentEngine + ?Sized> TorrentEngine for Arc<T> {
    fn add_torrent(&self, params: AddParams) -> Result<TorrentHandle, EngineError> {
        (**self).add_torrent(params)
    }
    fn add_torrent_download(&self, params: AddParams) -> Result<TorrentHandle, EngineError> {
        (**self).add_torrent_download(params)
    }
    fn remove_torrent(&self, h: TorrentHandle, delete_files: bool) -> Result<(), EngineError> {
        (**self).remove_torrent(h, delete_files)
    }
    fn pause_torrent(&self, h: TorrentHandle) -> Result<(), EngineError> {
        (**self).pause_torrent(h)
    }
    fn resume_torrent(&self, h: TorrentHandle) -> Result<(), EngineError> {
        (**self).resume_torrent(h)
    }
    fn save_resume_data(&self, h: TorrentHandle, flags: ResumeFlags) -> Result<(), EngineError> {
        (**self).save_resume_data(h, flags)
    }
    fn set_upload_limit(&self, h: TorrentHandle, bps: i32) -> Result<(), EngineError> {
        (**self).set_upload_limit(h, bps)
    }
    fn set_file_priority(&self, h: TorrentHandle, idx: i32, prio: u8) -> Result<(), EngineError> {
        (**self).set_file_priority(h, idx, prio)
    }
    fn pop_alerts(&self) -> Vec<Alert> {
        (**self).pop_alerts()
    }
    fn post_updates(&self) {
        (**self).post_updates()
    }
    fn post_stats(&self) {
        (**self).post_stats()
    }
    fn force_recheck(&self, h: TorrentHandle) -> Result<(), EngineError> {
        (**self).force_recheck(h)
    }
    fn force_reannounce(&self, h: TorrentHandle) -> Result<(), EngineError> {
        (**self).force_reannounce(h)
    }
    fn unset_flags(&self, h: TorrentHandle, flags: TorrentFlags) -> Result<(), EngineError> {
        (**self).unset_flags(h, flags)
    }
    fn enforce_no_download(&self, h: TorrentHandle) -> Result<(), EngineError> {
        (**self).enforce_no_download(h)
    }
    fn set_download(&self, h: TorrentHandle, enable: bool) -> Result<(), EngineError> {
        (**self).set_download(h, enable)
    }
    fn download_counters(&self, h: TorrentHandle) -> Result<DownloadCounters, EngineError> {
        (**self).download_counters(h)
    }
    fn move_storage(
        &self,
        h: TorrentHandle,
        new_path: &str,
        flags: MoveFlags,
    ) -> Result<(), EngineError> {
        (**self).move_storage(h, new_path, flags)
    }
    fn apply_settings(&self, s: &Settings) -> Result<(), EngineError> {
        (**self).apply_settings(s)
    }
    fn session_state(&self) -> Result<Vec<u8>, EngineError> {
        (**self).session_state()
    }
    fn pause_session(&self) -> Result<(), EngineError> {
        (**self).pause_session()
    }
    fn resume_session(&self) -> Result<(), EngineError> {
        (**self).resume_session()
    }
    fn session_paused(&self) -> Result<bool, EngineError> {
        (**self).session_paused()
    }
    fn torrent_details(&self, h: TorrentHandle) -> Result<TorrentDetails, EngineError> {
        (**self).torrent_details(h)
    }
    fn moving_storage(&self, h: TorrentHandle) -> Result<bool, EngineError> {
        (**self).moving_storage(h)
    }
    fn torrent_files(&self, h: TorrentHandle) -> Result<Option<Vec<TorrentFile>>, EngineError> {
        (**self).torrent_files(h)
    }
    fn torrent_files_page(
        &self,
        h: TorrentHandle,
        start: u32,
        limit: u32,
    ) -> Result<Option<FilePage>, EngineError> {
        (**self).torrent_files_page(h, start, limit)
    }
    fn torrent_trackers(&self, h: TorrentHandle) -> Result<Vec<TrackerEntry>, EngineError> {
        (**self).torrent_trackers(h)
    }
    fn torrents(&self) -> Result<Vec<TorrentHandle>, EngineError> {
        (**self).torrents()
    }
    fn torrent_statuses(&self) -> Result<Vec<TorrentStatusView>, EngineError> {
        (**self).torrent_statuses()
    }
    fn alert_translate_errors(&self) -> u64 {
        (**self).alert_translate_errors()
    }
    fn close(&self) {
        (**self).close()
    }
}
