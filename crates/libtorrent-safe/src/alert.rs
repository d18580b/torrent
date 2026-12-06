//! Strongly-typed alert enum.
//!
//! `Alert` is the Rust-side mirror of `lt_alert_union`. Conversion happens in
//! `Session::pop_alert` via `Alert::from_raw_owned`, which copies all heap
//! payloads out of the C union into owned Rust values and then calls
//! `lt_alert_payload_free` so the C side never leaks.

use libtorrent_sys as ffi;

use crate::ffi_util::sized_str;
use crate::handle::InfoHash;
use crate::handle::TorrentHandle;
use crate::resume::ResumeData;

/// A string a popped alert carries, copied out of the shim's heap.
///
/// The shim leaves every `lt_str` in a popped union null with length 0, or
/// pointing at `len` readable bytes, until `lt_alert_payload_free` releases
/// them; [`Alert::from_raw_owned`] reads each one before that call.
fn alert_str(s: &ffi::lt_str) -> String {
    // SAFETY: as above; `sized_str` reads a null pointer as empty.
    unsafe { sized_str(s.ptr, s.len) }
}

/// Compact tag enum mirroring `lt_alert_kind`. Useful for routing /
/// metrics keying without matching the full payload.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Hash)]
pub enum AlertKind {
    AddTorrent,
    TorrentRemoved,
    StateUpdate,
    TorrentFinished,
    TorrentError,
    FileError,
    HashFailed,
    MetadataReceived,
    SaveResumeData,
    SaveResumeDataFailed,
    ListenFailed,
    ListenSucceeded,
    SessionStats,
    AlertsDropped,
    TrackerError,
    TorrentLog,
    Log,
    TorrentChecked,
    StorageMoved,
    StorageMovedFailed,
    TrackerWarning,
    ScrapeFailed,
    PortmapError,
    UdpError,
    FastresumeRejected,
    Performance,
    TrackerReply,
}

impl AlertKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertKind::AddTorrent => "add_torrent",
            AlertKind::TorrentRemoved => "torrent_removed",
            AlertKind::StateUpdate => "state_update",
            AlertKind::TorrentFinished => "torrent_finished",
            AlertKind::TorrentError => "torrent_error",
            AlertKind::FileError => "file_error",
            AlertKind::HashFailed => "hash_failed",
            AlertKind::MetadataReceived => "metadata_received",
            AlertKind::SaveResumeData => "save_resume_data",
            AlertKind::SaveResumeDataFailed => "save_resume_data_failed",
            AlertKind::TorrentChecked => "torrent_checked",
            AlertKind::StorageMoved => "storage_moved",
            AlertKind::StorageMovedFailed => "storage_moved_failed",
            AlertKind::ListenFailed => "listen_failed",
            AlertKind::ListenSucceeded => "listen_succeeded",
            AlertKind::SessionStats => "session_stats",
            AlertKind::AlertsDropped => "alerts_dropped",
            AlertKind::TrackerError => "tracker_error",
            AlertKind::TorrentLog => "torrent_log",
            AlertKind::Log => "log",
            AlertKind::TrackerWarning => "tracker_warning",
            AlertKind::ScrapeFailed => "scrape_failed",
            AlertKind::PortmapError => "portmap_error",
            AlertKind::UdpError => "udp_error",
            AlertKind::FastresumeRejected => "fastresume_rejected",
            AlertKind::Performance => "performance",
            AlertKind::TrackerReply => "tracker_reply",
        }
    }
}

/// Which error category an error code belongs to, mirroring
/// `lt_error_category`. A bare code is ambiguous: 36 is libtorrent's
/// `errors::timed_out`, but `ENAMETOOLONG` in the system category.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Hash)]
pub enum ErrorCategory {
    /// `lt::libtorrent_category()`: an `lt::errors::error_code_enum` value.
    Libtorrent,
    /// The system or generic category: an `errno` value.
    System,
    /// `lt::http_category()`: an HTTP status.
    Http,
    /// Any other category (asio's netdb or addrinfo, bdecode, socks, ...).
    Other,
}

impl ErrorCategory {
    fn from_raw(raw: i32) -> Self {
        match raw as u32 {
            ffi::lt_error_category_LT_ERROR_CATEGORY_LIBTORRENT => ErrorCategory::Libtorrent,
            ffi::lt_error_category_LT_ERROR_CATEGORY_SYSTEM => ErrorCategory::System,
            ffi::lt_error_category_LT_ERROR_CATEGORY_HTTP => ErrorCategory::Http,
            _ => ErrorCategory::Other,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCategory::Libtorrent => "libtorrent",
            ErrorCategory::System => "system",
            ErrorCategory::Http => "http",
            ErrorCategory::Other => "other",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AlertHeader {
    pub kind: AlertKind,
    pub infohash: Option<InfoHash>,
    pub handle: Option<TorrentHandle>,
    /// Microseconds since session start (libtorrent's clock).
    pub timestamp_us: i64,
}

#[derive(Clone, Debug)]
pub struct TorrentStatusView {
    pub handle: TorrentHandle,
    pub state: u32,
    pub flags: u32,
    pub total_uploaded: u64,
    pub total_payload_uploaded: u64,
    pub upload_rate: i64,
    pub download_rate: i64,
    pub num_peers: i32,
    pub num_seeds: i32,
    pub num_connections: i32,
    pub progress: f32,
    pub has_metadata: bool,
    pub needs_save_resume: bool,
    pub is_finished: bool,
    pub is_seeding: bool,
    /// libtorrent holds an error on this torrent (`torrent_status::errc`).
    /// A disk error that is not routed to upload mode sets one and pauses
    /// the torrent; `resume()` clears it.
    pub has_error: bool,
}

impl TorrentStatusView {
    /// Copy one shim status view, as a `state_update_alert` or
    /// `lt_torrent_statuses` filled it. `None` for a torrent whose handle had
    /// gone invalid when it was read, which names no torrent.
    pub(crate) fn from_raw(s: &ffi::lt_torrent_status_view) -> Option<Self> {
        let handle = TorrentHandle::from_raw(s.handle as u64, s.infohash)?;
        Some(Self {
            handle,
            state: s.state,
            flags: s.flags,
            total_uploaded: s.total_uploaded,
            total_payload_uploaded: s.total_payload_uploaded,
            upload_rate: s.upload_rate,
            download_rate: s.download_rate,
            num_peers: s.num_peers,
            num_seeds: s.num_seeds,
            num_connections: s.num_connections,
            progress: s.progress,
            has_metadata: s.has_metadata != 0,
            needs_save_resume: s.needs_save_resume != 0,
            is_finished: s.is_finished != 0,
            is_seeding: s.is_seeding != 0,
            has_error: s.has_error != 0,
        })
    }
}

#[derive(Clone, Debug)]
pub enum Alert {
    AddTorrent {
        hdr: AlertHeader,
        error_code: i32,
        message: Option<String>,
    },
    TorrentRemoved {
        hdr: AlertHeader,
    },
    StateUpdate {
        hdr: AlertHeader,
        statuses: Vec<TorrentStatusView>,
    },
    TorrentFinished {
        hdr: AlertHeader,
    },
    TorrentError {
        hdr: AlertHeader,
        error_code: i32,
        filename: String,
        message: String,
    },
    FileError {
        hdr: AlertHeader,
        error_code: i32,
        filename: String,
        operation: String,
        message: String,
    },
    HashFailed {
        hdr: AlertHeader,
        piece_index: i32,
    },
    MetadataReceived {
        hdr: AlertHeader,
        info_section: Vec<u8>,
    },
    SaveResumeData {
        hdr: AlertHeader,
        data: ResumeData,
    },
    SaveResumeDataFailed {
        hdr: AlertHeader,
        error_code: i32,
        not_modified: bool,
        message: String,
    },
    ListenFailed {
        hdr: AlertHeader,
        error_code: i32,
        operation: String,
        endpoint: String,
        iface: String,
        message: String,
    },
    ListenSucceeded {
        hdr: AlertHeader,
        endpoint: String,
    },
    /// A `force_recheck` finished hashing the payload. The result is read from
    /// the following `StateUpdate` (progress / is_seeding), not from here.
    TorrentChecked {
        hdr: AlertHeader,
    },
    /// `move_storage` completed; `path` is the new save path.
    StorageMoved {
        hdr: AlertHeader,
        path: String,
    },
    StorageMovedFailed {
        hdr: AlertHeader,
        error_code: i32,
        operation: String,
        path: String,
        message: String,
    },
    SessionStats {
        hdr: AlertHeader,
        counters: Vec<i64>,
        timestamp_ns: i64,
    },
    AlertsDropped {
        hdr: AlertHeader,
        bits: [u64; 2],
    },
    TrackerError {
        hdr: AlertHeader,
        error_code: i32,
        /// The category `error_code` belongs to.
        error_category: ErrorCategory,
        /// The announce was cancelled rather than answered or timed out
        /// (asio's `operation_aborted`, or libtorrent's `torrent_aborted`,
        /// `session_is_closing` or `destructing_torrent`): a pause, stop or
        /// shutdown caused it, not the tracker.
        aborted: bool,
        times_in_row: i32,
        tracker_url: String,
        message: String,
    },
    TorrentLog {
        hdr: AlertHeader,
        message: String,
    },
    Log {
        hdr: AlertHeader,
        message: String,
    },
    /// Every operational warning the daemon counts but does not otherwise act
    /// on: tracker warnings, scrape failures, port-mapping and UDP socket
    /// errors, rejected fast-resume data, and performance warnings. Which one
    /// it is lives in `hdr.kind`.
    Warning {
        hdr: AlertHeader,
        /// The alert's error code, or 0 where the alert carries none.
        error_code: i32,
        /// `performance_alert::warning_code`, 0 for every other kind.
        warning_code: i32,
        /// libtorrent's rendering of the alert.
        message: String,
    },
    /// A successful tracker announce. Counted only, as the denominator the
    /// tracker failure fraction is taken against.
    TrackerReply {
        hdr: AlertHeader,
    },
}

impl Alert {
    pub fn header(&self) -> &AlertHeader {
        match self {
            Alert::AddTorrent { hdr, .. }
            | Alert::TorrentRemoved { hdr, .. }
            | Alert::StateUpdate { hdr, .. }
            | Alert::TorrentFinished { hdr, .. }
            | Alert::TorrentError { hdr, .. }
            | Alert::FileError { hdr, .. }
            | Alert::HashFailed { hdr, .. }
            | Alert::MetadataReceived { hdr, .. }
            | Alert::SaveResumeData { hdr, .. }
            | Alert::SaveResumeDataFailed { hdr, .. }
            | Alert::ListenFailed { hdr, .. }
            | Alert::ListenSucceeded { hdr, .. }
            | Alert::TorrentChecked { hdr, .. }
            | Alert::StorageMoved { hdr, .. }
            | Alert::StorageMovedFailed { hdr, .. }
            | Alert::SessionStats { hdr, .. }
            | Alert::AlertsDropped { hdr, .. }
            | Alert::TrackerError { hdr, .. }
            | Alert::TorrentLog { hdr, .. }
            | Alert::Log { hdr, .. }
            | Alert::Warning { hdr, .. }
            | Alert::TrackerReply { hdr } => hdr,
        }
    }

    pub fn kind(&self) -> AlertKind {
        self.header().kind
    }
    pub fn infohash(&self) -> Option<InfoHash> {
        self.header().infohash
    }

    /// Convert from a popped `lt_alert_union`, taking ownership of heap
    /// payloads. Callers MUST NOT call `lt_alert_payload_free` separately —
    /// this function does it.
    ///
    /// Returns `None` if the union's `kind` is not recognized (e.g. if the
    /// shim is updated to emit a kind older safe-wrapper code does not yet
    /// know about).
    ///
    /// # Safety
    /// `raw` must be a value previously written by `lt_pop_alert`. After
    /// this call returns, the union's heap fields are zeroed; passing the
    /// same `raw` to `lt_alert_payload_free` is a no-op.
    pub(crate) unsafe fn from_raw_owned(raw: &mut ffi::lt_alert_union) -> Option<Self> {
        let kind = match raw.kind {
            ffi::lt_alert_kind_LT_ALERT_ADD_TORRENT => AlertKind::AddTorrent,
            ffi::lt_alert_kind_LT_ALERT_TORRENT_REMOVED => AlertKind::TorrentRemoved,
            ffi::lt_alert_kind_LT_ALERT_STATE_UPDATE => AlertKind::StateUpdate,
            ffi::lt_alert_kind_LT_ALERT_TORRENT_FINISHED => AlertKind::TorrentFinished,
            ffi::lt_alert_kind_LT_ALERT_TORRENT_ERROR => AlertKind::TorrentError,
            ffi::lt_alert_kind_LT_ALERT_FILE_ERROR => AlertKind::FileError,
            ffi::lt_alert_kind_LT_ALERT_HASH_FAILED => AlertKind::HashFailed,
            ffi::lt_alert_kind_LT_ALERT_METADATA_RECEIVED => AlertKind::MetadataReceived,
            ffi::lt_alert_kind_LT_ALERT_SAVE_RESUME_DATA => AlertKind::SaveResumeData,
            ffi::lt_alert_kind_LT_ALERT_SAVE_RESUME_DATA_FAILED => AlertKind::SaveResumeDataFailed,
            ffi::lt_alert_kind_LT_ALERT_LISTEN_FAILED => AlertKind::ListenFailed,
            ffi::lt_alert_kind_LT_ALERT_LISTEN_SUCCEEDED => AlertKind::ListenSucceeded,
            ffi::lt_alert_kind_LT_ALERT_SESSION_STATS => AlertKind::SessionStats,
            ffi::lt_alert_kind_LT_ALERT_ALERTS_DROPPED => AlertKind::AlertsDropped,
            ffi::lt_alert_kind_LT_ALERT_TRACKER_ERROR => AlertKind::TrackerError,
            ffi::lt_alert_kind_LT_ALERT_TORRENT_LOG => AlertKind::TorrentLog,
            ffi::lt_alert_kind_LT_ALERT_LOG => AlertKind::Log,
            ffi::lt_alert_kind_LT_ALERT_TORRENT_CHECKED => AlertKind::TorrentChecked,
            ffi::lt_alert_kind_LT_ALERT_STORAGE_MOVED => AlertKind::StorageMoved,
            ffi::lt_alert_kind_LT_ALERT_STORAGE_MOVED_FAILED => AlertKind::StorageMovedFailed,
            ffi::lt_alert_kind_LT_ALERT_TRACKER_WARNING => AlertKind::TrackerWarning,
            ffi::lt_alert_kind_LT_ALERT_SCRAPE_FAILED => AlertKind::ScrapeFailed,
            ffi::lt_alert_kind_LT_ALERT_PORTMAP_ERROR => AlertKind::PortmapError,
            ffi::lt_alert_kind_LT_ALERT_UDP_ERROR => AlertKind::UdpError,
            ffi::lt_alert_kind_LT_ALERT_FASTRESUME_REJECTED => AlertKind::FastresumeRejected,
            ffi::lt_alert_kind_LT_ALERT_PERFORMANCE => AlertKind::Performance,
            ffi::lt_alert_kind_LT_ALERT_TRACKER_REPLY => AlertKind::TrackerReply,
            _ => {
                // Unknown — still free any payload to avoid leaks.
                unsafe { ffi::lt_alert_payload_free(raw as *mut _) };
                return None;
            }
        };

        let infohash = if raw.infohash == [0u8; 20] {
            None
        } else {
            Some(InfoHash(raw.infohash))
        };
        let handle = TorrentHandle::from_raw(raw.handle as u64, raw.infohash);
        let hdr = AlertHeader {
            kind,
            infohash,
            handle,
            timestamp_us: raw.timestamp_us,
        };

        let alert = match kind {
            AlertKind::AddTorrent => {
                let p = unsafe { &raw.payload.add_torrent };
                let msg = alert_str(&p.message);
                Alert::AddTorrent {
                    hdr,
                    error_code: p.error_code,
                    message: if p.error_code == 0 { None } else { Some(msg) },
                }
            }
            AlertKind::TorrentRemoved => Alert::TorrentRemoved { hdr },
            AlertKind::StateUpdate => {
                let p = unsafe { &raw.payload.state_update };
                let count = p.count;
                let mut statuses = Vec::with_capacity(count);
                if !p.statuses.is_null() {
                    let slice = unsafe { std::slice::from_raw_parts(p.statuses, count) };
                    statuses.extend(slice.iter().filter_map(TorrentStatusView::from_raw));
                }
                Alert::StateUpdate { hdr, statuses }
            }
            AlertKind::TorrentFinished => Alert::TorrentFinished { hdr },
            AlertKind::TorrentError => {
                let p = unsafe { &raw.payload.torrent_error };
                Alert::TorrentError {
                    hdr,
                    error_code: p.error_code,
                    filename: alert_str(&p.filename),
                    message: alert_str(&p.message),
                }
            }
            AlertKind::FileError => {
                let p = unsafe { &raw.payload.file_error };
                Alert::FileError {
                    hdr,
                    error_code: p.error_code,
                    filename: alert_str(&p.filename),
                    operation: alert_str(&p.operation),
                    message: alert_str(&p.message),
                }
            }
            AlertKind::HashFailed => {
                let p = unsafe { &raw.payload.hash_failed };
                Alert::HashFailed {
                    hdr,
                    piece_index: p.piece_index,
                }
            }
            AlertKind::MetadataReceived => {
                let p = unsafe { &raw.payload.metadata_received };
                let bytes = if p.buf.is_null() {
                    Vec::new()
                } else {
                    unsafe { std::slice::from_raw_parts(p.buf, p.len).to_vec() }
                };
                Alert::MetadataReceived {
                    hdr,
                    info_section: bytes,
                }
            }
            AlertKind::SaveResumeData => {
                let p = unsafe { &raw.payload.save_resume };
                let bytes = if p.buf.is_null() {
                    Vec::new()
                } else {
                    unsafe { std::slice::from_raw_parts(p.buf, p.len).to_vec() }
                };
                Alert::SaveResumeData {
                    hdr,
                    data: ResumeData(bytes),
                }
            }
            AlertKind::SaveResumeDataFailed => {
                let p = unsafe { &raw.payload.resume_failed };
                Alert::SaveResumeDataFailed {
                    hdr,
                    error_code: p.error_code,
                    not_modified: p.not_modified != 0,
                    message: alert_str(&p.message),
                }
            }
            AlertKind::ListenFailed => {
                let p = unsafe { &raw.payload.listen_failed };
                Alert::ListenFailed {
                    hdr,
                    error_code: p.error_code,
                    operation: alert_str(&p.operation),
                    endpoint: alert_str(&p.endpoint),
                    iface: alert_str(&p.iface),
                    message: alert_str(&p.message),
                }
            }
            AlertKind::ListenSucceeded => {
                let p = unsafe { &raw.payload.listen_succeeded };
                Alert::ListenSucceeded {
                    hdr,
                    endpoint: alert_str(&p.endpoint),
                }
            }
            AlertKind::TorrentChecked => Alert::TorrentChecked { hdr },
            AlertKind::StorageMoved => {
                let p = unsafe { &raw.payload.storage_moved };
                Alert::StorageMoved {
                    hdr,
                    // SAFETY: the shim leaves `path` null or pointing at
                    // `path_len` readable bytes until the payload is freed
                    // below.
                    path: unsafe { sized_str(p.path, p.path_len) },
                }
            }
            AlertKind::StorageMovedFailed => {
                let p = unsafe { &raw.payload.storage_moved_failed };
                Alert::StorageMovedFailed {
                    hdr,
                    error_code: p.error_code,
                    operation: alert_str(&p.operation),
                    path: alert_str(&p.path),
                    message: alert_str(&p.message),
                }
            }
            AlertKind::SessionStats => {
                let p = unsafe { &raw.payload.session_stats };
                let counters = if p.counters.is_null() {
                    Vec::new()
                } else {
                    unsafe { std::slice::from_raw_parts(p.counters, p.count).to_vec() }
                };
                Alert::SessionStats {
                    hdr,
                    counters,
                    timestamp_ns: p.timestamp_ns,
                }
            }
            AlertKind::AlertsDropped => {
                let p = unsafe { &raw.payload.alerts_dropped };
                Alert::AlertsDropped { hdr, bits: p.bits }
            }
            AlertKind::TrackerError => {
                let p = unsafe { &raw.payload.tracker_error };
                Alert::TrackerError {
                    hdr,
                    error_code: p.error_code,
                    error_category: ErrorCategory::from_raw(p.error_category),
                    aborted: p.aborted != 0,
                    times_in_row: p.times_in_row,
                    tracker_url: alert_str(&p.tracker_url),
                    message: alert_str(&p.message),
                }
            }
            AlertKind::TrackerWarning
            | AlertKind::ScrapeFailed
            | AlertKind::PortmapError
            | AlertKind::UdpError
            | AlertKind::FastresumeRejected
            | AlertKind::Performance => {
                let p = unsafe { &raw.payload.warning };
                Alert::Warning {
                    hdr,
                    error_code: p.error_code,
                    warning_code: p.warning_code,
                    message: alert_str(&p.message),
                }
            }
            AlertKind::TrackerReply => Alert::TrackerReply { hdr },
            AlertKind::TorrentLog | AlertKind::Log => {
                let p = unsafe { &raw.payload.log_msg };
                let msg = alert_str(&p.message);
                if matches!(kind, AlertKind::TorrentLog) {
                    Alert::TorrentLog { hdr, message: msg }
                } else {
                    Alert::Log { hdr, message: msg }
                }
            }
        };

        // We've copied all heap payloads; release the C-side allocations.
        unsafe { ffi::lt_alert_payload_free(raw as *mut _) };
        Some(alert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each `lt_error_category` value maps to its own variant, and a value
    /// the shim does not define maps to `Other` rather than to a known one.
    #[test]
    fn error_category_from_raw_maps_each_shim_value() {
        let cases = [
            (
                ffi::lt_error_category_LT_ERROR_CATEGORY_LIBTORRENT,
                ErrorCategory::Libtorrent,
            ),
            (
                ffi::lt_error_category_LT_ERROR_CATEGORY_SYSTEM,
                ErrorCategory::System,
            ),
            (
                ffi::lt_error_category_LT_ERROR_CATEGORY_HTTP,
                ErrorCategory::Http,
            ),
            (
                ffi::lt_error_category_LT_ERROR_CATEGORY_OTHER,
                ErrorCategory::Other,
            ),
        ];
        for (raw, want) in cases {
            assert_eq!(ErrorCategory::from_raw(raw as i32), want, "{raw}");
        }
        assert_eq!(ErrorCategory::from_raw(-1), ErrorCategory::Other);
        assert_eq!(ErrorCategory::from_raw(i32::MAX), ErrorCategory::Other);
    }

    /// Discriminant 16 was the peer-disconnect alert, which the session's
    /// alert mask (no `connect` category) never let fire. Its slot stays
    /// reserved: a union carrying it is no known alert, and every kind after
    /// it keeps the value it had.
    #[test]
    fn the_retired_peer_disconnect_slot_is_reserved() {
        let mut raw: ffi::lt_alert_union = unsafe { std::mem::zeroed() };
        raw.kind = 16;
        assert!(unsafe { Alert::from_raw_owned(&mut raw) }.is_none());

        assert_eq!(ffi::lt_alert_kind_LT_ALERT_TRACKER_ERROR, 15);
        assert_eq!(ffi::lt_alert_kind_LT_ALERT_TORRENT_LOG, 17);
        assert_eq!(ffi::lt_alert_kind_LT_ALERT_TRACKER_REPLY, 28);
    }

    /// The names metrics and logs carry: libtorrent's own alert and category
    /// names.
    #[test]
    fn kinds_and_categories_have_their_libtorrent_names() {
        assert_eq!(
            AlertKind::StorageMovedFailed.as_str(),
            "storage_moved_failed"
        );
        assert_eq!(AlertKind::TrackerReply.as_str(), "tracker_reply");
        assert_eq!(ErrorCategory::Libtorrent.as_str(), "libtorrent");
        assert_eq!(ErrorCategory::Other.as_str(), "other");
    }

    /// Each flag of a status view is read from its own field, and a nonzero
    /// value is true whatever it is.
    #[test]
    fn a_status_view_reads_each_flag_from_its_field() {
        let mut raw: ffi::lt_torrent_status_view = unsafe { std::mem::zeroed() };
        assert!(
            TorrentStatusView::from_raw(&raw).is_none(),
            "handle 0 is no torrent"
        );
        raw.handle = 7;
        let flags = |v: &TorrentStatusView| {
            [
                v.has_metadata,
                v.needs_save_resume,
                v.is_finished,
                v.is_seeding,
                v.has_error,
            ]
        };
        let view = |raw: &ffi::lt_torrent_status_view| {
            flags(&TorrentStatusView::from_raw(raw).expect("a torrent"))
        };
        assert_eq!(view(&raw), [false; 5]);

        for i in 0..5 {
            let mut one = raw;
            let field = match i {
                0 => &mut one.has_metadata,
                1 => &mut one.needs_save_resume,
                2 => &mut one.is_finished,
                3 => &mut one.is_seeding,
                _ => &mut one.has_error,
            };
            *field = 2;
            let mut want = [false; 5];
            want[i] = true;
            assert_eq!(view(&one), want, "flag {i}");
        }
    }
}
