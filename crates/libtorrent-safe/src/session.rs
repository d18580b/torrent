//! `Session` — RAII handle around a libtorrent session.
//!
//! The struct is `Send` but not `Sync`: its raw pointer field would make it
//! neither, and `Send` is asserted below on the shim having no thread
//! affinity. Not being `Sync` is what keeps two threads from calling into
//! one session at once, which the shim forbids (not every entry point takes
//! a lock). The engine layer owns it behind a `Mutex` (`torrentd-engine`'s
//! `RealEngine`), so calls from several threads are ordered.
//!
//! Methods return `Result<…, Error>`, never panic on shim failures, and
//! never expose raw pointers.

use std::cell::Cell;
use std::ffi::CString;

use libtorrent_sys as ffi;
use tracing::debug;

use crate::alert::Alert;
use crate::alert::TorrentStatusView;
use crate::error::Error;
use crate::error::Result;
use crate::ffi_util::c_string;
use crate::ffi_util::ErrBuf;
use crate::ffi_util::StatusListGuard;
use crate::ffi_util::Timed;
use crate::handle::InfoHash;
use crate::handle::TorrentHandle;
use crate::settings::MoveFlags;
use crate::settings::ResumeFlags;
use crate::settings::Settings;
use crate::settings::TorrentFlags;
use crate::torrent_info::DetailsGuard;
use crate::torrent_info::DownloadCounters;
use crate::torrent_info::FileListGuard;
use crate::torrent_info::FilePage;
use crate::torrent_info::TorrentDetails;
use crate::torrent_info::TorrentFile;
use crate::torrent_info::TrackerEntry;
use crate::torrent_info::TrackerListGuard;

/// Caller-friendly enum for `Session::add_torrent`.
#[derive(Clone, Debug)]
pub enum AddParams {
    File {
        bytes: Vec<u8>,
        save_path: String,
        flags: TorrentFlags,
        /// Announce URLs by tier that replace the `.torrent`'s own, the way a
        /// resume file's `trackers` list does. Empty keeps the `.torrent`'s.
        trackers: Vec<Vec<String>>,
    },
    Magnet {
        uri: String,
        save_path: String,
        flags: TorrentFlags,
    },
    /// Re-add from previously saved resume data.
    ///
    /// libtorrent only embeds the info dict in resume data when
    /// `save_resume_data` was called with `SAVE_INFO_DICT`, so resume data
    /// alone often carries no metadata and the torrent would re-enter
    /// `downloading_metadata` on restart. `torrent` supplies the `.torrent`
    /// bytes the daemon already keeps on disk to repair that, rather than
    /// bloating every resume file with a full piece-hash table.
    Resume {
        bytes: Vec<u8>,
        /// `.torrent` bytes, used only when the resume data has no info dict.
        torrent: Option<Vec<u8>>,
        /// Relocate the torrent's payload (adoption / relocation).
        save_path: Option<String>,
        /// Applied to the resume data's own flags, set before clear.
        flags_set: TorrentFlags,
        flags_clear: TorrentFlags,
    },
}

impl AddParams {
    /// `file`, `magnet` or `resume`: the `kind` field of the `ffi.add_torrent`
    /// span.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::File { .. } => "file",
            Self::Magnet { .. } => "magnet",
            Self::Resume { .. } => "resume",
        }
    }

    /// Re-add from resume data with no relocation and no `.torrent` — the
    /// plain restart path. Asserts `UPLOAD_MODE` and clears every flag that
    /// could lift it, as the shim does on every add anyway: a constructor that
    /// reads as "no overrides" must not be the one path that says otherwise.
    pub fn resume(bytes: Vec<u8>) -> Self {
        Self::Resume {
            bytes,
            torrent: None,
            save_path: None,
            flags_set: TorrentFlags::UPLOAD_MODE,
            flags_clear: FORBIDDEN_TORRENT_FLAGS,
        }
    }
}

/// Flags no torrent the daemon adds may carry, because each can take it out
/// of upload mode (`AUTO_MANAGED`), requests pieces by design (`SHARE_MODE`),
/// or is a downloading client's knob the daemon does not offer. A torrent
/// added with [`Session::add_torrent_download`] carries none of them either:
/// the opt-in lifts upload mode and seed mode only.
///
/// The one Rust copy of the set: [`AddParams::resume`] clears it and the
/// engine's add-time policy states it from here. The shim keeps the same set
/// as libtorrent flags (`forbidden_torrent_flags` in `shim_session_add.cpp`)
/// and clears it on every add whatever the caller passes, so a change here is
/// a change there too.
pub const FORBIDDEN_TORRENT_FLAGS: TorrentFlags = TorrentFlags::AUTO_MANAGED
    .union(TorrentFlags::SHARE_MODE)
    .union(TorrentFlags::SUPER_SEEDING)
    .union(TorrentFlags::SEQUENTIAL_DOWNLOAD)
    .union(TorrentFlags::STOP_WHEN_READY);

/// A libtorrent session (see the module docs for its threading).
///
/// # Errors from per-torrent commands
///
/// The commands that act on one torrent (`remove_torrent`, `pause_torrent`,
/// `resume_torrent`, `set_upload_limit`, `set_file_priority`,
/// `force_recheck`, `force_reannounce`, `unset_flags` once its flags pass,
/// `enforce_no_download`, `set_download`, `move_storage` once its path
/// converts, and `save_resume_data`) report every `LT_ERR` from the shim as
/// [`Error::TorrentNotFound`]. Those shim calls return no message, so an
/// unknown or removed handle and a C++ exception libtorrent threw look the
/// same here; the first is the case that occurs in practice, and the error
/// can mean either. For `set_download` it can also mean a torrent without the
/// download opt-in. The queries (`torrent_details`, `torrent_files*`,
/// `torrent_trackers`, `download_counters`) do tell them apart: only the shim's unknown-handle
/// message is `TorrentNotFound`, and any other failure is [`Error::Shim`].
/// A command `Ok` only means libtorrent queued it; most complete later, as
/// an alert.
pub struct Session {
    ptr: *mut ffi::lt_session,
    /// Alerts [`Session::pop_alert`] popped and skipped because their kind is
    /// none this crate translates. Counted into
    /// [`Session::alert_translate_errors`].
    unknown_alerts: Cell<u64>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("ptr", &self.ptr).finish()
    }
}

// SAFETY: `Send` lets the session's ownership move to another thread; it
// never lets two threads call into it at once, because `Session` is not
// `Sync` (the `Cell` field already makes it `!Sync`, and the raw pointer
// would too), so every shim call on one session is made through a `&Session`
// or `&mut Session` that a single thread holds at a time. That serialization
// is what the shim requires: its header's thread model allows one caller per
// session at a time, and not every entry point is internally locked —
// `lt_pop_alert` pops and translates libtorrent's alert queue outside any
// mutex. What moving needs is that nothing is tied to the creating thread:
// the shim keeps no thread-local state, and `lt::session` runs its work on
// its own network thread and accepts calls from any thread, so the session
// may be used, and dropped, on a thread other than the one that created it.
unsafe impl Send for Session {}

impl Session {
    /// Construct a new session with the given settings layered on top of
    /// libtorrent's `high_performance_seed()` preset.
    #[tracing::instrument(name = "ffi.session_create", level = "debug", skip_all, fields(duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn new(settings: &Settings) -> Result<Self> {
        let _timed = Timed::start();
        let json = settings.to_shim_json()?;
        let json_c = c_string(json, "settings_json")?;
        let mut err = ErrBuf::new();
        let ptr = unsafe { ffi::lt_session_create(json_c.as_ptr(), err.ptr(), err.len() as i32) };
        if ptr.is_null() {
            return Err(Error::Shim(err.into_string()));
        }
        debug!(target: "libtorrent_safe", "session created");
        Ok(Self {
            ptr,
            unknown_alerts: Cell::new(0),
        })
    }

    /// Like [`Session::new`], but restores the DHT routing table + session
    /// state from a blob previously produced by [`Session::save_state`]. Used
    /// at startup for single-session (DHT-enabled) mode.
    #[tracing::instrument(name = "ffi.session_create_with_state", level = "debug", skip_all, fields(duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn with_state(settings: &Settings, state: &[u8]) -> Result<Self> {
        let _timed = Timed::start();
        let json = settings.to_shim_json()?;
        let json_c = c_string(json, "settings_json")?;
        let mut err = ErrBuf::new();
        let ptr = unsafe {
            ffi::lt_session_create_with_state(
                json_c.as_ptr(),
                state.as_ptr(),
                state.len(),
                err.ptr(),
                err.len() as i32,
            )
        };
        if ptr.is_null() {
            return Err(Error::Shim(err.into_string()));
        }
        debug!(target: "libtorrent_safe", "session created from saved state");
        Ok(Self {
            ptr,
            unknown_alerts: Cell::new(0),
        })
    }

    /// Apply settings on a running session. Used by SIGHUP reload and per-profile
    /// startup overrides.
    #[tracing::instrument(name = "ffi.session_apply_settings", level = "debug", skip_all, fields(duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn apply_settings(&self, settings: &Settings) -> Result<()> {
        let _timed = Timed::start();
        let json = settings.to_shim_json()?;
        let json_c = c_string(json, "settings_json")?;
        let mut err = ErrBuf::new();
        let rc = unsafe {
            ffi::lt_session_apply_settings(self.ptr, json_c.as_ptr(), err.ptr(), err.len() as i32)
        };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::Shim(err.into_string()))
        }
    }

    /// Save serialized session state (DHT routing table, settings) for
    /// restoration.
    #[tracing::instrument(name = "ffi.session_save_state", level = "debug", skip_all, fields(duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn save_state(&self) -> Result<Vec<u8>> {
        let _timed = Timed::start();
        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        let mut err = ErrBuf::new();
        let rc = unsafe {
            ffi::lt_session_save_state(self.ptr, &mut buf, &mut len, err.ptr(), err.len() as i32)
        };
        if rc != ffi::LT_OK as i32 {
            return Err(Error::Shim(err.into_string()));
        }
        if buf.is_null() || len == 0 {
            return Ok(Vec::new());
        }
        let v = unsafe { std::slice::from_raw_parts(buf, len).to_vec() };
        unsafe { ffi::lt_buf_free(buf) };
        Ok(v)
    }

    /// Pause the whole session: no announce, no peer, no incoming connection,
    /// for every torrent it holds and every torrent added while it stays
    /// paused. Each torrent's own paused flag is untouched, so
    /// [`Session::resume`] puts back exactly what was running. Queued in
    /// order with every other call, so a pause before an add covers it.
    #[tracing::instrument(name = "ffi.session_pause", level = "debug", skip_all, fields(duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn pause(&self) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe { ffi::lt_session_pause(self.ptr) };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::Shim("session pause failed".to_owned()))
        }
    }

    /// Undo [`Session::pause`].
    #[tracing::instrument(name = "ffi.session_resume", level = "debug", skip_all, fields(duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn resume(&self) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe { ffi::lt_session_resume(self.ptr) };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::Shim("session resume failed".to_owned()))
        }
    }

    /// Whether the session is paused, as of every pause or resume issued
    /// before this call.
    #[tracing::instrument(name = "ffi.session_is_paused", level = "debug", skip_all, fields(duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn is_paused(&self) -> Result<bool> {
        let _timed = Timed::start();
        match unsafe { ffi::lt_session_is_paused(self.ptr) } {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Shim("session pause state unreadable".to_owned())),
        }
    }

    /// Add a torrent. Returns the stable `TorrentHandle` (or an error).
    #[tracing::instrument(name = "ffi.add_torrent", level = "debug", skip_all, fields(kind = params.kind(), duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn add_torrent(&self, params: AddParams) -> Result<TorrentHandle> {
        self.add(params, false)
    }

    /// Add a torrent with the download opt-in: it is added out of seed mode,
    /// and out of upload mode too unless `params`' own flags (never its resume
    /// data) carry [`TorrentFlags::UPLOAD_MODE`]. With that, it is added
    /// stopped, and with every file skipped that its resume data names no
    /// priority for, until [`Session::set_download`] starts it. The other
    /// flags every add clears ([`FORBIDDEN_TORRENT_FLAGS`]) are still cleared,
    /// and web seeds are still dropped.
    ///
    /// The opt-in belongs to the torrent this adds and is the caller's to
    /// persist: no flag and no resume data grants it or carries it, so every
    /// later add of the same torrent is under the no-download invariant unless
    /// it opts in again. It ends with [`Session::remove_torrent`], with
    /// [`Session::enforce_no_download`], or with an [`Session::add_torrent`]
    /// that returns this torrent. A torrent the session already holds is
    /// refused, so none gains the opt-in after its add.
    #[tracing::instrument(name = "ffi.add_torrent_download", level = "debug", skip_all, fields(kind = params.kind(), duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn add_torrent_download(&self, params: AddParams) -> Result<TorrentHandle> {
        self.add(params, true)
    }

    fn add(&self, params: AddParams, download: bool) -> Result<TorrentHandle> {
        let _timed = Timed::start();
        let mut err = ErrBuf::new();
        let mut infohash = [0u8; 20];

        let raw_handle = match params {
            AddParams::File {
                bytes,
                save_path,
                flags,
                trackers,
            } => {
                if bytes.is_empty() {
                    return Err(Error::InvalidInput("empty .torrent buffer"));
                }
                let save_c = c_string(save_path, "save_path")?;
                let trackers = TrackerOverride::new(&trackers)?;
                let add = if download {
                    ffi::lt_add_torrent_file_download
                } else {
                    ffi::lt_add_torrent_file
                };
                unsafe {
                    add(
                        self.ptr,
                        bytes.as_ptr(),
                        bytes.len(),
                        save_c.as_ptr(),
                        flags.bits(),
                        trackers.urls_ptr(),
                        trackers.tiers.as_ptr(),
                        trackers.len(),
                        infohash.as_mut_ptr(),
                        err.ptr(),
                        err.len() as i32,
                    )
                }
            }
            AddParams::Magnet {
                uri,
                save_path,
                flags,
            } => {
                let uri_c = c_string(uri, "magnet uri")?;
                let save_c = c_string(save_path, "save_path")?;
                let add = if download {
                    ffi::lt_add_torrent_magnet_download
                } else {
                    ffi::lt_add_torrent_magnet
                };
                unsafe {
                    add(
                        self.ptr,
                        uri_c.as_ptr(),
                        save_c.as_ptr(),
                        flags.bits(),
                        infohash.as_mut_ptr(),
                        err.ptr(),
                        err.len() as i32,
                    )
                }
            }
            AddParams::Resume {
                bytes,
                torrent,
                save_path,
                flags_set,
                flags_clear,
            } => {
                if bytes.is_empty() {
                    return Err(Error::InvalidInput("empty resume buffer"));
                }
                let save_c = save_path.map(|p| c_string(p, "save_path")).transpose()?;
                let (t_ptr, t_len) = match torrent.as_ref() {
                    Some(t) if !t.is_empty() => (t.as_ptr(), t.len()),
                    _ => (std::ptr::null(), 0),
                };
                let add = if download {
                    ffi::lt_add_torrent_resume_download
                } else {
                    ffi::lt_add_torrent_resume_ex
                };
                unsafe {
                    add(
                        self.ptr,
                        bytes.as_ptr(),
                        bytes.len(),
                        t_ptr,
                        t_len,
                        save_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                        flags_set.bits(),
                        flags_clear.bits(),
                        infohash.as_mut_ptr(),
                        err.ptr(),
                        err.len() as i32,
                    )
                }
            }
        };

        if raw_handle == 0 {
            return Err(Error::Shim(err.into_string()));
        }
        Ok(TorrentHandle {
            id: raw_handle as u64,
            infohash: InfoHash(infohash),
        })
    }

    #[tracing::instrument(name = "ffi.remove_torrent", level = "debug", skip_all, fields(infohash = %h.infohash, delete_files = delete_files, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn remove_torrent(&self, h: TorrentHandle, delete_files: bool) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe {
            ffi::lt_remove_torrent(self.ptr, h.id as ffi::lt_handle, delete_files as i32)
        };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    #[tracing::instrument(name = "ffi.torrent_pause", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn pause_torrent(&self, h: TorrentHandle) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe { ffi::lt_torrent_pause(self.ptr, h.id as ffi::lt_handle) };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    #[tracing::instrument(name = "ffi.torrent_resume", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn resume_torrent(&self, h: TorrentHandle) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe { ffi::lt_torrent_resume(self.ptr, h.id as ffi::lt_handle) };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    #[tracing::instrument(name = "ffi.torrent_set_upload_limit", level = "debug", skip_all, fields(infohash = %h.infohash, bytes_per_sec = bytes_per_sec, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn set_upload_limit(&self, h: TorrentHandle, bytes_per_sec: i32) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe {
            ffi::lt_torrent_set_upload_limit(self.ptr, h.id as ffi::lt_handle, bytes_per_sec)
        };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    #[tracing::instrument(name = "ffi.torrent_set_file_priority", level = "debug", skip_all, fields(infohash = %h.infohash, file_idx = file_idx, priority = priority, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn set_file_priority(&self, h: TorrentHandle, file_idx: i32, priority: u8) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe {
            ffi::lt_torrent_set_file_priority(self.ptr, h.id as ffi::lt_handle, file_idx, priority)
        };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    /// Re-hash the payload against the torrent's piece hashes (v1 SHA-1 / v2
    /// SHA-256 merkle). Asynchronous — completion arrives as
    /// `Alert::TorrentChecked`.
    #[tracing::instrument(name = "ffi.torrent_force_recheck", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn force_recheck(&self, h: TorrentHandle) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe { ffi::lt_torrent_force_recheck(self.ptr, h.id as ffi::lt_handle) };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    /// Announce to every tracker now instead of at the next scheduled
    /// interval. Fire-and-forget — the outcome arrives as tracker alerts.
    #[tracing::instrument(name = "ffi.torrent_force_reannounce", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn force_reannounce(&self, h: TorrentHandle) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe { ffi::lt_torrent_force_reannounce(self.ptr, h.id as ffi::lt_handle) };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    /// Clear `flags` on one torrent; bits it does not carry stay as they are.
    ///
    /// Only the discovery guards — [`TorrentFlags::DISABLE_PEX`],
    /// [`TorrentFlags::DISABLE_DHT`] and [`TorrentFlags::DISABLE_LSD`] — may
    /// be cleared: anything else is [`Error::InvalidInput`] and reaches no
    /// torrent, so this can never lift upload mode. libtorrent writes the
    /// three bits into resume data, so the change survives a restart only
    /// once a resume save follows it.
    #[tracing::instrument(name = "ffi.torrent_unset_flags", level = "debug", skip_all, fields(infohash = %h.infohash, flags = flags.bits(), duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn unset_flags(&self, h: TorrentHandle, flags: TorrentFlags) -> Result<()> {
        let _timed = Timed::start();
        let clearable =
            TorrentFlags::DISABLE_PEX | TorrentFlags::DISABLE_DHT | TorrentFlags::DISABLE_LSD;
        if !clearable.contains(flags) {
            return Err(Error::InvalidInput(
                "only DISABLE_PEX, DISABLE_DHT and DISABLE_LSD can be cleared",
            ));
        }
        let rc =
            unsafe { ffi::lt_torrent_unset_flags(self.ptr, h.id as ffi::lt_handle, flags.bits()) };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    /// Put one torrent back under the no-download invariant every add
    /// applies: clear [`FORBIDDEN_TORRENT_FLAGS`], then set
    /// [`TorrentFlags::UPLOAD_MODE`]. It takes no flags, so it can never lift
    /// upload mode or set anything else. It also ends the torrent's download
    /// opt-in, so [`Session::set_download`] cannot lift upload mode again.
    #[tracing::instrument(name = "ffi.torrent_enforce_no_download", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn enforce_no_download(&self, h: TorrentHandle) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe { ffi::lt_torrent_enforce_no_download(self.ptr, h.id as ffi::lt_handle) };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    /// Stop or restart the downloading of a torrent added with
    /// [`Session::add_torrent_download`]. Stopping puts it under the
    /// no-download invariant but keeps its opt-in; restarting clears upload
    /// mode again, including the upload mode libtorrent sets itself after a
    /// failed write.
    ///
    /// Enabling a torrent without the opt-in changes nothing and fails with
    /// [`Error::TorrentNotFound`], the one error every per-torrent command
    /// reports.
    #[tracing::instrument(name = "ffi.torrent_set_download", level = "debug", skip_all, fields(infohash = %h.infohash, enable = enable, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn set_download(&self, h: TorrentHandle, enable: bool) -> Result<()> {
        let _timed = Timed::start();
        let rc = unsafe {
            ffi::lt_torrent_set_download(self.ptr, h.id as ffi::lt_handle, enable as i32)
        };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    /// What one torrent has downloaded and has left to download, whether or
    /// not it opted in. Synchronous: libtorrent answers from its network
    /// thread.
    #[tracing::instrument(name = "ffi.torrent_download_counters", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn download_counters(&self, h: TorrentHandle) -> Result<DownloadCounters> {
        let _timed = Timed::start();
        // SAFETY: plain integers, for which all-zero is a value.
        let mut raw: ffi::lt_download_counters = unsafe { std::mem::zeroed() };
        let mut err = ErrBuf::new();
        let rc = unsafe {
            ffi::lt_torrent_download_counters(
                self.ptr,
                h.id as ffi::lt_handle,
                &mut raw,
                err.ptr(),
                err.len() as i32,
            )
        };
        if rc != ffi::LT_OK as i32 {
            return Err(query_error(h, err));
        }
        Ok(DownloadCounters::from_raw(&raw))
    }

    /// Whether libtorrent is moving the torrent's storage now
    /// (`torrent_status::moving_storage`). Synchronous: libtorrent answers
    /// from its network thread, after every call this session made before.
    ///
    /// libtorrent clears it in the step that sets the new save path on
    /// success, before it posts `Alert::StorageMoved` or
    /// `Alert::StorageMovedFailed`. Once [`Session::move_storage`] returned,
    /// `false` with the save path not at its destination is a move that
    /// ended without landing, whether its alert comes or was dropped.
    #[tracing::instrument(name = "ffi.torrent_moving_storage", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn moving_storage(&self, h: TorrentHandle) -> Result<bool> {
        let _timed = Timed::start();
        let mut moving = 0u8;
        let mut err = ErrBuf::new();
        let rc = unsafe {
            ffi::lt_torrent_moving_storage(
                self.ptr,
                h.id as ffi::lt_handle,
                &mut moving,
                err.ptr(),
                err.len() as i32,
            )
        };
        if rc != ffi::LT_OK as i32 {
            return Err(query_error(h, err));
        }
        Ok(moving != 0)
    }

    /// Relocate the torrent's payload, letting libtorrent perform the move so
    /// its storage state stays consistent. Asynchronous — completion arrives
    /// as `Alert::StorageMoved` or `Alert::StorageMovedFailed`.
    #[tracing::instrument(name = "ffi.torrent_move_storage", level = "debug", skip_all, fields(infohash = %h.infohash, new_path = new_path, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn move_storage(&self, h: TorrentHandle, new_path: &str, flags: MoveFlags) -> Result<()> {
        let _timed = Timed::start();
        let path = c_string(new_path, "new_path")?;
        let rc = unsafe {
            ffi::lt_torrent_move_storage(
                self.ptr,
                h.id as ffi::lt_handle,
                path.as_ptr(),
                flags as u32,
            )
        };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    #[tracing::instrument(name = "ffi.save_resume_data", level = "debug", skip_all, fields(infohash = %h.infohash, flags = flags.bits(), duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn save_resume_data(&self, h: TorrentHandle, flags: ResumeFlags) -> Result<()> {
        let _timed = Timed::start();
        let rc =
            unsafe { ffi::lt_save_resume_data(self.ptr, h.id as ffi::lt_handle, flags.bits()) };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    /// Name, size, save path, upload limit and added time of one torrent.
    /// Synchronous: libtorrent answers from its network thread.
    #[tracing::instrument(name = "ffi.torrent_details", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn torrent_details(&self, h: TorrentHandle) -> Result<TorrentDetails> {
        let _timed = Timed::start();
        let mut raw = DetailsGuard::new();
        let mut err = ErrBuf::new();
        let rc = unsafe {
            ffi::lt_torrent_details(
                self.ptr,
                h.id as ffi::lt_handle,
                &mut raw.0,
                err.ptr(),
                err.len() as i32,
            )
        };
        if rc != ffi::LT_OK as i32 {
            return Err(query_error(h, err));
        }
        Ok(raw.details())
    }

    /// The torrent's files in index order, or `None` while its metadata has
    /// not arrived yet (a magnet still fetching it).
    ///
    /// The whole list in one page, so the shim's page bounds apply to the
    /// whole torrent: one of more than `LT_MAX_TORRENT_FILES` files, or whose
    /// paths together exceed `LT_MAX_TORRENT_PATH_BYTES`, is an
    /// [`Error::Shim`], never a truncated list. Paths are never truncated.
    /// A handle the session no longer holds is [`Error::TorrentNotFound`].
    pub fn torrent_files(&self, h: TorrentHandle) -> Result<Option<Vec<TorrentFile>>> {
        self.torrent_files_raw(h, 0, usize::MAX)
            .map(RawFileList::into_files)
    }

    /// At most `limit` of the torrent's files, from index `start` on, and
    /// how many it has in all; `None` while its metadata has not arrived.
    ///
    /// Only the page is copied out of the session, so listing a large
    /// torrent page by page costs each page its own size, not the whole list.
    pub fn torrent_files_page(
        &self,
        h: TorrentHandle,
        start: u32,
        limit: u32,
    ) -> Result<Option<FilePage>> {
        self.torrent_files_raw(h, start as usize, limit as usize)
            .map(RawFileList::into_page)
    }

    /// At most `limit` of the torrent's files from index `start` on, as the
    /// shim returned them, unconverted. `limit` `usize::MAX` is the whole list.
    ///
    /// Converting is a copy of every path in the page, and needs nothing from
    /// the session. A caller that serialises session access behind a lock
    /// takes this under the lock and calls [`RawFileList::into_page`] or
    /// [`RawFileList::into_files`] after releasing it.
    #[tracing::instrument(name = "ffi.torrent_files", level = "debug", skip_all, fields(infohash = %h.infohash, start = start, limit = limit, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn torrent_files_raw(
        &self,
        h: TorrentHandle,
        start: usize,
        limit: usize,
    ) -> Result<RawFileList> {
        let _timed = Timed::start();
        let mut list = FileListGuard::new();
        let mut err = ErrBuf::new();
        let rc = unsafe {
            ffi::lt_torrent_files(
                self.ptr,
                h.id as ffi::lt_handle,
                start,
                limit,
                &mut list.0,
                err.ptr(),
                err.len() as i32,
            )
        };
        if rc != ffi::LT_OK as i32 {
            return Err(query_error(h, err));
        }
        Ok(RawFileList(list))
    }

    /// The torrent's trackers, tier by tier, with their announce state.
    #[tracing::instrument(name = "ffi.torrent_trackers", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn torrent_trackers(&self, h: TorrentHandle) -> Result<Vec<TrackerEntry>> {
        let _timed = Timed::start();
        let mut list = TrackerListGuard::new();
        let mut err = ErrBuf::new();
        let rc = unsafe {
            ffi::lt_torrent_trackers(
                self.ptr,
                h.id as ffi::lt_handle,
                &mut list.0,
                err.ptr(),
                err.len() as i32,
            )
        };
        if rc != ffi::LT_OK as i32 {
            return Err(query_error(h, err));
        }
        Ok(list.entries().iter().map(TrackerEntry::from_raw).collect())
    }

    /// Asks libtorrent to post a `state_update_alert` carrying every torrent
    /// whose status changed since the last one; a torrent whose status did
    /// not change is left out (see [`Session::torrent_statuses`]).
    /// Asynchronous: the alert arrives through [`Session::pop_alert`].
    #[tracing::instrument(name = "ffi.post_torrent_updates", level = "debug", skip_all, fields(duration_us = tracing::field::Empty))]
    pub fn post_torrent_updates(&self) {
        let _timed = Timed::start();
        unsafe { ffi::lt_post_torrent_updates(self.ptr) }
    }

    /// Every torrent's status, read from the session now, in the shape a
    /// `state_update_alert` carries, whether or not it changed since the last
    /// [`Session::post_torrent_updates`]. libtorrent posts a torrent again
    /// only once its status changes again, so this is the only way to learn
    /// the status of a paused or idle torrent whose update was dropped.
    #[tracing::instrument(name = "ffi.torrent_statuses", level = "debug", skip_all, fields(duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn torrent_statuses(&self) -> Result<Vec<TorrentStatusView>> {
        let _timed = Timed::start();
        let mut list = StatusListGuard::new();
        let mut err = ErrBuf::new();
        let rc =
            unsafe { ffi::lt_torrent_statuses(self.ptr, &mut list.0, err.ptr(), err.len() as i32) };
        if rc != ffi::LT_OK as i32 {
            return Err(Error::Shim(err.into_string()));
        }
        Ok(list
            .statuses()
            .iter()
            .filter_map(TorrentStatusView::from_raw)
            .collect())
    }

    /// Triggers a `session_stats_alert` with the current counters.
    #[tracing::instrument(name = "ffi.post_session_stats", level = "debug", skip_all, fields(duration_us = tracing::field::Empty))]
    pub fn post_session_stats(&self) {
        let _timed = Timed::start();
        unsafe { ffi::lt_post_session_stats(self.ptr) }
    }

    /// The next alert this crate translates, or `None` once there is none.
    ///
    /// Each call that finds the shim's own queue empty first pops and
    /// translates whatever libtorrent has queued, so `None` means a fresh
    /// libtorrent pop added nothing. An alert whose kind this crate does not
    /// translate is freed, counted into [`Session::alert_translate_errors`],
    /// and skipped in favour of the next one, so it never ends the queue.
    pub fn pop_alert(&self) -> Option<Alert> {
        skip_unknown(&self.unknown_alerts, || {
            let mut raw: ffi::lt_alert_union = unsafe { std::mem::zeroed() };
            let got = unsafe { ffi::lt_pop_alert(self.ptr, &mut raw) };
            if got == 0 {
                return None;
            }
            // SAFETY: raw is uninitialized only outside this branch; here it
            // was filled by lt_pop_alert.
            Some(unsafe { Alert::from_raw_owned(&mut raw) })
        })
    }

    /// How many alerts this session popped from libtorrent and then dropped
    /// because translating them failed: the shim's own count, of alerts it
    /// could not copy out, plus every alert [`Session::pop_alert`] skipped
    /// because its kind is none this crate translates. Either is an alert the
    /// daemon never saw, and each is dropped on its own while the rest of the
    /// queue is still delivered, so a nonzero count is alerts lost one at a
    /// time, not a stalled queue. Monotonic for the session's lifetime.
    #[tracing::instrument(name = "ffi.alert_translate_errors", level = "debug", skip_all, fields(duration_us = tracing::field::Empty))]
    pub fn alert_translate_errors(&self) -> u64 {
        let _timed = Timed::start();
        let shim = unsafe { ffi::lt_alert_translate_errors(self.ptr) };
        shim.saturating_add(self.unknown_alerts.get())
    }

    /// Test-only: hand torrent `h` the peer at `peer` to connect to.
    /// Asynchronous; the session dials it once the torrent wants peers, and
    /// calling again for a peer it already knows is harmless.
    ///
    /// The daemon never dials a peer by address. This exists so a test can put
    /// a seeder next to a torrent and show the torrent takes nothing from it.
    #[cfg(feature = "test-api")]
    #[tracing::instrument(name = "ffi.test_connect_peer", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn connect_peer(&self, h: TorrentHandle, peer: std::net::SocketAddr) -> Result<()> {
        let _timed = Timed::start();
        let ip = c_string(peer.ip().to_string(), "peer ip")?;
        let rc = unsafe {
            ffi::lt_test_connect_peer(self.ptr, h.id as ffi::lt_handle, ip.as_ptr(), peer.port())
        };
        if rc == ffi::LT_OK as i32 {
            Ok(())
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    /// Test-only: the payload bytes torrent `h` has received from peers since
    /// it last started announcing (libtorrent's `total_payload_download`,
    /// which a resume after a pause, or a recheck, zeroes).
    ///
    /// How a test shows that no torrent added without the download opt-in
    /// downloads; [`Session::download_counters`] reads the same field.
    #[cfg(feature = "test-api")]
    #[tracing::instrument(name = "ffi.test_total_payload_download", level = "debug", skip_all, fields(infohash = %h.infohash, duration_us = tracing::field::Empty), err(level = "debug"))]
    pub fn total_payload_download(&self, h: TorrentHandle) -> Result<u64> {
        let _timed = Timed::start();
        let mut out = 0u64;
        let rc = unsafe {
            ffi::lt_test_total_payload_download(self.ptr, h.id as ffi::lt_handle, &mut out)
        };
        if rc == ffi::LT_OK as i32 {
            Ok(out)
        } else {
            Err(Error::TorrentNotFound(h.infohash))
        }
    }

    /// Every alert, popped until [`Session::pop_alert`] returns `None`.
    ///
    /// Unbounded: since each empty shim queue triggers another libtorrent
    /// pop, alerts libtorrent posts while this runs are returned too, and it
    /// ends only at a pop that finds nothing. Tests and the bench use it; the
    /// engine's poll loop calls [`Session::drain_alerts_up_to`] instead, so
    /// that a burst cannot hold its session lock for the whole burst.
    pub fn drain_alerts(&self) -> Vec<Alert> {
        self.drain_alerts_up_to(usize::MAX)
    }

    /// At most `max` alerts, popped as [`Session::pop_alert`] pops them.
    /// Whatever is left stays queued for the next call, so a caller holding
    /// a lock across this bounds how long it holds it. `max` 0 pops nothing,
    /// libtorrent's queue included.
    ///
    /// One `ffi.pop_alerts` span for the batch rather than one per
    /// [`Session::pop_alert`]: the alert loop pops thousands a second under
    /// load, and a span per alert would be a span per torrent event.
    #[tracing::instrument(name = "ffi.pop_alerts", level = "debug", skip_all, fields(max = max, popped = tracing::field::Empty, duration_us = tracing::field::Empty))]
    pub fn drain_alerts_up_to(&self, max: usize) -> Vec<Alert> {
        let _timed = Timed::start();
        let mut out = Vec::new();
        while out.len() < max {
            match self.pop_alert() {
                Some(a) => out.push(a),
                None => break,
            }
        }
        tracing::Span::current().record("popped", out.len());
        out
    }
}

/// A torrent's file list as the shim filled it, owned until dropped.
///
/// Not `Send`: it owns a buffer the shim allocated, and nothing here needs to
/// move it across threads.
pub struct RawFileList(FileListGuard);

impl std::fmt::Debug for RawFileList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawFileList")
            .field("has_metadata", &(self.0 .0.has_metadata != 0))
            .field("num_files", &self.0.entries().len())
            .field("total_files", &self.0 .0.total_files)
            .field("first_index", &self.0 .0.first_index)
            .finish()
    }
}

impl RawFileList {
    /// The page's files in index order, or `None` while the torrent's
    /// metadata has not arrived.
    pub fn into_files(self) -> Option<Vec<TorrentFile>> {
        self.into_page().map(|p| p.files)
    }

    /// The page with the torrent's file count, or `None` while the torrent's
    /// metadata has not arrived.
    pub fn into_page(self) -> Option<FilePage> {
        let raw = &self.0 .0;
        if raw.has_metadata == 0 {
            return None;
        }
        // Both fit: libtorrent indexes files with an int.
        let total = u32::try_from(raw.total_files).unwrap_or(u32::MAX);
        let first = u32::try_from(raw.first_index).unwrap_or(u32::MAX);
        Some(FilePage {
            total,
            files: (first..)
                .zip(self.0.entries())
                // SAFETY: the shim filled these entries, and their paths
                // live in the list until the guard drops, after this copy.
                .map(|(i, f)| unsafe { TorrentFile::from_raw(i, f) })
                .collect(),
        })
    }
}

/// The first alert `pop` yields that translated, counting into `unknown` each
/// one it skips. `pop` answers `None` once the queue is empty, and
/// `Some(None)` for an alert whose kind is none this crate translates.
fn skip_unknown(
    unknown: &Cell<u64>,
    mut pop: impl FnMut() -> Option<Option<Alert>>,
) -> Option<Alert> {
    loop {
        match pop()? {
            Some(alert) => return Some(alert),
            None => unknown.set(unknown.get().saturating_add(1)),
        }
    }
}

/// [`AddParams::File`]'s `trackers` in the shape the shim takes them: one
/// C string per URL, and each URL's tier alongside it. Shared with
/// [`crate::add_trackers_allowed`], which reads an add's trackers as the add
/// hands them over.
pub(crate) struct TrackerOverride {
    _urls: Vec<CString>,
    ptrs: Vec<*const std::os::raw::c_char>,
    pub(crate) tiers: Vec<i32>,
}

impl TrackerOverride {
    pub(crate) fn new(trackers: &[Vec<String>]) -> Result<Self> {
        let mut urls = Vec::new();
        let mut tiers = Vec::new();
        for (tier, tier_urls) in trackers.iter().enumerate() {
            for url in tier_urls {
                urls.push(c_string(url.as_str(), "tracker url")?);
                tiers.push(i32::try_from(tier).unwrap_or(i32::MAX));
            }
        }
        let ptrs = urls.iter().map(|c| c.as_ptr()).collect();
        Ok(Self {
            _urls: urls,
            ptrs,
            tiers,
        })
    }

    /// Null when there are none, which the shim reads as "keep the
    /// `.torrent`'s".
    pub(crate) fn urls_ptr(&self) -> *const *const std::os::raw::c_char {
        if self.ptrs.is_empty() {
            std::ptr::null()
        } else {
            self.ptrs.as_ptr()
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.ptrs.len()
    }
}

/// Destroys the session: pauses it, which sends every torrent's tracker
/// `stopped` announces while its sockets are open, and waits until each is
/// answered or `stop_tracker_timeout` has passed; then frees every alert
/// payload still queued in the shim, and blocks while libtorrent shuts the
/// session down, for as long as that takes under libtorrent's own timeouts.
/// Without the pause, a UDP tracker's `stopped` announce was queued as
/// libtorrent closed the UDP sockets, and never sent. Every
/// [`TorrentHandle`] the session issued names nothing afterwards. Alerts
/// already popped own their payloads and outlive it.
impl Drop for Session {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let span =
                tracing::debug_span!("ffi.session_destroy", duration_us = tracing::field::Empty);
            let _entered = span.enter();
            let _timed = Timed::start();
            unsafe { ffi::lt_session_destroy(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Map a failed per-torrent query to an error: the shim's unknown-handle
/// marker (an id it never issued, or a torrent libtorrent already removed)
/// becomes `TorrentNotFound`, anything else is a libtorrent failure.
fn query_error(h: TorrentHandle, err: ErrBuf) -> Error {
    let msg = err.into_string();
    let marker = &ffi::LT_ERR_UNKNOWN_HANDLE_MSG[..ffi::LT_ERR_UNKNOWN_HANDLE_MSG.len() - 1];
    if msg.as_bytes() == marker {
        Error::TorrentNotFound(h.infohash)
    } else if msg.is_empty() {
        Error::Shim("unknown shim error".into())
    } else {
        Error::Shim(msg)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;
    use std::time::Duration;
    use std::time::Instant;

    use super::*;
    use crate::alert::AlertKind;
    use crate::metadata::InfoHashes;
    use crate::probe::info_hash_from_magnet;
    use crate::probe::info_hash_from_torrent;
    use crate::probe::info_hashes_from_torrent;

    #[test]
    fn an_alert_of_an_unknown_kind_is_skipped_and_counted() {
        let dropped = |bits| {
            Some(Alert::AlertsDropped {
                hdr: crate::alert::AlertHeader {
                    kind: AlertKind::AlertsDropped,
                    infohash: None,
                    handle: None,
                    timestamp_us: 0,
                },
                bits,
            })
        };
        let mut queue = vec![None, None, dropped([1, 0]), None, dropped([2, 0])].into_iter();
        let unknown = Cell::new(0);
        let mut pop = || skip_unknown(&unknown, || queue.next());
        assert!(matches!(
            pop(),
            Some(Alert::AlertsDropped { bits: [1, 0], .. })
        ));
        assert_eq!(unknown.get(), 2);
        assert!(matches!(
            pop(),
            Some(Alert::AlertsDropped { bits: [2, 0], .. })
        ));
        assert_eq!(unknown.get(), 3);
        assert!(pop().is_none(), "an empty queue is the end");
        assert_eq!(unknown.get(), 3);
    }

    #[test]
    fn the_resume_constructor_clears_exactly_the_forbidden_flags() {
        let AddParams::Resume {
            flags_set,
            flags_clear,
            ..
        } = AddParams::resume(vec![])
        else {
            unreachable!()
        };
        assert_eq!(flags_set, TorrentFlags::UPLOAD_MODE);
        assert_eq!(flags_clear, FORBIDDEN_TORRENT_FLAGS);
        assert!(!FORBIDDEN_TORRENT_FLAGS.contains(TorrentFlags::UPLOAD_MODE));
    }

    /// The shim's `forbidden_torrent_flags`, which it clears on every add
    /// whatever the caller passes, is the set this crate states: the two
    /// copies of the list name the same flags. The engine's add policy
    /// states it from [`FORBIDDEN_TORRENT_FLAGS`] itself.
    #[test]
    fn the_shims_forbidden_flags_are_this_crates() {
        let shim = include_str!("../../libtorrent-sys/shim/shim_session_add.cpp");
        let (_, rest) = shim
            .split_once("forbidden_torrent_flags =")
            .expect("the shim defines forbidden_torrent_flags");
        let (expr, _) = rest.split_once(';').expect("a terminated definition");
        let names: Vec<&str> = expr
            .split('|')
            .map(|term| {
                term.trim()
                    .strip_prefix("lt::torrent_flags::")
                    .unwrap_or_else(|| panic!("a term that is not a torrent flag: {term:?}"))
            })
            .collect();
        let shim_set = names.iter().fold(TorrentFlags::empty(), |set, name| {
            set | TorrentFlags::from_name(&name.to_ascii_uppercase())
                .unwrap_or_else(|| panic!("the shim forbids {name}, which TorrentFlags lacks"))
        });
        assert_eq!(shim_set, FORBIDDEN_TORRENT_FLAGS, "shim: {names:?}");
        assert_eq!(names.len(), FORBIDDEN_TORRENT_FLAGS.iter().count());
    }

    /// Two real sessions on loopback, with nothing to discover peers but the
    /// magnet's own `x.pe`.
    fn loopback_settings() -> Settings {
        let mut s = Settings::server_seed_overrides();
        s.enable_dht = Some(false);
        s.enable_lsd = Some(false);
        s.enable_upnp = Some(false);
        s.enable_natpmp = Some(false);
        s.listen_interfaces = Some("127.0.0.1:0".into());
        s
    }

    /// The keys a tunnel-DNS profile's session is built with are settings
    /// libtorrent knows: the shim refuses a name `setting_by_name` does not,
    /// so a misspelt one fails the session rather than going unapplied.
    #[test]
    fn a_session_takes_the_tracker_proxy_settings() {
        let mut s = loopback_settings();
        s.proxy_type = Some(3);
        s.proxy_hostname = Some("127.0.0.1".into());
        s.proxy_port = Some(1080);
        s.proxy_username = Some("u".into());
        s.proxy_password = Some("p".into());
        s.proxy_hostnames = Some(true);
        s.proxy_peer_connections = Some(false);
        s.proxy_tracker_connections = Some(true);
        s.enable_outgoing_utp = Some(false);
        s.enable_incoming_utp = Some(false);
        let session = Session::new(&s).expect("a session with the tracker proxy settings");
        session
            .apply_settings(&s)
            .expect("and the same settings applied again");
    }

    /// A single-file `.torrent` whose piece hashes are filler: serving its
    /// metadata over `ut_metadata` never reads a piece, so nothing verifies
    /// them.
    pub(crate) fn single_file_torrent(name: &str, len: usize, piece_len: usize) -> Vec<u8> {
        let pieces = vec![0xab_u8; len.div_ceil(piece_len) * 20];
        let mut out = Vec::new();
        out.extend_from_slice(b"d4:infod");
        out.extend_from_slice(format!("6:lengthi{len}e").as_bytes());
        out.extend_from_slice(format!("4:name{}:{name}", name.len()).as_bytes());
        out.extend_from_slice(format!("12:piece lengthi{piece_len}e").as_bytes());
        out.extend_from_slice(format!("6:pieces{}:", pieces.len()).as_bytes());
        out.extend_from_slice(&pieces);
        out.extend_from_slice(b"ee");
        out
    }

    /// A scratch directory removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let p = std::env::temp_dir().join(format!(
                "libtorrent-safe-{tag}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&p).expect("create scratch dir");
            Self(p)
        }

        fn path(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Poll `f` until it returns `Some` or `timeout` passes.
    fn wait_for<T>(timeout: Duration, mut f: impl FnMut() -> Option<T>) -> Option<T> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(v) = f() {
                return Some(v);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }

    /// Add `torrent` to `seed` and return the session's listen port, once the
    /// torrent's check has finished: a peer that connects while the torrent is
    /// still checking is turned away, and the fetching side would not retry it
    /// within a test's deadline.
    fn serve(seed: &Session, torrent: Vec<u8>, dir: &Scratch) -> u16 {
        seed.add_torrent(AddParams::File {
            bytes: torrent,
            save_path: dir.path(),
            flags: TorrentFlags::empty(),
            trackers: Vec::new(),
        })
        .expect("seed add");

        let (mut port, mut checked) = (None, false);
        wait_for(Duration::from_secs(10), || {
            for a in seed.drain_alerts() {
                match a {
                    Alert::ListenSucceeded { endpoint, .. } => {
                        port = endpoint
                            .rsplit_once(':')
                            .and_then(|(_, p)| p.parse::<u16>().ok())
                            .filter(|p| *p != 0)
                            .or(port);
                    }
                    Alert::TorrentChecked { .. } => checked = true,
                    _ => {}
                }
            }
            (port.is_some() && checked).then_some(())
        })
        .expect("the seed session reports its listen port and finishes its check");
        port.expect("listen port")
    }

    /// A v1+v2 hybrid test torrent kept in the repository. Not one from the
    /// `vendor/libtorrent` corpus: `cargo test` runs without the submodules.
    pub(crate) fn hybrid_torrent() -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../torrentd-pool/tests/fixtures/v2_hybrid.torrent");
        std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    }

    /// A hybrid torrent added from a btih-only magnet holds only its v1 hash
    /// until the metadata arrives, and libtorrent then gives it the v2 hash
    /// too. Every alert must go on naming it by the v1 hash it was added
    /// under: the daemon keys its state, its resume saves and its removal by
    /// that hash, and an alert under the truncated v2 one reaches none of them.
    #[test]
    fn a_hybrid_torrent_added_by_a_v1_magnet_keeps_its_v1_key_after_its_metadata() {
        let seed_dir = Scratch::new("hybrid-seed");
        let fetch_dir = Scratch::new("hybrid-fetch");
        let seed = Session::new(&loopback_settings()).expect("seed session");
        let fetch = Session::new(&loopback_settings()).expect("fetch session");

        let torrent = hybrid_torrent();
        let hashes = info_hashes_from_torrent(&torrent).expect("info hashes");
        let (v1, v2) = (
            hashes.v1.expect("hybrid has v1"),
            hashes.v2.expect("hybrid has v2"),
        );
        assert_eq!(hashes.key(), Some(v1), "a hybrid is keyed by v1");
        assert_eq!(info_hash_from_torrent(&torrent).expect("key"), v1);
        let port = serve(&seed, torrent, &seed_dir);

        drop(fetch.drain_alerts());
        let uri = format!("magnet:?xt=urn:btih:{}&x.pe=127.0.0.1:{port}", v1.to_hex());
        assert_eq!(info_hash_from_magnet(&uri).expect("magnet key"), v1);
        let h = fetch
            .add_torrent(AddParams::Magnet {
                uri,
                save_path: fetch_dir.path(),
                flags: TorrentFlags::empty(),
            })
            .expect("magnet add");
        assert_eq!(h.infohash, v1);

        let mut alerts = Vec::new();
        wait_for(Duration::from_secs(30), || {
            seed.drain_alerts();
            alerts.extend(fetch.drain_alerts());
            alerts
                .iter()
                .any(|a| matches!(a, Alert::MetadataReceived { .. }))
                .then_some(())
        })
        .expect("the metadata arrives from the seed session");

        // The scenario is the one under test only if the metadata made the
        // torrent hybrid.
        let info_section = alerts
            .iter()
            .find_map(|a| match a {
                Alert::MetadataReceived { info_section, .. } => Some(info_section.clone()),
                _ => None,
            })
            .expect("metadata alert");
        let mut received = b"d4:info".to_vec();
        received.extend_from_slice(&info_section);
        received.push(b'e');
        assert_eq!(
            info_hashes_from_torrent(&received).expect("received metadata parses"),
            InfoHashes {
                v1: Some(v1),
                v2: Some(v2)
            },
        );

        // A status update and a resume save after the metadata.
        fetch.post_torrent_updates();
        fetch
            .save_resume_data(h, ResumeFlags::empty())
            .expect("save resume data");
        let (mut saved, mut updated) = (false, false);
        wait_for(Duration::from_secs(10), || {
            for a in fetch.drain_alerts() {
                match &a {
                    Alert::SaveResumeData { .. } => saved = true,
                    Alert::StateUpdate { statuses, .. } => {
                        updated |= statuses.iter().any(|s| s.handle.id == h.id);
                    }
                    _ => {}
                }
                alerts.push(a);
            }
            (saved && updated).then_some(())
        })
        .expect("a resume save and a state update for the torrent");

        fetch.remove_torrent(h, false).expect("remove");
        wait_for(Duration::from_secs(10), || {
            alerts.extend(fetch.drain_alerts());
            alerts
                .iter()
                .any(|a| matches!(a, Alert::TorrentRemoved { .. }))
                .then_some(())
        })
        .expect("the removal is reported");

        let mut checked = Vec::new();
        for a in &alerts {
            if let Alert::StateUpdate { statuses, .. } = a {
                for s in statuses.iter().filter(|s| s.handle.id == h.id) {
                    assert_eq!(s.handle.infohash, v1, "a status view names the v1 key");
                }
            }
            let hdr = a.header();
            if hdr.handle.as_ref().is_some_and(|x| x.id == h.id)
                || matches!(a, Alert::TorrentRemoved { .. })
            {
                assert_eq!(
                    hdr.infohash,
                    Some(v1),
                    "{:?} names the torrent by its v1 key",
                    hdr.kind
                );
                checked.push(hdr.kind);
            }
        }
        for kind in [
            AlertKind::AddTorrent,
            AlertKind::MetadataReceived,
            AlertKind::SaveResumeData,
            AlertKind::TorrentRemoved,
        ] {
            assert!(checked.contains(&kind), "no {kind:?} alert was checked");
        }
    }

    /// The opt-in as the safe API gives it: each `AddParams` kind takes it, the
    /// setter reverses it, and a torrent added without it cannot gain it.
    #[test]
    fn the_download_opt_in_is_per_torrent_and_reversible() {
        let dir = Scratch::new("opt-in");
        let s = Session::new(&loopback_settings()).expect("session");
        let flags = |h: TorrentHandle| {
            let views = s.torrent_statuses().expect("statuses");
            let view = views.iter().find(|v| v.handle.id == h.id);
            TorrentFlags::from_bits_truncate(view.expect("the torrent's status").flags)
        };
        let asked = TorrentFlags::PAUSED | TorrentFlags::SEED_MODE | FORBIDDEN_TORRENT_FLAGS;
        let off = TorrentFlags::UPLOAD_MODE | TorrentFlags::SEED_MODE | FORBIDDEN_TORRENT_FLAGS;
        let file = |name: &str| AddParams::File {
            bytes: single_file_torrent(name, 64 * 1024, 16 * 1024),
            save_path: dir.path(),
            flags: asked,
            trackers: Vec::new(),
        };
        let magnet = |digit: &str| AddParams::Magnet {
            uri: format!("magnet:?xt=urn:btih:{}", digit.repeat(40)),
            save_path: dir.path(),
            flags: asked,
        };
        let resume = |name: &str| {
            let torrent = single_file_torrent(name, 64 * 1024, 16 * 1024);
            let ih = info_hash_from_torrent(&torrent).expect("info hash");
            let mut bytes = b"d11:file-format22:libtorrent resume file".to_vec();
            bytes.extend_from_slice(b"12:file-versioni1e9:info-hash20:");
            bytes.extend_from_slice(ih.as_bytes());
            bytes.extend_from_slice(b"6:pausedi1e11:upload_modei1ee");
            AddParams::Resume {
                bytes,
                torrent: Some(torrent),
                save_path: Some(dir.path()),
                flags_set: asked,
                flags_clear: TorrentFlags::empty(),
            }
        };

        for params in [file("a"), magnet("a"), resume("b")] {
            let kind = params.kind();
            let h = s.add_torrent_download(params).expect(kind);
            assert!(!flags(h).intersects(off), "{kind}: {:?}", flags(h));
            s.set_download(h, false).expect("stop");
            assert!(flags(h).contains(TorrentFlags::UPLOAD_MODE), "{kind}");
            s.set_download(h, true).expect("restart");
            assert!(!flags(h).intersects(off), "{kind}: {:?}", flags(h));
            s.enforce_no_download(h).expect("enforce");
            assert!(s.set_download(h, true).is_err(), "{kind}: the opt-in ended");
            assert!(flags(h).contains(TorrentFlags::UPLOAD_MODE), "{kind}");
        }
        for params in [file("c"), magnet("c"), resume("d")] {
            let kind = params.kind();
            let h = s.add_torrent(params).expect(kind);
            assert!(s.set_download(h, true).is_err(), "{kind}");
            assert!(flags(h).contains(TorrentFlags::UPLOAD_MODE), "{kind}");
            assert!(!flags(h).intersects(FORBIDDEN_TORRENT_FLAGS), "{kind}");
        }

        let h = s.add_torrent_download(file("e")).expect("add");
        let c = s.download_counters(h).expect("counters");
        assert_eq!(c.total_wanted, 64 * 1024);

        // Asked for in upload mode, it waits with every file skipped, and the
        // opt-in is there to start it.
        let mut held = file("f");
        if let AddParams::File { flags, .. } = &mut held {
            *flags |= TorrentFlags::UPLOAD_MODE;
        }
        let held = s.add_torrent_download(held).expect("add held");
        assert!(flags(held).contains(TorrentFlags::UPLOAD_MODE));
        let wanted = s.download_counters(held).expect("counters").total_wanted;
        assert_eq!(wanted, 0);
        s.set_download(held, true).expect("start");
        assert!(!flags(held).intersects(off));
        assert_eq!((c.total_payload_download, c.total_done), (0, 0));
        let gone = TorrentHandle {
            id: 999_999,
            infohash: h.infohash,
        };
        assert!(matches!(
            s.download_counters(gone),
            Err(Error::TorrentNotFound(ih)) if ih == h.infohash
        ));
        assert!(s.set_download(gone, false).is_err());
    }

    /// `moving_storage` as the safe API gives it: clear on a torrent no move
    /// was asked for, and a handle the session does not hold is not found.
    #[test]
    fn moving_storage_answers_for_a_held_torrent_only() {
        let dir = Scratch::new("moving");
        let s = Session::new(&loopback_settings()).expect("session");
        let h = s
            .add_torrent(AddParams::File {
                bytes: single_file_torrent("moving", 64 * 1024, 16 * 1024),
                save_path: dir.path(),
                flags: TorrentFlags::PAUSED,
                trackers: Vec::new(),
            })
            .expect("add");
        assert!(!s.moving_storage(h).expect("moving_storage"));
        let gone = TorrentHandle {
            id: 999_999,
            infohash: h.infohash,
        };
        assert!(matches!(
            s.moving_storage(gone),
            Err(Error::TorrentNotFound(ih)) if ih == h.infohash
        ));
    }

    /// A magnet whose torrent is removed after its metadata arrived but before
    /// the `metadata_received_alert` is popped. Translating that alert used to
    /// throw (the torrent it names no longer exists), which took every alert
    /// in the same pop with it: `add_torrent`, `torrent_removed`, and any other
    /// torrent's alerts in the batch.
    #[test]
    fn a_torrent_removed_before_its_metadata_alert_is_popped_loses_no_alerts() {
        let seed_dir = Scratch::new("seed");
        let fetch_dir = Scratch::new("fetch");
        let seed = Session::new(&loopback_settings()).expect("seed session");
        let fetch = Session::new(&loopback_settings()).expect("fetch session");

        let torrent = single_file_torrent("payload.bin", 64 * 1024, 16 * 1024);
        let ih = info_hash_from_torrent(&torrent).expect("info hash");
        let port = serve(&seed, torrent, &seed_dir);

        // Anything the fetching session posted before the magnet is not what
        // this test is about.
        drop(fetch.drain_alerts());
        let h = fetch
            .add_torrent(AddParams::Magnet {
                uri: format!("magnet:?xt=urn:btih:{}&x.pe=127.0.0.1:{port}", ih.to_hex()),
                save_path: fetch_dir.path(),
                flags: TorrentFlags::empty(),
            })
            .expect("magnet add");

        // Watch for the metadata without popping the fetching session's
        // alerts, so its metadata_received_alert is still queued.
        wait_for(Duration::from_secs(30), || {
            seed.drain_alerts();
            fetch.torrent_details(h).ok().filter(|d| d.has_metadata)
        })
        .expect("the metadata arrives from the seed session");

        fetch.remove_torrent(h, false).expect("remove");
        // A synchronous session call runs on libtorrent's network thread after
        // the removal it queued. The torrent object itself is freed a little
        // later, once its peer connection and disk jobs let go of it, and
        // nothing observable without a pop says when; only then does the
        // alert's handle stop resolving. A pause well past that (20 ms already
        // reproduced the loss) puts the pop after it.
        fetch.is_paused().expect("session barrier");
        std::thread::sleep(Duration::from_millis(500));

        let mut kinds = Vec::new();
        wait_for(Duration::from_secs(10), || {
            kinds.extend(fetch.drain_alerts().iter().map(|a| a.header().kind));
            kinds.contains(&AlertKind::TorrentRemoved).then_some(())
        });

        for kind in [
            AlertKind::AddTorrent,
            AlertKind::MetadataReceived,
            AlertKind::TorrentRemoved,
        ] {
            assert!(
                kinds.contains(&kind),
                "{kind:?} was not delivered; delivered: {kinds:?}"
            );
        }
        assert_eq!(
            fetch.alert_translate_errors(),
            0,
            "no alert failed to translate"
        );
    }

    #[test]
    fn an_add_names_its_kind() {
        let file = AddParams::File {
            bytes: vec![1],
            save_path: String::new(),
            flags: TorrentFlags::empty(),
            trackers: Vec::new(),
        };
        let magnet = AddParams::Magnet {
            uri: String::new(),
            save_path: String::new(),
            flags: TorrentFlags::empty(),
        };
        let kinds = [
            file.kind(),
            magnet.kind(),
            AddParams::resume(vec![1]).kind(),
        ];
        assert_eq!(kinds, ["file", "magnet", "resume"]);
    }

    /// The session-wide calls do what they say: pause and resume are read
    /// back, the saved state restores a session, settings libtorrent cannot
    /// take are refused, and stats come when asked for.
    #[test]
    fn the_session_wide_calls_are_read_back() {
        let s = Session::new(&loopback_settings()).expect("session");
        assert!(format!("{s:?}").starts_with("Session {"), "{s:?}");

        assert!(!s.is_paused().expect("is_paused"));
        s.pause().expect("pause");
        assert!(s.is_paused().expect("is_paused"), "paused after pause");
        s.resume().expect("resume");
        assert!(!s.is_paused().expect("is_paused"), "running after resume");

        let state = s.save_state().expect("save_state");
        assert!(
            state.len() > 2 && state.first() == Some(&b'd') && state.last() == Some(&b'e'),
            "a bencoded dictionary: {state:?}"
        );
        Session::with_state(&loopback_settings(), &state).expect("restored from it");

        let mut out_of_range = loopback_settings();
        out_of_range.connections_limit = Some(u32::MAX);
        assert!(
            matches!(s.apply_settings(&out_of_range), Err(Error::Shim(m)) if m.contains("out of range")),
            "a connections_limit past i32 is refused"
        );

        drop(s.drain_alerts());
        s.post_session_stats();
        let counters = wait_for(Duration::from_secs(10), || {
            s.drain_alerts().into_iter().find_map(|a| match a {
                Alert::SessionStats { counters, .. } => Some(counters),
                _ => None,
            })
        })
        .expect("a session_stats alert after post_session_stats");
        assert!(!counters.is_empty());

        assert_eq!(s.alert_translate_errors(), 0);
        s.unknown_alerts.set(3);
        assert_eq!(s.alert_translate_errors(), 3, "skipped alerts are counted");
    }

    /// The per-torrent commands reach the torrent, and the session's refusal
    /// of a handle it never issued comes back as an error, not as `Ok`.
    #[test]
    fn per_torrent_commands_are_applied_or_refused() {
        let dir = Scratch::new("commands");
        let moved = Scratch::new("commands-moved");
        let s = Session::new(&loopback_settings()).expect("session");
        let h = s
            .add_torrent(AddParams::File {
                bytes: single_file_torrent("commands", 64 * 1024, 16 * 1024),
                save_path: dir.path(),
                flags: TorrentFlags::empty(),
                trackers: Vec::new(),
            })
            .expect("add");
        assert_ne!(h.raw_id(), 0);

        let files = s.torrent_files(h).expect("files").expect("metadata");
        assert_eq!(files.len(), 1);
        assert_eq!(
            (files[0].path.as_str(), files[0].size),
            ("commands", 64 * 1024)
        );
        let page = s
            .torrent_files_page(h, 0, 10)
            .expect("page")
            .expect("metadata");
        assert_eq!((page.total, page.files.len()), (1, 1));
        let raw = s.torrent_files_raw(h, 0, 10).expect("raw");
        let shown = format!("{raw:?}");
        assert!(
            shown.contains("has_metadata: true") && shown.contains("num_files: 1"),
            "{shown}"
        );

        s.set_file_priority(h, 0, 1).expect("set_file_priority");
        let priority = wait_for(Duration::from_secs(5), || {
            let f = s.torrent_files(h).ok()??;
            (f[0].priority == 1).then_some(())
        });
        assert!(priority.is_some(), "the priority set is the one reported");
        s.force_reannounce(h).expect("force_reannounce");
        s.unset_flags(h, TorrentFlags::DISABLE_PEX | TorrentFlags::DISABLE_DHT)
            .expect("unset_flags");
        s.move_storage(h, &moved.path(), MoveFlags::DontReplace)
            .expect("move_storage");

        let gone = TorrentHandle {
            id: 999_999,
            infohash: h.infohash,
        };
        for (op, refused) in [
            ("set_file_priority", s.set_file_priority(gone, 0, 1)),
            ("force_reannounce", s.force_reannounce(gone)),
            (
                "move_storage",
                s.move_storage(gone, &moved.path(), MoveFlags::DontReplace),
            ),
        ] {
            assert!(
                matches!(refused, Err(Error::TorrentNotFound(ih)) if ih == h.infohash),
                "{op}: {refused:?}"
            );
        }
        assert!(matches!(
            s.torrent_files_page(gone, 0, 10),
            Err(Error::TorrentNotFound(_))
        ));
    }

    /// Dropping the session shuts libtorrent down, which closes its listen
    /// socket: the port is free to bind again.
    #[test]
    fn dropping_the_session_releases_its_listen_port() {
        let s = Session::new(&loopback_settings()).expect("session");
        let port = wait_for(Duration::from_secs(10), || {
            s.drain_alerts().into_iter().find_map(|a| match a {
                Alert::ListenSucceeded { endpoint, .. } => endpoint
                    .rsplit_once(':')
                    .and_then(|(_, p)| p.parse::<u16>().ok())
                    .filter(|p| *p != 0),
                _ => None,
            })
        })
        .expect("the session listens");
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", port)).is_err(),
            "the session holds {port}"
        );
        drop(s);
        std::net::TcpListener::bind(("127.0.0.1", port))
            .unwrap_or_else(|e| panic!("{port} is free once the session is dropped: {e}"));
    }

    /// A listen port another socket holds, for TCP or for UDP alone, is a
    /// listen failure at that port: the session opens no socket on the next
    /// port up, nor on one the system picks.
    #[test]
    fn a_taken_listen_port_fails_rather_than_moving() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("hold a TCP port");
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("hold a UDP port");
        for (transport, taken) in [
            ("tcp", tcp.local_addr().unwrap().to_string()),
            ("udp", udp.local_addr().unwrap().to_string()),
        ] {
            let mut settings = loopback_settings();
            settings.listen_interfaces = Some(taken.clone());
            let s = Session::new(&settings).expect("session");
            let outcome = wait_for(Duration::from_secs(10), || {
                s.drain_alerts().into_iter().find_map(|a| match a {
                    Alert::ListenSucceeded { endpoint, .. } => Some(("up", endpoint)),
                    Alert::ListenFailed { endpoint, .. } => Some(("failed", endpoint)),
                    _ => None,
                })
            })
            .expect("a listen outcome");
            assert_eq!(outcome, ("failed", taken), "{transport} port held");
        }
    }
}
