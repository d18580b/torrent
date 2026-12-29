//! Whether a profile's downloads may write now.
//!
//! A download is let out of upload mode only while its profile's [`Gate`] is
//! open. The daemon opens it for a profile that names a download directory,
//! and holds it while that directory is not there or its filesystem is short
//! of space. The gate of a profile nothing was said about is off, so a missed
//! call leaves downloads stopped.
//!
//! Every start of a download goes through [`drive`], which reads the gate and
//! tells the session under one lock, the lock [`set_gate`] changes it under:
//! a start that read an open gate is told to the session before the stop that
//! follows the gate closing.

use libtorrent_safe::TorrentHandle;
use tracing::error;

use super::Choice;
use super::Download;
use super::DownloadStage;
use crate::engine::EngineError;
use crate::engine::TorrentEngine;
use crate::profile::ProfileId;
use crate::state::StateMap;
use crate::state::TorrentPhase;

/// Whether a profile's downloads may write.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum Gate {
    /// The profile does not download.
    #[default]
    Off,
    Open,
    /// The profile downloads, and may not write now.
    Held(Hold),
}

/// Why a profile that downloads may not write now.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Hold {
    /// Its download directory is missing, or is not the one the operator
    /// marked: a disk that is not mounted. Nothing may be written or added.
    DirMissing,
    /// The directory's filesystem has less free than the profile reserves. A
    /// download may be added, and waits.
    LowSpace,
}

/// Set `profile`'s gate and stop or restart its downloads to match.
///
/// Meant to be called again with the same gate: a stop or a restart the
/// session refused is tried again by the next call.
pub fn set_gate(engine: &dyn TorrentEngine, state: &StateMap, profile: &ProfileId, gate: Gate) {
    let mut gates = state.download_gates.lock();
    gates.insert(profile.clone(), gate);
    for d in state.downloads() {
        // One whose add is still running is bound by `settle_added`, which
        // waits for this lock.
        if let (Some(h), true) = (d.handle, d.profile_id == *profile) {
            apply(engine, state, h, &d, gate);
        }
    }
}

/// Take `h` out of upload mode, or put it in: out only while the gate is open.
pub(crate) fn drive(
    engine: &dyn TorrentEngine,
    state: &StateMap,
    profile: &ProfileId,
    h: TorrentHandle,
    enable: bool,
) -> Result<(), EngineError> {
    let gates = state.download_gates.lock();
    let open = gates.get(profile) == Some(&Gate::Open);
    engine.set_download(h, enable && open)
}

/// Have a download that waits for its files to be chosen wait no more, and
/// start it if the gate is open.
pub(super) fn start(
    engine: &dyn TorrentEngine,
    state: &StateMap,
    profile: &ProfileId,
    h: TorrentHandle,
) -> Result<(), EngineError> {
    let gates = state.download_gates.lock();
    let open = gates.get(profile) == Some(&Gate::Open);
    if open {
        engine.set_download(h, true)?;
    }
    state.update_download(profile, h, |d| {
        d.selecting = false;
        d.choice = Choice::Unsaved;
        // A status from before may still show it in upload mode.
        d.reopened = open;
        d.held = !open;
    });
    Ok(())
}

/// Stop a download just added and bound to its handle, unless the gate is
/// open: a session starts one as it takes it.
pub(super) fn settle_added(
    engine: &dyn TorrentEngine,
    state: &StateMap,
    profile: &ProfileId,
    h: TorrentHandle,
) {
    let gates = state.download_gates.lock();
    let gate = gates.get(profile).copied().unwrap_or_default();
    if gate != Gate::Open {
        if let Some(d) = state.download(profile, h) {
            apply(engine, state, h, &d, gate);
        }
    }
}

/// Put one download where `gate` says. The gates are locked.
fn apply(engine: &dyn TorrentEngine, state: &StateMap, h: TorrentHandle, d: &Download, gate: Gate) {
    let told = match gate {
        Gate::Open if d.held && d.is_taking() => Some(engine.set_download(h, true)),
        Gate::Open => None,
        Gate::Off | Gate::Held(_) => (!d.held).then(|| engine.set_download(h, false)),
    };
    if let Some(Err(e)) = &told {
        error!(
            target: "torrentd_engine::downloads",
            profile_id = %d.profile_id,
            infohash = %h.infohash,
            gate = ?gate,
            error.cause = %e,
            "could not stop or restart a download as its profile's downloads were; tried again",
        );
    }
    let now = state.update_download(&d.profile_id, h, |d| {
        match (gate, &told) {
            // Tried again by the next call.
            (_, Some(Err(_))) => {}
            (Gate::Open, _) => {
                // One it does not restart is left to what stopped it, which
                // may start it at any time: it is no longer the gate's.
                d.reopened |= told.is_some();
                d.held = false;
            }
            (Gate::Off | Gate::Held(_), _) => {
                d.held = true;
                d.reopened = false;
            }
        }
        if gate == Gate::Held(Hold::DirMissing) {
            // Its last writes may have gone with the disk, or under the mount
            // point, though libtorrent counts them. As after a failed write:
            // a completion under way is taken back, and the payload checked
            // before the next.
            d.stage = DownloadStage::Fetching;
            d.recheck = true;
        }
        d.clone()
    });
    state.update(&h.infohash, |st| {
        // Not left to the next status: one stopped by a hold already posts
        // none when the reason for it changes.
        if st.handle == h
            && matches!(
                st.phase,
                TorrentPhase::Downloading | TorrentPhase::Incomplete | TorrentPhase::DiskFull
            )
        {
            st.phase = super::phase(now.as_ref(), gate);
        }
    });
}
