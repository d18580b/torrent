//! Per-torrent controls: pause, resume, recheck, reannounce, and the upload
//! limit.

use std::sync::Arc;

use kynos::prelude::*;
use kynos::response::status::Accepted;
use kynos::security::auth::Scoped;
use serde::Deserialize;
use torrentd_engine::downloads::StartError;
use torrentd_engine::TorrentEngine;

use super::loaded;
use super::loaded_unfenced;
use super::model::TorrentPath;
use super::Lookup;
use super::UnfencedLookup;
use crate::app_state::AppState;
use crate::http::security::Bearer;
use crate::http::security::Write;
use crate::http::v1::common::blocking;
use crate::http::v1::common::Internal;
use crate::http::v1::common::ProfileUnavailable;
use crate::http::v1::Torrents;
use crate::http::validate::Invalid;
use crate::http::validate::Unenforced;
use crate::http::validate::Validate;
use crate::http::validate::ValidationFailed;

/// Why a torrent's upload limit was not set.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum SetUploadLimitError {
    /// The session refused the request.
    #[error(transparent)]
    #[problem(transparent)]
    Internal(#[from] Internal),
    /// No loaded torrent has this infohash, or its profile has no session.
    #[error(transparent)]
    #[problem(transparent)]
    Lookup(#[from] Lookup),
    /// A constraint the schema declares is broken.
    #[error(transparent)]
    #[problem(transparent)]
    ValidationFailed(#[from] ValidationFailed),
}

/// Why a torrent was not paused.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum PauseTorrentError {
    /// The session refused the request.
    #[error(transparent)]
    #[problem(transparent)]
    Internal(#[from] Internal),
    /// No loaded torrent has this infohash, or its profile has no session.
    #[error(transparent)]
    #[problem(transparent)]
    Lookup(#[from] Lookup),
}

/// Pause a torrent.
///
/// Stops it announcing and serving peers until resumed. Allowed on a fenced
/// profile: pausing puts nothing back on the network. A paced resume still
/// running in the profile, a lifted fence's or a resume-all's, leaves it out.
#[kynos::post("/torrents/{infohash}/pause", tag = Torrents)]
pub async fn pause_torrent(
    _caller: Scoped<Bearer, Write>,
    Inject(s): Inject<Arc<AppState>>,
    Path(p): Path<TorrentPath>,
) -> Result<NoContent, PauseTorrentError> {
    let (st, engine) = loaded(&s, p.infohash.get())?;
    let entry = s.profiles.resolve(&st.profile_id).active();
    let before = entry.map(|e| e.prepare_pause(st.handle));
    let paused = blocking(move || engine.pause_torrent(st.handle)).await;
    if let (Err(_), Some(e), Some(before)) = (&paused, entry, before) {
        e.restore_noted(st.handle, before);
    }
    paused.map_err(|e| Internal::new("pausing the torrent", e))?;
    // A `.torrent` held paused for its first check is the operator's to
    // resume from here on: the check queue no longer resumes it, and the
    // next boot keeps it paused.
    s.checks.forget_add(st.handle.infohash);
    // Saved now rather than at the next 30-minute sweep: a crash before it
    // would bring the torrent back running.
    s.state.queue_resume_save_now(st.handle.infohash);
    Ok(NoContent)
}

/// Why a torrent was not resumed, rechecked or reannounced.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum UnfencedControlError {
    /// The session refused the request.
    #[error(transparent)]
    #[problem(transparent)]
    Internal(#[from] Internal),
    /// No loaded torrent has this infohash, its profile has no session, or
    /// the VPN monitor fenced the profile or the operator set it offline.
    #[error(transparent)]
    #[problem(transparent)]
    Lookup(#[from] UnfencedLookup),
}

/// Resume a torrent.
///
/// Refused with `409 profile-unavailable` while the torrent's profile is
/// fenced: un-quarantining a torrent whose tunnel is down would announce it
/// from the wrong address. A profile fenced while the resume goes out is
/// refused the same way, and the torrent is paused again. A torrent a paced
/// set-online still held is no longer held once resumed.
#[kynos::post("/torrents/{infohash}/resume", tag = Torrents)]
pub async fn resume_torrent(
    _caller: Scoped<Bearer, Write>,
    Inject(s): Inject<Arc<AppState>>,
    Path(p): Path<TorrentPath>,
) -> Result<NoContent, UnfencedControlError> {
    let (st, engine) = loaded_unfenced(&s, p.infohash.get())?;
    let state = Arc::clone(&s);
    let resumed = blocking(move || {
        let resume = || {
            crate::fence::resume_unless_fenced(
                &state.profiles,
                &st.profile_id,
                engine.as_ref(),
                st.handle,
                &*state.metrics,
            )
        };
        // Running now by the operator's hand: a paced set-online that still
        // held it (one whose paced resume was refused, say) no longer pauses
        // it, so the hold is released, and a re-hash the hold kept queued
        // starts ([`crate::profile_state::PacedHolds`]). Released after the
        // resume, so a failed one leaves the torrent held, and serialised
        // with a set-online's hold-and-pause, so the hold and the torrent's
        // pause cannot part.
        let resumed = match state.profiles.resolve(&st.profile_id).active() {
            Some(entry) => entry.resume_by_hand(st.handle, resume, |r| {
                *r == crate::fence::SingleResume::Resumed
            }),
            None => resume(),
        };
        // A `.torrent` still waiting for a check slot starts its first check
        // now, by the operator's hand: it takes its slot at once, over the
        // limit if it must, so the queue counts it and admits nothing beside
        // it until it ends.
        if matches!(resumed, Ok(crate::fence::SingleResume::Resumed)) {
            state.checks.start_held_add_now(st.handle.infohash);
        }
        resumed
    })
    .await
    .map_err(|e| Internal::new("resuming the torrent", e))?;
    if resumed == crate::fence::SingleResume::Resumed {
        return Ok(NoContent);
    }
    Err(UnfencedLookup::from(ProfileUnavailable::vpn_down()).into())
}

/// Why a download was not started.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum StartTorrentError {
    /// The session refused the request.
    #[error(transparent)]
    #[problem(transparent)]
    Internal(#[from] Internal),
    /// No loaded torrent has this infohash, its profile has no session, or
    /// the VPN monitor fenced the profile or the operator set it offline.
    #[error(transparent)]
    #[problem(transparent)]
    Lookup(#[from] UnfencedLookup),
    /// The torrent was added from a magnet and has no metadata yet, so there
    /// are no files to have chosen.
    #[error("the torrent has no metadata yet; retry once it has a name")]
    #[problem(status = 409, title = "Metadata pending")]
    MetadataPending,
    /// The torrent was not added with `download`, or the download has
    /// completed.
    #[error(
        "the torrent is not a download: it was not added with `download`, or has completed; \
         remove it and add it again to download it"
    )]
    #[problem(status = 409, title = "Not a download")]
    NotADownload,
}

/// Start a download whose files have been chosen.
///
/// For one added with `select_files`: set the priority of each file it is to
/// fetch with `PUT /v1/torrents/{infohash}/files/{index}/priority`, every one
/// being skipped until then, and start it. It fetches nothing before. `204`
/// for one already started, which it leaves as it is. A pause is not lifted:
/// a paused download starts once it is resumed, and one whose disk is short of
/// space once there is room. A daemon that is killed or loses power within
/// moments of a start, before the choice of files is on disk, has the download
/// wait again (`awaiting_selection`); start it again. Refused while the profile
/// is fenced or offline, as resuming is.
#[kynos::post("/torrents/{infohash}/start", tag = Torrents)]
pub async fn start_torrent(
    _caller: Scoped<Bearer, Write>,
    Inject(s): Inject<Arc<AppState>>,
    Path(p): Path<TorrentPath>,
) -> Result<NoContent, StartTorrentError> {
    let (st, engine) = loaded_unfenced(&s, p.infohash.get())?;
    let state = Arc::clone(&s);
    blocking(move || {
        let waiting = state
            .state
            .download(&st.profile_id, st.handle)
            .ok_or(StartTorrentError::NotADownload)?
            .selecting;
        if waiting {
            let details = engine
                .torrent_details(st.handle)
                .map_err(|e| Internal::new("reading the torrent from its session", e))?;
            if !details.has_metadata {
                return Err(StartTorrentError::MetadataPending);
            }
        }
        torrentd_engine::downloads::start(engine.as_ref(), &state.state, &st.profile_id, st.handle)
            .map_err(|e| match e {
                StartError::NotADownload => StartTorrentError::NotADownload,
                e => Internal::new("starting the download", e).into(),
            })
    })
    .await?;
    Ok(NoContent)
}

/// Re-verify a torrent's payload.
///
/// Re-hashes the payload against the piece hashes. `202`: libtorrent checks
/// asynchronously, and the torrent's `phase` reports `checking` from the
/// moment the check starts until it is done. Needs no `[pool]`. The check is
/// queued rather than started, and a queued check leaves the torrent in its
/// old `phase` until the daemon's check queue starts it: the queue starts it
/// once a slot is free, at most `[pool] max_concurrent_verify` checks at once
/// (its default of 4 without `[pool]`) together with adoptions'
/// verifications, `POST /v1/pool/verifications`' re-hashes, the first checks
/// of `.torrent`s added and the disk-error retry's checks. `GET /v1/pool`
/// counts it in `verify_queue_depth` while it waits and `verify_in_flight`
/// while it hashes. Asking again for a torrent already waiting queues nothing
/// more; asked for while a check of the torrent is under way, the check runs
/// again once that one ends, so it reads the payload as it is when asked.
/// For a paused torrent or one still without metadata
/// (which libtorrent does not hash until it is resumed or its metadata
/// arrives), libtorrent is asked at once. A recheck drops seed mode, which is
/// safe because the no-download invariant rests on upload mode, and that
/// survives it. Refused while the profile is fenced, as resuming is.
#[kynos::post("/torrents/{infohash}/recheck", tag = Torrents)]
pub async fn recheck_torrent(
    _caller: Scoped<Bearer, Write>,
    Inject(s): Inject<Arc<AppState>>,
    Path(p): Path<TorrentPath>,
) -> Result<Accepted<()>, UnfencedControlError> {
    let (st, engine) = loaded_unfenced(&s, p.infohash.get())?;
    // Every check started at once used to run beside every other: libtorrent
    // bounds checking only for auto-managed torrents, and none is one here.
    // A scripted recheck of a whole library hashed it all at once, and each
    // check disconnects its torrent's peers until it ends. The verify queue
    // is that bound, and its admission checks again everything this request
    // checked (still loaded, profile on the network), holding the check
    // while the profile is fenced or a paced resume has yet to reach it.
    //
    // Its verdict is not recorded in the pool index: this endpoint never
    // paused a torrent that failed, or cleared one `drifted`, and
    // `POST /v1/pool/verifications` is the request that does.
    //
    // A paused torrent, or one with no metadata, starts no disk work now:
    // libtorrent marks it to check once it can. The queue drops such a
    // re-hash rather than hold a slot for it, so it is asked for directly,
    // as it always was.
    let hashes_now = !matches!(
        st.phase,
        torrentd_engine::TorrentPhase::Paused | torrentd_engine::TorrentPhase::AwaitingMetadata
    );
    if hashes_now {
        s.checks.enqueue_recheck(st.handle.infohash.to_hex(), false);
        return Ok(Accepted::new(()));
    }
    let state = Arc::clone(&s);
    blocking(move || {
        crate::check_queue::force_recheck_marking_checking(engine.as_ref(), &state.state, st.handle)
    })
    .await
    .map_err(|e| Internal::new("rechecking the torrent", e))?;
    Ok(Accepted::new(()))
}

/// Announce a torrent to its trackers now.
///
/// For after a passkey rotation or a tracker's "not registered", which would
/// otherwise wait for the next interval. `202`: the outcome shows in
/// `GET /v1/torrents/{infohash}/trackers`. Refused while the profile is
/// fenced: an announce with the tunnel down has nowhere safe to go.
#[kynos::post("/torrents/{infohash}/reannounce", tag = Torrents)]
pub async fn reannounce_torrent(
    _caller: Scoped<Bearer, Write>,
    Inject(s): Inject<Arc<AppState>>,
    Path(p): Path<TorrentPath>,
) -> Result<Accepted<()>, UnfencedControlError> {
    let (st, engine) = loaded_unfenced(&s, p.infohash.get())?;
    blocking(move || engine.force_reannounce(st.handle))
        .await
        .map_err(|e| Internal::new("reannouncing the torrent", e))?;
    Ok(Accepted::new(()))
}

/// A torrent's own upload limit.
#[derive(Debug, Deserialize, Schema)]
#[serde(deny_unknown_fields)]
pub struct UploadLimit {
    /// Bytes per second, at least 1. `null` (or absent) removes the limit;
    /// the profile's and the daemon's limits still apply.
    #[schema(minimum = 1, maximum = i32::MAX)]
    pub bytes_per_sec: Option<u32>,
}

impl Validate for UploadLimit {
    fn validate(&self) -> Result<(), ValidationFailed> {
        let mut invalid = Invalid::new();
        if let Some(rate) = self.bytes_per_sec {
            // libtorrent reads 0 as "unlimited", which `null` already says;
            // and it takes an `int`, so anything past `i32::MAX` would wrap.
            invalid.check(
                (1..=i32::MAX as u32).contains(&rate),
                "/bytes_per_sec",
                || "must be between 1 and 2147483647, or null for no limit".to_owned(),
            );
        }
        invalid.finish()
    }
}

/// Set a torrent's upload limit.
///
/// Its own limit, under the profile's and the daemon's. `null` removes it.
/// Allowed on a fenced profile: a limit puts nothing on the network.
#[kynos::put("/torrents/{infohash}/upload-limit", tag = Torrents)]
pub async fn set_upload_limit(
    _caller: Scoped<Bearer, Write>,
    Inject(s): Inject<Arc<AppState>>,
    Path(p): Path<TorrentPath>,
    Json(Unenforced(body)): Json<Unenforced<UploadLimit>>,
) -> Result<NoContent, SetUploadLimitError> {
    body.validate()?;
    let (st, engine) = loaded(&s, p.infohash.get())?;
    // Validated into `1..=i32::MAX` above; libtorrent's 0 is "unlimited".
    let rate = body.bytes_per_sec.map_or(0, |r| r as i32);
    blocking(move || engine.set_upload_limit(st.handle, rate))
        .await
        .map_err(|e| Internal::new("setting the torrent's upload limit", e))?;
    Ok(NoContent)
}
