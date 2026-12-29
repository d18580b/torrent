//! The disk-error retry timer: what a due retry does, and when it is put
//! off.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use tracing::debug;
use tracing::error;
use tracing::info;
use tracing::warn;

use super::builder::CheckSlots;
use super::builder::ProfileFenced;
use crate::clock::Clock;
use crate::downloads;
use crate::downloads::Gate;
use crate::downloads::Hold;
use crate::downloads::WriteStop;
use crate::engine::TorrentEngine;
use crate::metrics::MetricsSink;
use crate::profile::ProfileId;
use crate::source::AlertSource;
use crate::state::StateMap;
use crate::state::TorrentPhase;

pub(super) fn execute_due_retries(
    source: &Arc<dyn AlertSource>,
    state: &Arc<StateMap>,
    metrics: &Arc<dyn MetricsSink>,
    clock: &Arc<dyn Clock>,
    profile_fenced: Option<&ProfileFenced>,
    check_slots: Option<&dyn CheckSlots>,
    now: Instant,
) {
    let due = state.retries_due(now);
    if due.is_empty() {
        return;
    }
    for handle in due {
        let Some(st) = state.get(&handle.infohash) else {
            continue;
        };
        // The VPN monitor pauses every torrent in a profile whose tunnel went
        // down and refuses to restart it without an operator. Resuming one on
        // the disk-error retry timer would un-quarantine it individually,
        // which is the thing fencing exists to prevent.
        //
        // `retries_due` popped this torrent's deadline, so a skip has to
        // schedule another look itself, or a torrent whose fence later lifts
        // is never retried again. Look again after the initial delay, attempt
        // count unchanged: skipping is not an attempt.
        if profile_fenced.is_some_and(|f| f(&st.profile_id)) {
            debug!(
                target: "torrentd_engine::alert_loop",
                profile_id = %st.profile_id,
                infohash = %handle.infohash,
                "retry skipped: profile is fenced",
            );
            defer_retry(state, clock, &handle.infohash);
            continue;
        }
        // Nothing the retry does helps a download whose directory is not
        // there: a check would find nothing and forget every piece.
        if state.download_gate(&st.profile_id) == Gate::Held(Hold::DirMissing)
            && state.download(&st.profile_id, handle).is_some()
        {
            debug!(
                target: "torrentd_engine::alert_loop",
                profile_id = %st.profile_id,
                infohash = %handle.infohash,
                "disk-error retry deferred: the download directory is missing",
            );
            defer_retry(state, clock, &handle.infohash);
            continue;
        }
        // What a `file_error_alert` leaves behind under this daemon's flags
        // (vendor/libtorrent/src/torrent.cpp, `handle_disk_error` and
        // `on_piece_hashed`): any failure while checking, or a failed
        // `read_piece`, sets an error on the torrent and pauses it. That
        // error-paused torrent is the first thing to recover, and `resume()`
        // recovers it: `torrent::do_resume` unpauses and calls `clear_error`,
        // which re-checks the files if the error came from a check.
        //
        // The rest set no error and pause nothing. A disk read for a peer's
        // request that fails (vendor/libtorrent/src/peer_connection.cpp,
        // `on_disk_read_complete`) rejects the request, posts the alert and
        // carries on seeding; a write failure of the disk-full / read-only
        // kind only sets upload mode, which every torrent but an opted-in
        // download already carries (`policy::no_download`); ENOMEM only
        // disconnects the peer.
        // The status updates keep such a torrent in `DiskError`, and nothing
        // libtorrent reports says whether its files are readable again, so
        // the retry re-checks it. A check that fails takes the error-paused
        // route above; one that passes leaves the torrent seeding.
        //
        // A torrent in neither state has nothing for the retry to do — it
        // recovered, or an operator paused or resumed it — and acting on it
        // anyway would undo an operator's pause at every attempt the timer
        // has left. Retire it.
        //
        // Except while the torrent is checking. `clear_error` empties the
        // error before the re-check it starts, so a check still running when
        // the timer comes due shows no error although it has not recovered
        // yet. Retiring then would let the check's own `file_error` re-arm
        // the timer from the checks spent, losing the attempts that started
        // none, and a torrent whose check outlasts the delay would be looked
        // at sooner than its backoff says. Hold the timer, attempt count
        // unchanged, for another delay at the current backoff, and decide once
        // the check has ended.
        if !st.has_error && st.phase == TorrentPhase::Checking {
            debug!(
                target: "torrentd_engine::alert_loop",
                profile_id = %st.profile_id,
                infohash = %handle.infohash,
                "disk-error retry deferred: torrent is still checking",
            );
            state.update(&handle.infohash, |s| {
                if let Some(r) = s.retry.as_mut() {
                    r.next_attempt =
                        clock.now() + crate::state::RetryState::delay_for_attempt(r.attempts);
                }
            });
            continue;
        }
        // A download a failed write stopped, which libtorrent left serving
        // what it has: restart it, once there is room. One libtorrent paused
        // with an error is resumed below first, and restarted when next due.
        let stopped = state
            .download(&st.profile_id, handle)
            .and_then(|d| d.stopped);
        if let (Some(stop), false) = (stopped, st.has_error) {
            restart_download(source, state, clock, handle, &st.profile_id, stop);
            continue;
        }
        if !st.has_error && st.phase != TorrentPhase::DiskError {
            debug!(
                target: "torrentd_engine::alert_loop",
                profile_id = %st.profile_id,
                infohash = %handle.infohash,
                "disk-error retry retired: torrent carries no libtorrent error",
            );
            state.update(&handle.infohash, |s| s.retry = None);
            continue;
        }
        // No session for the profile right now: look again later, as for a
        // fenced profile.
        let Some(engine) = source.engine_for(&st.profile_id) else {
            defer_retry(state, clock, &handle.infohash);
            continue;
        };
        // Either branch below can start a check: the re-check of a torrent
        // libtorrent kept serving, and the resume, whose `clear_error`
        // re-checks the files where the error came from a check. Each takes
        // a slot in the daemon's check limit first, or waits for one as for
        // a fenced profile: skipping is not an attempt.
        if check_slots.is_some_and(|c| !c.try_take(&st.profile_id, handle.infohash)) {
            debug!(
                target: "torrentd_engine::alert_loop",
                profile_id = %st.profile_id,
                infohash = %handle.infohash,
                "disk-error retry deferred: no check slot is free",
            );
            defer_retry(state, clock, &handle.infohash);
            continue;
        }
        // `st` was read once, before the checks above, and `retries_due`
        // popped the deadline before that. Whatever disarmed the retry since
        // (the daemon's check-queue worker takes it before it pauses a
        // torrent whose verification failed, so that no retry resumes it)
        // meant this one to do nothing. Ask the live state again, as late as
        // possible, and give back the slot just taken.
        if !retry_armed(state, &handle.infohash) {
            debug!(
                target: "torrentd_engine::alert_loop",
                profile_id = %st.profile_id,
                infohash = %handle.infohash,
                "disk-error retry dropped: disarmed after it came due",
            );
            if let Some(c) = check_slots {
                c.release(&handle.infohash);
            }
            continue;
        }
        if !st.has_error {
            recheck_unpaused_disk_error(engine.as_ref(), state, clock, handle, &st.profile_id);
            continue;
        }
        match engine.resume_torrent(handle) {
            // The fence check above and this resume are not atomic. A fence
            // whose walk paused this torrent between the two would have it
            // running again in a `vpn_down` profile, and the monitor never
            // fences a profile already marked, so nothing would pause it until
            // an operator set the profile online. Ask again after the resume,
            // as the daemon's single resume does: the `SeqCst` fence pairs
            // with the one the VPN monitor's fence issues between its mark and
            // its walk, so either this read sees the mark, or the mark and the
            // walk that pauses this torrent came after the resume. Seeing it,
            // pause the torrent again and look later, as for a skip: the
            // resume was undone, so it is not an attempt.
            Ok(())
                if {
                    std::sync::atomic::fence(Ordering::SeqCst);
                    profile_fenced.is_some_and(|f| f(&st.profile_id))
                } =>
            {
                match engine.pause_torrent(handle) {
                    Ok(()) => warn!(
                        target: "torrentd_engine::alert_loop",
                        profile_id = %st.profile_id,
                        infohash = %handle.infohash,
                        "disk-error retry: profile was fenced while the torrent was being resumed; paused it again",
                    ),
                    Err(e) => {
                        error!(
                            target: "torrentd_engine::alert_loop",
                            profile_id = %st.profile_id,
                            infohash = %handle.infohash,
                            error.cause = %e,
                            "disk-error retry: could not pause again a torrent resumed as its profile was fenced",
                        );
                        metrics.inc_counter(
                            "profile_fence_pause_errors_total",
                            &[("profile_id", st.profile_id.as_str())],
                        );
                    }
                }
                // Paused again before any check could run: the slot it took
                // would otherwise be held until the check it never ran ends.
                if let Some(c) = check_slots {
                    c.release(&handle.infohash);
                }
                defer_retry(state, clock, &handle.infohash);
            }
            // The re-check above and this resume are not atomic either. A
            // retry disarmed between the two was disarmed by something about
            // to pause the torrent, or that already has: the worker takes the
            // retry, then pauses. Backing off reads the retry and writes it in
            // one update, so either it sees the retry still armed, and the
            // worker's take and pause both come after this resume, or it sees
            // it gone and pauses again whichever came first. The resume was
            // undone and the retry stays disarmed, so it is neither an attempt
            // nor rescheduled.
            //
            // A used-up quota paused a download on a failed write, not in a
            // check, so resuming it starts none and spends none.
            Ok(())
                if !(if stopped == Some(WriteStop::Quota) {
                    back_off_if_armed(state, clock, &handle.infohash)
                } else {
                    note_check_if_armed(state, clock, &handle.infohash)
                }) =>
            {
                match engine.pause_torrent(handle) {
                    Ok(()) => warn!(
                        target: "torrentd_engine::alert_loop",
                        profile_id = %st.profile_id,
                        infohash = %handle.infohash,
                        "disk-error retry: retry was disarmed while the torrent was being resumed; paused it again",
                    ),
                    Err(e) => error!(
                        target: "torrentd_engine::alert_loop",
                        profile_id = %st.profile_id,
                        infohash = %handle.infohash,
                        error.cause = %e,
                        "disk-error retry: could not pause again a torrent whose retry was disarmed while it was being resumed",
                    ),
                }
                if let Some(c) = check_slots {
                    c.release(&handle.infohash);
                }
            }
            Ok(()) => {
                info!(
                    target: "torrentd_engine::alert_loop",
                    profile_id = %st.profile_id,
                    infohash = %handle.infohash,
                    "disk-error retry: resumed torrent to clear its libtorrent error",
                );
                metrics.inc_counter(
                    "disk_error_retry_attempts_total",
                    &[("profile_id", st.profile_id.as_str())],
                );
            }
            Err(e) => {
                warn!(
                    target: "torrentd_engine::alert_loop",
                    profile_id = %st.profile_id,
                    infohash = %handle.infohash,
                    error.cause = %e,
                    "disk-error retry: resume failed",
                );
                metrics.inc_counter(
                    "disk_error_retry_errors_total",
                    &[("profile_id", st.profile_id.as_str())],
                );
                // A failed resume is still an attempt: back off and schedule
                // the next one, or the popped deadline was the last. Unless
                // the retry was disarmed meanwhile: re-arming it would undo
                // that.
                back_off_if_armed(state, clock, &handle.infohash);
            }
        }
    }
}

/// The disk-error retry for a download a failed write stopped: take it out of
/// the upload mode libtorrent put it in.
///
/// Where the filesystem was full, only once it has room again, asked every
/// [`RetryState::INITIAL_DELAY`](crate::state::RetryState::INITIAL_DELAY) and
/// without backing off: a restart into a full disk fetches blocks only to
/// throw them away, and one held back for an hour after space returned is
/// idle for nothing. A quota, and a write refused for any other reason, cannot
/// be asked about. A restart is an attempt, and backs off: libtorrent reports
/// a write to a mapped file that faults as a full disk whatever the fault, so
/// a failing disk has room and would otherwise be restarted every minute.
///
/// A restart changes no pause, so a paused download stays paused.
fn restart_download(
    source: &Arc<dyn AlertSource>,
    state: &StateMap,
    clock: &Arc<dyn Clock>,
    handle: libtorrent_safe::TorrentHandle,
    profile_id: &ProfileId,
    stop: WriteStop,
) {
    let Some(engine) = source.engine_for(profile_id) else {
        defer_retry(state, clock, &handle.infohash);
        return;
    };
    if state.download_gate(profile_id) != Gate::Open {
        debug!(
            target: "torrentd_engine::alert_loop",
            profile_id = %profile_id,
            infohash = %handle.infohash,
            "download still stopped: its profile's downloads are held",
        );
        defer_retry(state, clock, &handle.infohash);
        return;
    }
    if stop == WriteStop::NoSpace && !has_room(engine.as_ref(), handle) {
        debug!(
            target: "torrentd_engine::alert_loop",
            profile_id = %profile_id,
            infohash = %handle.infohash,
            "download still stopped: its disk has no room",
        );
        defer_retry(state, clock, &handle.infohash);
        return;
    }
    match downloads::drive(engine.as_ref(), state, profile_id, handle, true) {
        Ok(()) => {
            state.update_download(profile_id, handle, |d| d.stopped = None);
            info!(
                target: "torrentd_engine::alert_loop",
                profile_id = %profile_id,
                infohash = %handle.infohash,
                "disk-error retry: restarted a download a failed write had stopped",
            );
        }
        Err(e) => warn!(
            target: "torrentd_engine::alert_loop",
            profile_id = %profile_id,
            infohash = %handle.infohash,
            error.cause = %e,
            "disk-error retry: could not restart a download",
        ),
    }
    let restarted = state
        .download(profile_id, handle)
        .is_some_and(|d| d.is_taking());
    state.update(&handle.infohash, |s| {
        // Out of the phases a status update keeps.
        if restarted && matches!(s.phase, TorrentPhase::DiskError | TorrentPhase::DiskFull) {
            s.phase = TorrentPhase::Downloading;
        }
    });
    back_off_if_armed(state, clock, &handle.infohash);
}

/// The free space a download is restarted at, where it has that much left to
/// fetch: enough that it does not fill up again at once.
const RESTART_ROOM: u64 = 64 * 1024 * 1024;

/// Whether the filesystem `handle` is saved to has room for it. One that
/// cannot be asked has none: its directory may be gone with its disk.
fn has_room(engine: &dyn TorrentEngine, handle: libtorrent_safe::TorrentHandle) -> bool {
    let room = || -> Result<bool, Box<dyn std::error::Error>> {
        let details = engine.torrent_details(handle)?;
        let c = engine.download_counters(handle)?;
        let left = c.total_wanted.saturating_sub(c.total_wanted_done);
        Ok(enough_room(free_space(&details.save_path)?, left))
    };
    room().unwrap_or_else(|e| {
        warn!(
            target: "torrentd_engine::alert_loop",
            infohash = %handle.infohash,
            error.cause = %e,
            "disk-error retry: could not read a stopped download's free space",
        );
        false
    })
}

/// Whether `free` bytes are room for a download with `left` to fetch. One
/// with nothing left still needs some: a piece it counts was not written.
pub(super) fn enough_room(free: u64, left: u64) -> bool {
    free >= left.clamp(1024 * 1024, RESTART_ROOM)
}

/// The bytes an unprivileged process may still write under `path`.
fn free_space(path: &str) -> std::io::Result<u64> {
    let path = std::ffi::CString::new(path)?;
    // SAFETY: plain integers, for which all-zero is a value.
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and `vfs` is writable for the call.
    if unsafe { libc::statvfs(path.as_ptr(), &mut vfs) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(vfs.f_bavail.saturating_mul(vfs.f_frsize))
}

/// The disk-error retry for a torrent in `DiskError` that libtorrent kept
/// serving: re-check it, and back off as for a resume.
///
/// The phase moves to `Checking` here rather than waiting for a status update
/// to report it. A check that passes leaves `DiskError` either way: libtorrent
/// posts `torrent_finished_alert` when it does, and that handler sets
/// `Seeding`. Setting `Checking` now does two other things. The phase filter
/// and `/status` show the check from the moment it starts, not `DiskError`
/// until the next update. And a check that fails before any update arrives
/// posts its `file_error` on a `Checking` torrent, which the file-error
/// handler records as libtorrent's error-and-pause; on a torrent still in
/// `DiskError` with no error it would read as one more failed peer read, and
/// `has_error` would stay wrong until the next update reported the error.
///
/// Not counted in `disk_error_retry_attempts_total` or
/// `disk_error_retry_errors_total`, which count resumes; the check it starts
/// is counted in `torrents_checked_total` when it completes.
pub(super) fn recheck_unpaused_disk_error(
    engine: &dyn TorrentEngine,
    state: &StateMap,
    clock: &Arc<dyn Clock>,
    handle: libtorrent_safe::TorrentHandle,
    profile_id: &ProfileId,
) {
    let outcome = engine.force_recheck(handle);
    match &outcome {
        Ok(()) => info!(
            target: "torrentd_engine::alert_loop",
            profile_id = %profile_id,
            infohash = %handle.infohash,
            "disk-error retry: re-checking a torrent libtorrent kept seeding after a file error",
        ),
        Err(e) => warn!(
            target: "torrentd_engine::alert_loop",
            profile_id = %profile_id,
            infohash = %handle.infohash,
            error.cause = %e,
            "disk-error retry: re-check failed to start",
        ),
    }
    state.update(&handle.infohash, |s| {
        // A retry disarmed while the re-check was starting stays disarmed.
        if outcome.is_ok() {
            s.phase = TorrentPhase::Checking;
            if !s.note_retry_check(clock.now()) {
                // Nothing undoes this check, as the resume's is undone, so
                // it reads the payload and is spent all the same.
                s.disk_errors.checks += 1;
            }
        } else if let Some(r) = s.retry.as_ref() {
            s.retry = Some(crate::state::RetryState::next(clock.now(), r.attempts));
        }
    });
}

/// Whether the torrent's retry is still armed in the live state.
fn retry_armed(state: &StateMap, ih: &libtorrent_safe::InfoHash) -> bool {
    let mut armed = false;
    state.update(ih, |s| armed = s.retry.is_some());
    armed
}

/// Record that the retry's resume started a check, which backs it off one
/// attempt or ends it, in one update; return whether it was still armed.
fn note_check_if_armed(
    state: &StateMap,
    clock: &Arc<dyn Clock>,
    ih: &libtorrent_safe::InfoHash,
) -> bool {
    let mut armed = false;
    state.update(ih, |s| armed = s.note_retry_check(clock.now()));
    armed
}

/// Back an armed retry off one attempt, reading and writing it in one
/// update; return whether it was still armed. A disarmed retry is left
/// disarmed.
fn back_off_if_armed(
    state: &StateMap,
    clock: &Arc<dyn Clock>,
    ih: &libtorrent_safe::InfoHash,
) -> bool {
    let mut armed = false;
    state.update(ih, |s| {
        if let Some(r) = s.retry.as_ref() {
            armed = true;
            s.retry = Some(crate::state::RetryState::next(clock.now(), r.attempts));
        }
    });
    armed
}

/// Schedule another look at a due retry that was skipped without an attempt,
/// [`RetryState::INITIAL_DELAY`](crate::state::RetryState::INITIAL_DELAY)
/// from now, keeping its attempt count.
fn defer_retry(state: &StateMap, clock: &Arc<dyn Clock>, ih: &libtorrent_safe::InfoHash) {
    state.update(ih, |s| {
        if let Some(r) = s.retry.as_mut() {
            r.next_attempt = clock.now() + crate::state::RetryState::INITIAL_DELAY;
        }
    });
}
