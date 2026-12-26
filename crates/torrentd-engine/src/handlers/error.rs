//! Error handlers: TorrentError, FileError, HashFailed.
//!
//! These set the relevant phase on the state map, increment metrics, and
//! (for FileError) arm the disk-error retry timer. The retry itself runs in
//! `alert_loop::execute_due_retries`.

use libtorrent_safe::Alert;
use tracing::error;
use tracing::warn;

use crate::handlers::HandlerCtx;
use crate::state::RetryState;
use crate::state::TorrentPhase;

pub fn handle(alert: &Alert, ctx: &mut HandlerCtx<'_>) {
    match alert {
        Alert::TorrentError {
            hdr,
            error_code,
            filename,
            message,
        } => {
            let _enter = ctx.span.enter();
            let Some(ih) = hdr.infohash else { return };
            // `torrent_error_alert` is posted by `set_error` itself, so the
            // error is known to be set; record it before the status update
            // that would report it, for the same reason as `FileError`.
            ctx.state.update(&ih, |st| {
                st.phase = TorrentPhase::Errored;
                st.has_error = true;
            });
            error!(
                target: "torrentd_engine::handler::error",
                infohash = %ih,
                filename = %filename,
                error.kind = "torrent_error",
                error.code = *error_code,
                error.cause = %message,
                "torrent entered error state",
            );
            ctx.metrics.inc_counter(
                "torrent_errors_total",
                &[("profile_id", ctx.profile_id.as_str())],
            );
        }
        Alert::FileError {
            hdr,
            error_code,
            filename,
            operation,
            message,
        } => {
            let _enter = ctx.span.enter();
            let Some(ih) = hdr.infohash else { return };
            let now = ctx.clock.now();
            // Record the error now rather than waiting for the next
            // `state_update` to report it. A `file_error_alert` from a failed
            // check, a failed `read_piece` or a failed priority change comes
            // with `set_error` + `pause()` (vendor/libtorrent/src/torrent.cpp),
            // but the status that carries `errc` arrives later.
            // A retry timer that comes due in between would otherwise see no
            // error and a phase other than `Checking`, and retire, leaving
            // the torrent error-paused with no timer.
            //
            // Where libtorrent did not set an error, the next status update
            // clears the flag again and `DiskError` stays: a disk read for a
            // peer's request that fails only rejects the request and posts
            // this alert (vendor/libtorrent/src/peer_connection.cpp), so the
            // torrent keeps reporting `seeding` while it cannot serve; ENOMEM
            // and a write failure routed to upload mode leave no error
            // either. The retry re-checks such a torrent, which is the one
            // probe that settles whether its files can be read.
            //
            // So a torrent already in `DiskError` that a status update has
            // since reported free of a libtorrent error is still serving, and
            // a further `file_error` on it is another failed peer read: leave
            // the flag clear. Setting it would send a retry that comes due
            // before the next update down the resume path, where `resume()`
            // is a no-op on an unpaused torrent that still counts as an
            // attempt and backs off, so peers whose reads keep failing could
            // push the re-check out towards a day. Every re-check moves a
            // torrent in `DiskError` to `Checking` first - the retry's own,
            // the operator's `POST /v1/torrents/{ih}/recheck` and the pool's
            // re-hash (`torrentd`'s `force_recheck_marking_checking`) - so a
            // `file_error` from a check that fails before any update is still
            // recorded as libtorrent's error-and-pause. A check started
            // without that mark would have its failure read as a peer read.
            //
            // A download whose disk is full is in a phase of its own, and the
            // retry restarts it rather than re-checking it: always armed, since
            // a restart is none of the checks the retry gives up after.
            let stop = ctx.state.get(&ih).and_then(|st| {
                crate::downloads::note_file_error(st.handle, *error_code, operation, ctx)
            });
            let mut gave_up = false;
            ctx.state.update(&ih, |st| {
                let still_serving = !st.has_error
                    && matches!(st.phase, TorrentPhase::DiskError | TorrentPhase::DiskFull);
                st.phase = match stop {
                    Some(stop) if stop.is_disk_full() => TorrentPhase::DiskFull,
                    _ => TorrentPhase::DiskError,
                };
                if !still_serving {
                    st.has_error = true;
                }
                if stop.is_some_and(crate::downloads::WriteStop::is_disk_full) {
                    st.arm_restart(now);
                } else {
                    gave_up = st.note_disk_error(now);
                }
            });
            warn!(
                target: "torrentd_engine::handler::error",
                infohash = %ih,
                filename = %filename,
                op = %operation,
                error.kind = "file_error",
                error.code = *error_code,
                error.cause = %message,
                "file error",
            );
            if gave_up {
                error!(
                    target: "torrentd_engine::handler::error",
                    profile_id = %ctx.profile_id,
                    infohash = %ih,
                    checks = RetryState::MAX_CHECKS,
                    "disk-error retry: the disk error outlasted every check the retry starts; recheck the torrent, then resume it, once its storage is repaired",
                );
            }
            ctx.metrics.inc_counter(
                "disk_errors_total",
                &[
                    ("profile_id", ctx.profile_id.as_str()),
                    ("op", operation.as_str()),
                ],
            );
        }
        Alert::HashFailed { hdr, piece_index } => {
            let _enter = ctx.span.enter();
            let Some(ih) = hdr.infohash else { return };
            // A download's failed piece came from a peer: libtorrent discards
            // it, blames the peer and fetches it again, and nothing about
            // what the torrent has is in doubt.
            let from_peer = ctx
                .state
                .get(&ih)
                .and_then(|st| ctx.state.download(&ctx.profile_id, st.handle))
                .is_some();
            if from_peer {
                warn!(
                    target: "torrentd_engine::handler::error",
                    infohash = %ih,
                    piece_index = *piece_index,
                    "a downloaded piece failed its hash; libtorrent will fetch it again",
                );
            } else {
                ctx.state.update(&ih, |st| {
                    st.phase = TorrentPhase::Checking;
                });
                warn!(
                    target: "torrentd_engine::handler::error",
                    infohash = %ih,
                    piece_index = *piece_index,
                    "hash failed; libtorrent will recheck full torrent",
                );
            }
            ctx.metrics.inc_counter(
                "hash_failures_total",
                &[("profile_id", ctx.profile_id.as_str())],
            );
        }
        _ => unreachable!("error::handle called with non-error alert"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;
    use std::time::Instant;

    use libtorrent_safe::alert::AlertHeader;
    use libtorrent_safe::AlertKind;
    use libtorrent_safe::InfoHash;
    use libtorrent_safe::TorrentHandle;

    use super::*;
    use crate::clock::Clock;
    use crate::clock::MockClock;
    use crate::engine::TorrentEngine;
    use crate::metrics::MetricCall;
    use crate::metrics::RecordingSink;
    use crate::mock::MockEngine;
    use crate::profile::ProfileId;
    use crate::resume_store::MemoryResumeStore;
    use crate::state::StateMap;
    use crate::state::TorrentState;
    use crate::torrent_store::MemoryTorrentStore;

    fn ih(b: u8) -> InfoHash {
        InfoHash([b; 20])
    }

    fn seed_state(state: &StateMap, b: u8) {
        let h = TorrentHandle {
            id: b as u64,
            infohash: ih(b),
        };
        state.insert(
            ih(b),
            TorrentState::newly_added(h, ProfileId::new("p"), Instant::now()),
        );
    }

    fn dispatch(alert: &Alert, state: &StateMap, metrics: &RecordingSink) {
        dispatch_at(alert, state, metrics, &MockClock::new());
    }

    fn dispatch_at(alert: &Alert, state: &StateMap, metrics: &RecordingSink, clock: &MockClock) {
        let resume = MemoryResumeStore::new();
        let torrents = MemoryTorrentStore::new();
        let engine: Arc<dyn TorrentEngine> = Arc::new(MockEngine::new());
        let mut ctx = HandlerCtx {
            state,
            resume: &resume,
            torrents: &torrents,
            metrics,
            clock,
            engine: &engine,
            profile_fenced: None,
            fence_hold: None,
            profile_id: ProfileId::new("p"),
            span: tracing::info_span!("test"),
        };
        handle(alert, &mut ctx);
    }

    fn hdr(b: u8, kind: AlertKind) -> AlertHeader {
        AlertHeader {
            kind,
            infohash: Some(ih(b)),
            handle: None,
            timestamp_us: 0,
        }
    }

    #[test]
    fn file_error_enters_disk_error_with_retry() {
        let state = StateMap::new();
        let metrics = RecordingSink::new();
        seed_state(&state, 0x11);
        let clock = MockClock::new();
        dispatch_at(
            &Alert::FileError {
                hdr: hdr(0x11, AlertKind::FileError),
                error_code: 28,
                filename: "data.bin".into(),
                operation: "write".into(),
                message: "no space left".into(),
            },
            &state,
            &metrics,
            &clock,
        );
        let st = state.get(&ih(0x11)).unwrap();
        assert_eq!(st.phase, TorrentPhase::DiskError);
        assert!(st.has_error, "file error must record the libtorrent error");
        let retry = st.retry.expect("retry timer must be armed");
        assert_eq!(
            (retry.next_attempt, retry.attempts),
            (clock.now() + RetryState::INITIAL_DELAY, 1),
            "the first retry comes due one initial delay after the error",
        );
        assert!(metrics.calls().iter().any(
            |c| matches!(c, MetricCall::IncCounter { name, .. } if name == "disk_errors_total")
        ));
    }

    /// A torrent a status update already showed in `DiskError` with no
    /// libtorrent error is still serving: another failed peer read must not
    /// mark it error-paused, or the retry would take the resume path on it.
    /// One in any other phase (a check the retry started, say) still records
    /// the error.
    #[test]
    fn a_further_file_error_on_a_serving_disk_error_torrent_records_no_libtorrent_error() {
        let state = StateMap::new();
        let metrics = RecordingSink::new();
        seed_state(&state, 0x44);
        let file_error = || Alert::FileError {
            hdr: hdr(0x44, AlertKind::FileError),
            error_code: 13,
            filename: "data.bin".into(),
            operation: "file_read".into(),
            message: "Permission denied".into(),
        };
        state.update(&ih(0x44), |st| {
            st.phase = TorrentPhase::DiskError;
            st.has_error = false;
        });
        let clock = MockClock::new();
        dispatch_at(&file_error(), &state, &metrics, &clock);
        let st = state.get(&ih(0x44)).unwrap();
        assert_eq!(st.phase, TorrentPhase::DiskError);
        assert!(!st.has_error, "a further peer-read failure set has_error");
        let due = clock.now() + RetryState::INITIAL_DELAY;
        let retry = st.retry.expect("retry timer must be armed");
        assert_eq!((retry.next_attempt, retry.attempts), (due, 1));

        // A later error leaves the armed timer as it was: re-arming it from
        // the later instant would push the retry out with every failed read.
        clock.advance(Duration::from_secs(30));
        state.update(&ih(0x44), |st| st.phase = TorrentPhase::Checking);
        dispatch_at(&file_error(), &state, &metrics, &clock);
        let st = state.get(&ih(0x44)).unwrap();
        assert_eq!(st.phase, TorrentPhase::DiskError);
        assert!(st.has_error, "a check's file error must record the error");
        let retry = st.retry.expect("the retry timer stays armed");
        assert_eq!((retry.next_attempt, retry.attempts), (due, 1));
    }

    #[test]
    fn torrent_error_marks_errored() {
        let state = StateMap::new();
        let metrics = RecordingSink::new();
        seed_state(&state, 0x22);
        dispatch(
            &Alert::TorrentError {
                hdr: hdr(0x22, AlertKind::TorrentError),
                error_code: 2,
                filename: String::new(),
                message: "boom".into(),
            },
            &state,
            &metrics,
        );
        let st = state.get(&ih(0x22)).unwrap();
        assert_eq!(st.phase, TorrentPhase::Errored);
        assert!(
            st.has_error,
            "torrent error must record the libtorrent error"
        );
    }

    #[test]
    fn hash_failed_marks_checking() {
        let state = StateMap::new();
        let metrics = RecordingSink::new();
        seed_state(&state, 0x33);
        dispatch(
            &Alert::HashFailed {
                hdr: hdr(0x33, AlertKind::HashFailed),
                piece_index: 7,
            },
            &state,
            &metrics,
        );
        assert_eq!(state.get(&ih(0x33)).unwrap().phase, TorrentPhase::Checking);
    }
}
