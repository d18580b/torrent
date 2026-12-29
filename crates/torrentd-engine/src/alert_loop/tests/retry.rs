//! The disk-error retry timer: fences, check slots, and the backoff.

use super::*;
use crate::downloads::set_gate;
use crate::downloads::Gate;
use crate::downloads::Hold;
use crate::downloads::WriteStop;

/// A download stopped by `stop`, whose save path is `save_path`, with its
/// retry due now. Runs the due retry, and returns what the session was told
/// and the state after it.
fn retry_a_stopped_download(
    stop: WriteStop,
    save_path: &str,
) -> (Vec<bool>, Arc<StateMap>, TorrentHandle, Arc<MockClock>) {
    let (calls, state, h, clock) = retry_a_stopped_torrent(stop, save_path, false);
    let told = calls
        .iter()
        .filter_map(|c| match c {
            crate::mock::RecordedCall::SetDownload { enable, .. } => Some(*enable),
            crate::mock::RecordedCall::ForceRecheck(_)
            | crate::mock::RecordedCall::ResumeTorrent(_) => panic!("{c:?}"),
            _ => None,
        })
        .collect();
    (told, state, h, clock)
}

/// The same, where `has_error` says libtorrent paused it with an error, and
/// every call the session was given is returned.
fn retry_a_stopped_torrent(
    stop: WriteStop,
    save_path: &str,
    has_error: bool,
) -> (
    Vec<crate::mock::RecordedCall>,
    Arc<StateMap>,
    TorrentHandle,
    Arc<MockClock>,
) {
    retry_a_stopped_torrent_under(Gate::Open, stop, save_path, has_error)
}

/// The same, with the profile's gate at `gate` when the retry comes due. What
/// changing the gate told the session is not returned.
fn retry_a_stopped_torrent_under(
    gate: Gate,
    stop: WriteStop,
    save_path: &str,
    has_error: bool,
) -> (
    Vec<crate::mock::RecordedCall>,
    Arc<StateMap>,
    TorrentHandle,
    Arc<MockClock>,
) {
    let clock = Arc::new(MockClock::new());
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let engine = Arc::new(MockEngine::new());
    let state = Arc::new(StateMap::new());
    let p = ProfileId::new("p");
    let ih = InfoHash([9; 20]);
    set_gate(&*engine, &state, &p, Gate::Open);
    let h = crate::downloads::add(
        &*engine,
        &state,
        &MemoryTorrentStore::new(),
        &p,
        ih,
        libtorrent_safe::AddParams::Magnet {
            uri: format!("magnet:?xt=urn:btih:{}", ih.to_hex()),
            save_path: save_path.into(),
            flags: TorrentFlags::empty(),
        },
        crate::downloads::Start::AtOnce,
    )
    .unwrap();
    engine.set_torrent_details(
        h,
        libtorrent_safe::TorrentDetails {
            save_path: save_path.into(),
            ..MockEngine::default_details()
        },
    );
    state.update_download(&p, h, |d| d.stopped = Some(stop));
    set_gate(&*engine, &state, &p, gate);
    let before = engine.calls().len();
    let mut st = crate::state::TorrentState::newly_added(h, p, clock.now());
    st.phase = if stop.is_disk_full() {
        TorrentPhase::DiskFull
    } else {
        TorrentPhase::DiskError
    };
    st.has_error = has_error;
    st.disk_errors.checks = crate::state::RetryState::MAX_CHECKS - 1;
    st.retry = Some(crate::state::RetryState {
        next_attempt: clock.now(),
        attempts: 3,
    });
    state.insert(ih, st);
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let metrics: Arc<dyn MetricsSink> = Arc::new(NoopSink);
    let now = clock.now();
    execute_due_retries(&source, &state, &metrics, &dyn_clock, None, None, now);
    (engine.calls().split_off(before), state, h, clock)
}

/// While a profile's downloads are held, its retry restarts none; where the
/// directory is missing it starts nothing at all, not even the resume of one
/// libtorrent paused with an error. It looks again soon, at no cost.
#[test]
fn the_retry_leaves_a_held_download_alone() {
    let dir = tempfile::tempdir().unwrap();
    let here = dir.path().to_str().unwrap();
    for (hold, has_error, acts) in [
        (Hold::LowSpace, false, false),
        (Hold::DirMissing, false, false),
        (Hold::DirMissing, true, false),
        // Short of space, an error is cleared as ever; the restart after it
        // is what waits.
        (Hold::LowSpace, true, true),
    ] {
        let (calls, state, h, clock) =
            retry_a_stopped_torrent_under(Gate::Held(hold), WriteStop::NoSpace, here, has_error);
        assert_eq!(!calls.is_empty(), acts, "{hold:?} {has_error}: {calls:?}");
        assert!(
            !calls
                .iter()
                .any(|c| matches!(c, crate::mock::RecordedCall::SetDownload { .. })),
            "{calls:?}"
        );
        if !acts {
            let retry = state.get(&h.infohash).unwrap().retry.unwrap();
            assert_eq!(retry.attempts, 3);
            assert_eq!(
                retry.next_attempt,
                clock.now() + crate::state::RetryState::INITIAL_DELAY
            );
        }
    }
}

/// libtorrent pauses a download on a used-up quota. Resuming it checks
/// nothing, so it spends none of the retry's checks and the retry stays armed
/// to restart it; a pause on any other error may have come from a check.
#[test]
fn resuming_a_download_its_quota_paused_spends_no_check() {
    let max = crate::state::RetryState::MAX_CHECKS;
    for (stop, spent) in [(WriteStop::Quota, max - 1), (WriteStop::Refused, max)] {
        let (calls, state, h, _) = retry_a_stopped_torrent(stop, "/nonexistent/826", true);
        assert!(
            calls
                .iter()
                .any(|c| matches!(c, crate::mock::RecordedCall::ResumeTorrent(_))),
            "{stop:?}"
        );
        let st = state.get(&h.infohash).unwrap();
        assert_eq!(st.disk_errors.checks, spent, "{stop:?}");
        assert_eq!(st.retry.is_some(), spent < max, "{stop:?}");
    }
}

/// A full disk with room again restarts its download; one that cannot be
/// asked stays stopped, and is asked again as soon, however often it failed.
#[test]
fn a_full_disk_restarts_its_download_once_it_has_room() {
    let dir = tempfile::tempdir().unwrap();
    let here = dir.path().to_str().unwrap();
    for (path, restarted) in [(here, true), ("/nonexistent/826", false)] {
        let (told, state, h, clock) = retry_a_stopped_download(WriteStop::NoSpace, path);
        assert_eq!(told, vec![true; usize::from(restarted)], "{path}");
        let st = state.get(&h.infohash).unwrap();
        let d = state.download(&st.profile_id, h).unwrap();
        assert_eq!(d.is_taking(), restarted, "{path}");
        let phase = if restarted {
            TorrentPhase::Downloading
        } else {
            TorrentPhase::DiskFull
        };
        assert_eq!(st.phase, phase, "{path}");
        let retry = st.retry.unwrap();
        // Asking is no attempt; restarting is.
        let (attempts, delay) = if restarted {
            (4, crate::state::RetryState::delay_for_attempt(4))
        } else {
            (3, crate::state::RetryState::INITIAL_DELAY)
        };
        assert_eq!(retry.attempts, attempts, "{path}");
        assert_eq!(retry.next_attempt, clock.now() + delay, "{path}");
    }
}

/// A quota and a refused write cannot be asked about: each restart is an
/// attempt, and backs off.
#[test]
fn a_write_stopped_otherwise_is_restarted_on_the_backoff() {
    for stop in [WriteStop::Quota, WriteStop::Refused] {
        let (told, state, h, clock) = retry_a_stopped_download(stop, "/nonexistent/826");
        assert_eq!(told, [true], "{stop:?}");
        let st = state.get(&h.infohash).unwrap();
        assert_eq!(st.phase, TorrentPhase::Downloading, "{stop:?}");
        let retry = st.retry.unwrap();
        assert_eq!(retry.attempts, 4, "{stop:?}");
        assert_eq!(
            retry.next_attempt,
            clock.now() + crate::state::RetryState::delay_for_attempt(4)
        );
    }
}

#[test]
fn room_is_what_is_left_to_fetch_within_bounds() {
    const MIB: u64 = 1024 * 1024;
    for (free, left, room) in [
        (MIB - 1, 0, false),
        (MIB, 0, true),
        (2 * MIB - 1, 2 * MIB, false),
        (2 * MIB, 2 * MIB, true),
        (64 * MIB - 1, u64::MAX, false),
        (64 * MIB, u64::MAX, true),
    ] {
        assert_eq!(enough_room(free, left), room, "{free} free, {left} left");
    }
}

#[test]
fn a_fenced_profile_is_not_resumed_by_the_retry_timer() {
    // The VPN monitor pauses every torrent in a profile whose tunnel dropped
    // and deliberately does not restart it. The disk-error retry timer
    // ran on its own schedule with no notion of that, so it un-quarantined
    // torrents one at a time — putting traffic back on a profile the operator
    // was told to go look at.
    // Auto-echo the resume saves, so the shutdown drain settles instead of
    // sitting out its full 30s deadline on a mock that never replies.
    let engine = Arc::new(MockEngine::new().with_auto_save_resume(true));
    engine.push_alert(add_torrent_alert(3, 3));
    let handle = builder_with(Arc::clone(&engine))
        .profile_fenced(Arc::new(|_: &ProfileId| true) as ProfileFenced)
        .spawn();

    let ih = InfoHash([3u8; 20]);
    assert!(
        wait_for(|| handle.state().get(&ih).is_some()),
        "the add alert was never dispatched",
    );

    // Make a retry due immediately on a torrent libtorrent error-paused,
    // which is the one case the retry would otherwise resume.
    handle.state().update(&ih, |s| {
        s.has_error = true;
        s.retry = Some(crate::state::RetryState::first(
            std::time::Instant::now() - Duration::from_secs(3600),
        ));
    });

    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !engine
            .calls()
            .iter()
            .any(|c| matches!(c, crate::mock::RecordedCall::ResumeTorrent(_))),
        "a fenced profile's torrent was resumed: {:?}",
        engine.calls(),
    );

    assert!(handle.signal_shutdown(ShutdownReason::Test));
    handle.join().expect("loop thread panicked");
}

/// One errored torrent in profile `p` whose retry is due at `now`.
fn state_with_a_due_retry(now: Instant) -> (Arc<StateMap>, TorrentHandle) {
    let state = Arc::new(StateMap::new());
    let ih = InfoHash([9u8; 20]);
    let h = TorrentHandle {
        id: 9,
        infohash: ih,
    };
    let mut st = crate::state::TorrentState::newly_added(h, ProfileId::new("p"), now);
    st.has_error = true;
    st.phase = TorrentPhase::Paused;
    st.retry = Some(crate::state::RetryState {
        next_attempt: now - Duration::from_secs(1),
        attempts: 1,
    });
    state.insert(ih, st);
    (state, h)
}

#[test]
fn a_fenced_torrent_is_retried_once_its_fence_lifts() {
    // `retries_due` pops the deadline it returns. A skip that scheduled
    // nothing left the torrent with no deadline at all, and `file_error`
    // arms only a torrent with no timer, so it was never retried again.
    let clock = Arc::new(MockClock::new());
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let engine = Arc::new(MockEngine::new());
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let metrics: Arc<dyn MetricsSink> = Arc::new(NoopSink);
    let (state, h) = state_with_a_due_retry(clock.now());
    let fenced = Arc::new(AtomicBool::new(true));
    let fence: ProfileFenced = {
        let fenced = Arc::clone(&fenced);
        Arc::new(move |_: &ProfileId| fenced.load(Ordering::SeqCst))
    };

    execute_due_retries(
        &source,
        &state,
        &metrics,
        &dyn_clock,
        Some(&fence),
        None,
        clock.now(),
    );
    assert!(!resumed(&engine), "a fenced torrent was resumed");
    let retry = state.get(&h.infohash).unwrap().retry.unwrap();
    assert_eq!(retry.attempts, 1, "a skip is not an attempt");
    assert!(
        retry.next_attempt > clock.now(),
        "the skip scheduled another look"
    );

    fenced.store(false, Ordering::SeqCst);
    clock.advance(crate::state::RetryState::INITIAL_DELAY);
    execute_due_retries(
        &source,
        &state,
        &metrics,
        &dyn_clock,
        Some(&fence),
        None,
        clock.now(),
    );
    assert!(
        resumed(&engine),
        "the torrent was not retried after its fence lifted"
    );
}

#[test]
fn a_fence_landing_during_the_retrys_resume_pauses_the_torrent_again() {
    // The retry asked once and then resumed. A fence whose walk paused the
    // torrent in between had it running again in a `vpn_down` profile,
    // and the monitor never fences a marked profile again, so nothing
    // paused it. The predicate answers `false` to the first question and
    // `true` after, as a fence landing in that gap reads.
    let clock = Arc::new(MockClock::new());
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let engine = Arc::new(MockEngine::new());
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let recording = Arc::new(RecordingSink::new());
    let metrics: Arc<dyn MetricsSink> = Arc::clone(&recording) as Arc<dyn MetricsSink>;
    let (state, h) = state_with_a_due_retry(clock.now());
    let asked = Arc::new(AtomicU64::new(0));
    let fence: ProfileFenced = {
        let asked = Arc::clone(&asked);
        Arc::new(move |_: &ProfileId| asked.fetch_add(1, Ordering::SeqCst) > 0)
    };

    execute_due_retries(
        &source,
        &state,
        &metrics,
        &dyn_clock,
        Some(&fence),
        None,
        clock.now(),
    );

    let calls: Vec<_> = engine
        .calls()
        .into_iter()
        .filter(|c| {
            matches!(
                c,
                crate::mock::RecordedCall::ResumeTorrent(_)
                    | crate::mock::RecordedCall::PauseTorrent(_)
            )
        })
        .collect();
    assert!(
        matches!(
            calls.as_slice(),
            [
                crate::mock::RecordedCall::ResumeTorrent(r),
                crate::mock::RecordedCall::PauseTorrent(p),
            ] if *r == h && *p == h
        ),
        "the resumed torrent was not paused again: {calls:?}",
    );
    let retry = state.get(&h.infohash).unwrap().retry.unwrap();
    assert_eq!(retry.attempts, 1, "an undone resume is not an attempt");
    assert_eq!(
        retry.next_attempt,
        clock.now() + crate::state::RetryState::INITIAL_DELAY,
        "the retry is deferred as for a skip",
    );
    assert!(
        !recording.calls().iter().any(|c| matches!(
            c,
            MetricCall::IncCounter { name, .. } if name.starts_with("disk_error_retry_")
        )),
        "an undone resume is not counted as a retry attempt",
    );

    // A pause that fails leaves the torrent running in a fenced profile:
    // counted where the fence's own failed pauses are, and still deferred.
    let engine = Arc::new(MockEngine::new());
    engine.inject_error("pause_torrent", crate::engine::EngineError::Shutdown);
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let recording = Arc::new(RecordingSink::new());
    let metrics: Arc<dyn MetricsSink> = Arc::clone(&recording) as Arc<dyn MetricsSink>;
    let (state, h) = state_with_a_due_retry(clock.now());
    asked.store(0, Ordering::SeqCst);
    execute_due_retries(
        &source,
        &state,
        &metrics,
        &dyn_clock,
        Some(&fence),
        None,
        clock.now(),
    );
    assert!(recording.calls().iter().any(|c| matches!(
        c,
        MetricCall::IncCounter { name, .. } if name == "profile_fence_pause_errors_total"
    )));
    let retry = state.get(&h.infohash).unwrap().retry.unwrap();
    assert_eq!(retry.attempts, 1);
    assert_eq!(
        retry.next_attempt,
        clock.now() + crate::state::RetryState::INITIAL_DELAY
    );
}

#[test]
fn a_retry_with_no_session_or_a_failed_resume_stays_scheduled() {
    // The two other paths that popped a deadline and scheduled none.
    let clock = Arc::new(MockClock::new());
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let metrics: Arc<dyn MetricsSink> = Arc::new(NoopSink);

    // No engine for the torrent's profile.
    let empty: Arc<dyn AlertSource> = Arc::new(ProfileSource::new(vec![]));
    let (state, h) = state_with_a_due_retry(clock.now());
    execute_due_retries(
        &empty,
        &state,
        &metrics,
        &dyn_clock,
        None,
        None,
        clock.now(),
    );
    let retry = state.get(&h.infohash).unwrap().retry.unwrap();
    assert_eq!(retry.attempts, 1);
    assert!(retry.next_attempt > clock.now());
    clock.advance(crate::state::RetryState::INITIAL_DELAY);
    assert_eq!(
        state.retries_due(clock.now()),
        vec![h],
        "the look was scheduled"
    );

    // `resume_torrent` fails: an attempt, so it backs off.
    let engine = Arc::new(MockEngine::new());
    engine.inject_error("resume_torrent", crate::engine::EngineError::Shutdown);
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let (state, h) = state_with_a_due_retry(clock.now());
    execute_due_retries(
        &source,
        &state,
        &metrics,
        &dyn_clock,
        None,
        None,
        clock.now(),
    );
    assert!(resumed(&engine));
    let retry = state.get(&h.infohash).unwrap().retry.unwrap();
    assert_eq!(retry.attempts, 2, "a failed resume backs off");
    clock.advance(crate::state::RetryState::delay_for_attempt(2));
    execute_due_retries(
        &source,
        &state,
        &metrics,
        &dyn_clock,
        None,
        None,
        clock.now(),
    );
    assert_eq!(
        engine
            .calls()
            .iter()
            .filter(|c| matches!(c, crate::mock::RecordedCall::ResumeTorrent(_)))
            .count(),
        2,
        "the retry after a failed resume never ran",
    );
}

/// Drive one pass of the retry timer against a single mock-engine
/// torrent whose retry is already due, and return what it did.
fn run_due_retry(has_error: bool) -> (Arc<MockEngine>, Arc<StateMap>, Arc<RecordingSink>) {
    run_due_retry_in(has_error, TorrentPhase::Paused, 1)
}

/// `run_due_retry` with the torrent's phase and the due timer's attempt
/// count chosen by the caller.
fn run_due_retry_in(
    has_error: bool,
    phase: TorrentPhase,
    attempts: u32,
) -> (Arc<MockEngine>, Arc<StateMap>, Arc<RecordingSink>) {
    let engine = Arc::new(MockEngine::new());
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let state = Arc::new(StateMap::new());
    let ih = InfoHash([9u8; 20]);
    let h = TorrentHandle {
        id: 9,
        infohash: ih,
    };
    let now = std::time::Instant::now();
    let mut st = crate::state::TorrentState::newly_added(h, ProfileId::new("p"), now);
    st.has_error = has_error;
    st.phase = phase;
    st.retry = Some(crate::state::RetryState {
        next_attempt: now - Duration::from_secs(1),
        attempts,
    });
    state.insert(ih, st);
    let recording = Arc::new(RecordingSink::new());
    let metrics: Arc<dyn MetricsSink> = Arc::clone(&recording) as Arc<dyn MetricsSink>;
    let clock: Arc<dyn Clock> = Arc::new(crate::clock::SystemClock);
    execute_due_retries(&source, &state, &metrics, &clock, None, None, now);
    (engine, state, recording)
}

fn resumed(engine: &MockEngine) -> bool {
    engine
        .calls()
        .iter()
        .any(|c| matches!(c, crate::mock::RecordedCall::ResumeTorrent(_)))
}

/// Issue #383: the disk-error retry takes a slot in the daemon's check
/// limit before either action that can start a check - the resume of an
/// error-paused torrent and the re-check of one libtorrent kept serving -
/// and where none is free it looks again later without an attempt, as for
/// a fenced profile.
#[test]
fn the_disk_error_retry_waits_for_a_check_slot() {
    #[derive(Default)]
    struct Slots {
        free: AtomicBool,
        taken: std::sync::Mutex<Vec<InfoHash>>,
    }
    impl CheckSlots for Slots {
        fn try_take(&self, _: &ProfileId, ih: InfoHash) -> bool {
            let free = self.free.load(Ordering::SeqCst);
            if free {
                self.taken.lock().unwrap().push(ih);
            }
            free
        }
        fn release(&self, _: &InfoHash) {}
    }
    for (has_error, phase) in [
        (true, TorrentPhase::Paused),
        (false, TorrentPhase::DiskError),
    ] {
        let engine = Arc::new(MockEngine::new());
        let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
            Arc::clone(&engine) as Arc<dyn TorrentEngine>
        ));
        let state = Arc::new(StateMap::new());
        let ih = InfoHash([9u8; 20]);
        let h = TorrentHandle {
            id: 9,
            infohash: ih,
        };
        let now = std::time::Instant::now();
        let mut st = crate::state::TorrentState::newly_added(h, ProfileId::new("p"), now);
        st.has_error = has_error;
        st.phase = phase;
        st.retry = Some(crate::state::RetryState {
            next_attempt: now - Duration::from_secs(1),
            attempts: 1,
        });
        state.insert(ih, st);
        let metrics: Arc<dyn MetricsSink> = Arc::new(RecordingSink::new());
        let clock: Arc<dyn Clock> = Arc::new(crate::clock::SystemClock);
        let slots = Slots::default();
        let acted = || {
            engine.calls().iter().any(|c| {
                matches!(
                    c,
                    crate::mock::RecordedCall::ResumeTorrent(_)
                        | crate::mock::RecordedCall::ForceRecheck(_)
                )
            })
        };

        execute_due_retries(&source, &state, &metrics, &clock, None, Some(&slots), now);
        assert!(!acted(), "has_error {has_error}: acted with no slot free");
        let retry = state.get(&ih).unwrap().retry.unwrap();
        assert_eq!(retry.attempts, 1, "waiting for a slot is not an attempt");
        assert!(retry.next_attempt > now, "the look was scheduled");

        slots.free.store(true, Ordering::SeqCst);
        let later = retry.next_attempt + Duration::from_secs(1);
        execute_due_retries(&source, &state, &metrics, &clock, None, Some(&slots), later);
        assert!(acted(), "has_error {has_error}: a free slot let it act");
        assert_eq!(*slots.taken.lock().unwrap(), [ih]);
    }
}

/// A fence landing during the retry's resume pauses the torrent again
/// before any check could run, so the slot the retry took is given back
/// rather than held until a check that never ran ends.
#[test]
fn a_fence_landing_during_the_retrys_resume_gives_its_check_slot_back() {
    #[derive(Default)]
    struct Slots {
        taken: std::sync::Mutex<Vec<InfoHash>>,
        released: std::sync::Mutex<Vec<InfoHash>>,
    }
    impl CheckSlots for Slots {
        fn try_take(&self, _: &ProfileId, ih: InfoHash) -> bool {
            self.taken.lock().unwrap().push(ih);
            true
        }
        fn release(&self, ih: &InfoHash) {
            self.released.lock().unwrap().push(*ih);
        }
    }
    let clock = Arc::new(MockClock::new());
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let engine = Arc::new(MockEngine::new());
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let metrics: Arc<dyn MetricsSink> = Arc::new(RecordingSink::new());
    let (state, h) = state_with_a_due_retry(clock.now());
    // Unfenced at the first question, fenced at the one after the resume.
    let asked = Arc::new(AtomicU64::new(0));
    let fence: ProfileFenced = {
        let asked = Arc::clone(&asked);
        Arc::new(move |_: &ProfileId| asked.fetch_add(1, Ordering::SeqCst) > 0)
    };
    let slots = Slots::default();

    execute_due_retries(
        &source,
        &state,
        &metrics,
        &dyn_clock,
        Some(&fence),
        Some(&slots),
        clock.now(),
    );

    assert!(resumed(&engine));
    assert!(engine
        .calls()
        .iter()
        .any(|c| matches!(c, crate::mock::RecordedCall::PauseTorrent(p) if *p == h)));
    assert_eq!(*slots.taken.lock().unwrap(), [h.infohash]);
    assert_eq!(
        *slots.released.lock().unwrap(),
        [h.infohash],
        "the re-paused torrent's slot was not given back",
    );
}

#[test]
fn the_disk_error_retry_resumes_a_torrent_libtorrent_left_errored() {
    // A read failure or a failed check leaves the torrent paused with an
    // error set, and `resume()` is what clears both. That is the retry's
    // whole job, so it must still happen, back off, and be counted.
    let (engine, state, metrics) = run_due_retry(true);
    assert!(resumed(&engine), "an errored torrent was not resumed");
    let st = state.get(&InfoHash([9u8; 20])).unwrap();
    let retry = st
        .retry
        .expect("the timer stays armed until the error is gone");
    assert_eq!(retry.attempts, 2, "the next attempt backs off");
    assert!(metrics.calls().iter().any(|c| matches!(
        c,
        MetricCall::IncCounter { name, .. } if name == "disk_error_retry_attempts_total"
    )));
}

#[test]
fn the_disk_error_retry_retires_once_no_error_is_left() {
    // Nothing cleared the timer before: once armed, a torrent was resumed
    // every hour forever — undoing any operator pause on it — although
    // libtorrent had nothing left to recover. With no error there is
    // nothing to do, so the timer goes and the torrent is left alone.
    let (engine, state, metrics) = run_due_retry(false);
    assert!(!resumed(&engine), "a torrent with no error was resumed");
    assert!(
        state.get(&InfoHash([9u8; 20])).unwrap().retry.is_none(),
        "the timer must be retired, or it fires again next tick",
    );
    assert!(
        !metrics.calls().iter().any(|c| matches!(
            c,
            MetricCall::IncCounter { name, .. } if name.starts_with("disk_error_retry_")
        )),
        "a retired timer is not a retry attempt",
    );
}

#[test]
fn the_disk_error_retry_waits_out_the_check_its_resume_started() {
    // `resume()` clears the error before the re-check it triggers, so a
    // check still running when the timer comes due shows no error. If
    // that retired the timer, the check's own failure would re-arm it from
    // the checks spent, losing the attempts that started none, and a large
    // torrent on broken storage would be looked at sooner than its backoff
    // says.
    let before = std::time::Instant::now();
    let (engine, state, metrics) = run_due_retry_in(false, TorrentPhase::Checking, 5);
    assert!(!resumed(&engine), "a checking torrent was resumed");
    let retry = state
        .get(&InfoHash([9u8; 20]))
        .unwrap()
        .retry
        .expect("the timer must survive a check in progress");
    assert_eq!(retry.attempts, 5, "the backoff must not reset or advance");
    assert!(
        retry.next_attempt >= before + crate::state::RetryState::delay_for_attempt(5),
        "the timer waits another delay at the current backoff",
    );
    assert!(
        !metrics.calls().iter().any(|c| matches!(
            c,
            MetricCall::IncCounter { name, .. } if name.starts_with("disk_error_retry_")
        )),
        "a deferred timer is not a retry attempt",
    );
}

#[test]
fn a_torrent_whose_check_found_pieces_missing_retires_its_timer() {
    // The check ended and libtorrent reports `downloading`: pieces are
    // missing, and there is no error left for a resume to clear. It used
    // to keep reporting `Checking`, so the timer deferred for as long.
    let (engine, state, _) = run_due_retry_in(false, TorrentPhase::Incomplete, 5);
    assert!(!resumed(&engine));
    assert!(
        state.get(&InfoHash([9u8; 20])).unwrap().retry.is_none(),
        "the timer retires once the check is over",
    );
}

fn rechecked(engine: &MockEngine) -> usize {
    engine
        .calls()
        .iter()
        .filter(|c| matches!(c, crate::mock::RecordedCall::ForceRecheck(_)))
        .count()
}

#[test]
fn a_disk_error_libtorrent_kept_seeding_is_rechecked_not_retired() {
    // A failed peer read posts `file_error` and nothing else: libtorrent
    // neither errors nor pauses the torrent. Retiring the timer because
    // `has_error` is false left a torrent that cannot serve a block with
    // no retry at all; resuming it does nothing. A re-check is the probe
    // that settles it, and it backs off like a resume.
    let (engine, state, metrics) = run_due_retry_in(false, TorrentPhase::DiskError, 2);
    assert_eq!(rechecked(&engine), 1, "the torrent was not re-checked");
    assert!(!resumed(&engine), "an unpaused torrent was resumed");
    let st = state.get(&InfoHash([9u8; 20])).unwrap();
    assert_eq!(
        st.phase,
        TorrentPhase::Checking,
        "a check that passes between two status updates must not leave it in DiskError",
    );
    let retry = st.retry.expect("the timer stays armed through the check");
    assert_eq!(retry.attempts, 3, "the next attempt backs off");
    assert!(
        !metrics.calls().iter().any(|c| matches!(
            c,
            MetricCall::IncCounter { name, .. } if name.starts_with("disk_error_retry_")
        )),
        "the retry counters count resumes",
    );
}

#[test]
fn a_recheck_that_fails_to_start_keeps_the_disk_error_and_backs_off() {
    let engine = Arc::new(MockEngine::new());
    engine.inject_error("force_recheck", crate::engine::EngineError::Shutdown);
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let clock = Arc::new(MockClock::new());
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let metrics: Arc<dyn MetricsSink> = Arc::new(NoopSink);
    let (state, h) = state_with_a_due_retry(clock.now());
    state.update(&h.infohash, |s| {
        s.has_error = false;
        s.phase = TorrentPhase::DiskError;
    });
    execute_due_retries(
        &source,
        &state,
        &metrics,
        &dyn_clock,
        None,
        None,
        clock.now(),
    );
    assert_eq!(rechecked(&engine), 1);
    let st = state.get(&h.infohash).unwrap();
    assert_eq!(st.phase, TorrentPhase::DiskError);
    let retry = st.retry.expect("a failed re-check stays scheduled");
    assert_eq!(retry.attempts, 2, "a failed re-check backs off");
    assert!(retry.next_attempt > clock.now());
}

#[test]
fn a_check_that_fails_again_resumes_on_the_kept_backoff() {
    // The check the previous resume started failed: libtorrent paused the
    // torrent and set its error again, and the timer held its count. The
    // next resume must advance from there, not from the first step.
    let (engine, state, _) = run_due_retry_in(true, TorrentPhase::Paused, 5);
    assert!(resumed(&engine), "an errored torrent was not resumed");
    let retry = state.get(&InfoHash([9u8; 20])).unwrap().retry.unwrap();
    assert_eq!(retry.attempts, 6);
}

#[test]
fn a_due_timer_between_a_failed_check_and_its_status_update_resumes() {
    // The re-check fails: `file_error_alert` arrives and sets `DiskError`,
    // but the status that reports libtorrent's error has not come yet. A
    // timer due in that window must still resume the torrent. If the
    // file-error handler left `has_error` false, the timer would see no
    // error and a phase other than `Checking`, retire, and leave the
    // torrent error-paused with no retry.
    let engine = Arc::new(MockEngine::new());
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let state = Arc::new(StateMap::new());
    let ih = InfoHash([9u8; 20]);
    let h = TorrentHandle {
        id: 9,
        infohash: ih,
    };
    let now = std::time::Instant::now();
    let mut st = crate::state::TorrentState::newly_added(h, ProfileId::new("p"), now);
    st.has_error = false;
    st.phase = TorrentPhase::Checking;
    st.retry = Some(crate::state::RetryState {
        next_attempt: now - Duration::from_secs(1),
        attempts: 5,
    });
    state.insert(ih, st);

    let recording = Arc::new(RecordingSink::new());
    {
        let resume = MemoryResumeStore::new();
        let torrents = crate::torrent_store::MemoryTorrentStore::new();
        let mock_clock = MockClock::new();
        let ctx_engine: Arc<dyn TorrentEngine> = Arc::clone(&engine) as Arc<dyn TorrentEngine>;
        let mut ctx = crate::handlers::HandlerCtx {
            state: &state,
            resume: &resume,
            torrents: &torrents,
            metrics: recording.as_ref(),
            clock: &mock_clock,
            engine: &ctx_engine,
            profile_fenced: None,
            fence_hold: None,
            profile_id: ProfileId::new("p"),
            span: tracing::info_span!("test"),
        };
        crate::handlers::error::handle(
            &Alert::FileError {
                hdr: AlertHeader {
                    kind: AlertKind::FileError,
                    infohash: Some(ih),
                    handle: None,
                    timestamp_us: 0,
                },
                error_code: 13,
                filename: "data.bin".into(),
                operation: "read".into(),
                message: "permission denied".into(),
            },
            &mut ctx,
        );
    }

    let metrics: Arc<dyn MetricsSink> = Arc::clone(&recording) as Arc<dyn MetricsSink>;
    let clock: Arc<dyn Clock> = Arc::new(crate::clock::SystemClock);
    execute_due_retries(&source, &state, &metrics, &clock, None, None, now);

    assert!(resumed(&engine), "the error-paused torrent was not resumed");
    let retry = state
        .get(&ih)
        .unwrap()
        .retry
        .expect("the timer must stay armed while the error is held");
    assert_eq!(
        retry.attempts, 6,
        "the backoff advances from the kept count"
    );
}

/// Check slots that are always free and record what they gave out and got
/// back, running `on_take` as each is taken.
struct DisarmingSlots<F: Fn(&InfoHash)> {
    on_take: F,
    taken: std::sync::Mutex<Vec<InfoHash>>,
    released: std::sync::Mutex<Vec<InfoHash>>,
}

impl<F: Fn(&InfoHash) + Send + Sync> CheckSlots for DisarmingSlots<F> {
    fn try_take(&self, _: &ProfileId, ih: InfoHash) -> bool {
        self.taken.lock().unwrap().push(ih);
        (self.on_take)(&ih);
        true
    }
    fn release(&self, ih: &InfoHash) {
        self.released.lock().unwrap().push(*ih);
    }
}

/// Issue #671: the daemon's check-queue worker takes a torrent's retry and
/// then pauses it. A retry `retries_due` had already returned read its
/// state once, before that, and resumed the torrent anyway. Disarmed after
/// the loop's first read, it now does nothing and gives its slot back.
#[test]
fn a_retry_disarmed_after_it_came_due_does_not_act() {
    for (has_error, phase) in [
        (true, TorrentPhase::Paused),
        (false, TorrentPhase::DiskError),
    ] {
        let clock = Arc::new(MockClock::new());
        let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let engine = Arc::new(MockEngine::new());
        let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
            Arc::clone(&engine) as Arc<dyn TorrentEngine>
        ));
        let recording = Arc::new(RecordingSink::new());
        let metrics: Arc<dyn MetricsSink> = Arc::clone(&recording) as Arc<dyn MetricsSink>;
        let (state, h) = state_with_a_due_retry(clock.now());
        state.update(&h.infohash, |s| {
            s.has_error = has_error;
            s.phase = phase;
        });
        // The worker's take lands while the loop holds its snapshot: here,
        // as the loop takes its check slot.
        let slots = DisarmingSlots {
            on_take: {
                let state = Arc::clone(&state);
                move |ih: &InfoHash| {
                    state.update(ih, |s| s.retry = None);
                }
            },
            taken: Default::default(),
            released: Default::default(),
        };

        execute_due_retries(
            &source,
            &state,
            &metrics,
            &dyn_clock,
            None,
            Some(&slots),
            clock.now(),
        );

        assert!(
            !engine.calls().iter().any(|c| matches!(
                c,
                crate::mock::RecordedCall::ResumeTorrent(_)
                    | crate::mock::RecordedCall::ForceRecheck(_)
            )),
            "has_error {has_error}: a disarmed retry acted: {:?}",
            engine.calls(),
        );
        assert!(
            state.get(&h.infohash).unwrap().retry.is_none(),
            "has_error {has_error}: the disarmed retry was re-armed",
        );
        assert_eq!(*slots.taken.lock().unwrap(), [h.infohash]);
        assert_eq!(
            *slots.released.lock().unwrap(),
            [h.infohash],
            "has_error {has_error}: the slot was not given back",
        );
        assert!(!recording.calls().iter().any(|c| matches!(
            c,
            MetricCall::IncCounter { name, .. } if name.starts_with("disk_error_retry_")
        )));
    }
}

/// Issue #671: a retry disarmed during the resume itself pauses the
/// torrent again and stays disarmed, rather than being re-armed by the
/// backoff and resuming the torrent at its next deadline.
#[test]
fn a_retry_disarmed_during_its_resume_pauses_the_torrent_again() {
    let clock = Arc::new(MockClock::new());
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let engine = Arc::new(MockEngine::new());
    let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
        Arc::clone(&engine) as Arc<dyn TorrentEngine>
    ));
    let recording = Arc::new(RecordingSink::new());
    let metrics: Arc<dyn MetricsSink> = Arc::clone(&recording) as Arc<dyn MetricsSink>;
    let (state, h) = state_with_a_due_retry(clock.now());
    // Never fenced. The question asked after the resume is where the
    // worker's take lands: after the resume, before the backoff.
    let asked = Arc::new(AtomicU64::new(0));
    let fence: ProfileFenced = {
        let asked = Arc::clone(&asked);
        let state = Arc::clone(&state);
        Arc::new(move |_: &ProfileId| {
            if asked.fetch_add(1, Ordering::SeqCst) > 0 {
                state.update(&h.infohash, |s| s.retry = None);
            }
            false
        })
    };
    let slots = DisarmingSlots {
        on_take: |_: &InfoHash| {},
        taken: Default::default(),
        released: Default::default(),
    };

    execute_due_retries(
        &source,
        &state,
        &metrics,
        &dyn_clock,
        Some(&fence),
        Some(&slots),
        clock.now(),
    );

    let calls: Vec<_> = engine
        .calls()
        .into_iter()
        .filter(|c| {
            matches!(
                c,
                crate::mock::RecordedCall::ResumeTorrent(_)
                    | crate::mock::RecordedCall::PauseTorrent(_)
            )
        })
        .collect();
    assert!(
        matches!(
            calls.as_slice(),
            [
                crate::mock::RecordedCall::ResumeTorrent(r),
                crate::mock::RecordedCall::PauseTorrent(p),
            ] if *r == h && *p == h
        ),
        "the resumed torrent was not paused again: {calls:?}",
    );
    assert!(
        state.get(&h.infohash).unwrap().retry.is_none(),
        "the backoff re-armed a disarmed retry",
    );
    assert_eq!(
        state.get(&h.infohash).unwrap().disk_errors.checks,
        0,
        "an undone resume spent one of the retry's checks",
    );
    assert_eq!(
        *slots.released.lock().unwrap(),
        [h.infohash],
        "the re-paused torrent's slot was not given back",
    );
    assert!(
        !recording.calls().iter().any(|c| matches!(
            c,
            MetricCall::IncCounter { name, .. } if name.starts_with("disk_error_retry_")
        )),
        "an undone resume is not counted as a retry attempt",
    );
}

/// One torrent on a mock engine and clock, its `file_error` and
/// `torrent_checked` alerts handled as the alert loop handles them.
struct FailingDisk {
    clock: Arc<MockClock>,
    engine: Arc<MockEngine>,
    state: Arc<StateMap>,
    h: TorrentHandle,
}

impl FailingDisk {
    fn new() -> Self {
        let clock = Arc::new(MockClock::new());
        let state = Arc::new(StateMap::new());
        let h = TorrentHandle {
            id: 9,
            infohash: InfoHash([9u8; 20]),
        };
        let mut st = crate::state::TorrentState::newly_added(h, ProfileId::new("p"), clock.now());
        st.phase = TorrentPhase::Seeding;
        state.insert(h.infohash, st);
        Self {
            clock,
            engine: Arc::new(MockEngine::new()),
            state,
            h,
        }
    }

    fn hdr(&self, kind: AlertKind) -> AlertHeader {
        AlertHeader {
            kind,
            infohash: Some(self.h.infohash),
            handle: None,
            timestamp_us: 0,
        }
    }

    fn handle(&self, f: impl FnOnce(&mut crate::handlers::HandlerCtx<'_>)) {
        let engine: Arc<dyn TorrentEngine> = Arc::clone(&self.engine) as Arc<dyn TorrentEngine>;
        let (resume, torrents, metrics) = (
            MemoryResumeStore::new(),
            crate::torrent_store::MemoryTorrentStore::new(),
            RecordingSink::new(),
        );
        f(&mut crate::handlers::HandlerCtx {
            state: &self.state,
            resume: &resume,
            torrents: &torrents,
            metrics: &metrics,
            clock: self.clock.as_ref(),
            engine: &engine,
            profile_fenced: None,
            fence_hold: None,
            profile_id: ProfileId::new("p"),
            span: tracing::info_span!("test"),
        });
    }

    fn file_error(&self) {
        let alert = Alert::FileError {
            hdr: self.hdr(AlertKind::FileError),
            error_code: 5,
            filename: "data.bin".into(),
            operation: "file_read".into(),
            message: "Input/output error".into(),
        };
        self.handle(|ctx| crate::handlers::error::handle(&alert, ctx));
    }

    /// The status update that follows libtorrent pausing the torrent, on an
    /// error or not.
    fn paused(&self, has_error: bool) {
        let status = libtorrent_safe::alert::TorrentStatusView {
            handle: self.h,
            state: 1,
            flags: (TorrentFlags::PAUSED | TorrentFlags::UPLOAD_MODE).bits(),
            total_uploaded: 0,
            total_payload_uploaded: 0,
            upload_rate: 0,
            download_rate: 0,
            num_peers: 0,
            num_seeds: 0,
            num_connections: 0,
            progress: 0.0,
            has_metadata: true,
            needs_save_resume: false,
            is_finished: false,
            is_seeding: false,
            has_error,
        };
        self.handle(|ctx| crate::handlers::state_update::apply(&status, ctx));
    }

    fn state(&self) -> crate::state::TorrentState {
        self.state.get(&self.h.infohash).unwrap()
    }

    /// A status update that reports no libtorrent error, as follows a file
    /// error that paused nothing.
    fn still_serving(&self) {
        self.state.update(&self.h.infohash, |s| s.has_error = false);
    }

    fn check_passes(&self) {
        let alert = Alert::TorrentChecked {
            hdr: self.hdr(AlertKind::TorrentChecked),
        };
        self.handle(|ctx| crate::handlers::storage::handle(&alert, ctx));
        self.state.update(&self.h.infohash, |s| {
            s.phase = TorrentPhase::Seeding;
            s.has_error = false;
        });
    }

    fn checks(&self) -> usize {
        self.engine
            .calls()
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    crate::mock::RecordedCall::ResumeTorrent(_)
                        | crate::mock::RecordedCall::ForceRecheck(_)
                )
            })
            .count()
    }

    /// Run the retry timer `after` from now, and return whether it started a
    /// check.
    fn pass(&self, after: Duration) -> bool {
        self.clock.advance(after);
        let before = self.checks();
        let source: Arc<dyn AlertSource> = Arc::new(single_profile_source(
            Arc::clone(&self.engine) as Arc<dyn TorrentEngine>,
        ));
        let metrics: Arc<dyn MetricsSink> = Arc::new(NoopSink);
        let clock: Arc<dyn Clock> = Arc::clone(&self.clock) as Arc<dyn Clock>;
        execute_due_retries(
            &source,
            &self.state,
            &metrics,
            &clock,
            None,
            None,
            self.clock.now(),
        );
        self.checks() > before
    }
}

const HOUR: Duration = Duration::from_secs(3600);
const MAX_CHECKS: usize = crate::state::RetryState::MAX_CHECKS as usize;

#[test]
fn a_torrent_whose_every_check_fails_is_checked_a_bounded_number_of_times() {
    // Each check reads again every piece the last one did not verify. The
    // timer ran hourly with no end, so a disk that stayed broken was read
    // for ever.
    let disk = FailingDisk::new();
    disk.file_error();
    for _ in 0..10_000 {
        if disk.pass(HOUR) {
            disk.file_error();
        }
    }
    assert_eq!(disk.checks(), MAX_CHECKS);
    let st = disk.state.get(&disk.h.infohash).unwrap();
    assert!(st.retry.is_none(), "nothing is left scheduled");
    assert!(st.disk_errors.gave_up, "the operator was told");

    // Another error, from an operator's own recheck say, arms nothing.
    disk.file_error();
    assert!(!disk.pass(HOUR * 24 * 30));
    assert_eq!(disk.checks(), MAX_CHECKS);
}

#[test]
fn a_torrent_given_up_on_is_reported_in_disk_error_until_a_recheck() {
    // The failed check leaves it paused, and `paused` names nothing for the
    // operator to do.
    let disk = FailingDisk::new();
    disk.file_error();
    disk.paused(true);
    for _ in 0..MAX_CHECKS {
        assert_eq!(
            disk.state().reported_phase(),
            TorrentPhase::Paused,
            "the retry is still working on it",
        );
        assert!(disk.pass(HOUR * 24));
        disk.file_error();
        disk.paused(true);
    }
    let st = disk.state();
    assert_eq!(st.reported_phase(), TorrentPhase::DiskError);
    assert_eq!(st.phase, TorrentPhase::Paused, "libtorrent does hold it so");

    // The `torrent_error` libtorrent posts with each `file_error`.
    disk.state
        .update(&disk.h.infohash, |s| s.phase = TorrentPhase::Errored);
    assert_eq!(disk.state().reported_phase(), TorrentPhase::DiskError);

    // A recheck clears the error, and waits for the resume.
    disk.paused(false);
    assert_eq!(disk.state().reported_phase(), TorrentPhase::Paused);

    // The check passed. An error of another kind is not the one given up on.
    disk.clock.advance(HOUR);
    disk.check_passes();
    assert_eq!(disk.state().reported_phase(), TorrentPhase::Seeding);
    disk.paused(true);
    assert_eq!(disk.state().reported_phase(), TorrentPhase::Paused);
}

/// The last `disk_error_retry_given_up` recorded for `profile`.
fn given_up_gauge(metrics: &RecordingSink, profile: &str) -> Option<f64> {
    metrics.calls().into_iter().rev().find_map(|c| match c {
        MetricCall::SetGauge {
            name,
            value,
            labels,
        } if name == "disk_error_retry_given_up"
            && labels == [("profile_id".to_string(), profile.to_string())] =>
        {
            Some(value)
        }
        _ => None,
    })
}

#[test]
fn a_torrent_given_up_on_is_counted_until_it_is_no_longer_down() {
    // Nothing but one log line said the retry was over, and the file-error
    // alert resolves while the torrent is still down.
    let disk = FailingDisk::new();
    let engine = |e: &Arc<MockEngine>| Arc::clone(e) as Arc<dyn TorrentEngine>;
    let source: Arc<dyn AlertSource> = Arc::new(ProfileSource::new(vec![
        (ProfileId::new("p"), engine(&disk.engine)),
        (ProfileId::new("q"), Arc::new(MockEngine::new())),
    ]));
    let given_up = || {
        let recording = Arc::new(RecordingSink::new());
        let metrics: Arc<dyn MetricsSink> = Arc::clone(&recording) as Arc<dyn MetricsSink>;
        publish_given_up_retries(&source, &disk.state, &metrics);
        assert_eq!(given_up_gauge(&recording, "q"), Some(0.0), "another's");
        given_up_gauge(&recording, "p").expect("published for every profile")
    };

    disk.file_error();
    disk.paused(true);
    for _ in 0..MAX_CHECKS {
        assert_eq!(given_up(), 0.0, "the retry is still working on it");
        assert!(disk.pass(HOUR * 24));
        disk.file_error();
        disk.paused(true);
    }
    assert_eq!(given_up(), 1.0);
    disk.clock.advance(HOUR * 24 * 30);
    assert_eq!(given_up(), 1.0, "for as long as it is down");

    // An operator's recheck that fails leaves it down, and one that passes
    // does not.
    let recheck = || {
        disk.state.update(&disk.h.infohash, |s| {
            s.phase = TorrentPhase::Checking;
            s.has_error = false;
        });
    };
    recheck();
    assert_eq!(given_up(), 0.0, "being checked");
    disk.file_error();
    disk.paused(true);
    assert_eq!(given_up(), 1.0, "the recheck failed");
    recheck();
    disk.clock.advance(HOUR);
    disk.check_passes();
    assert_eq!(given_up(), 0.0, "recovered");

    // One libtorrent keeps serving past failed peer reads is down as well,
    // and one removed is not.
    disk.file_error();
    disk.still_serving();
    assert_eq!(disk.state().phase, TorrentPhase::DiskError);
    assert_eq!(given_up(), 1.0);
    disk.state
        .remove(&disk.h.infohash, &ProfileId::new("p"), None);
    assert_eq!(given_up(), 0.0, "removed");
}

#[test]
fn the_loop_publishes_how_many_torrents_are_given_up_on() {
    let disk = FailingDisk::new();
    disk.state.update(&disk.h.infohash, |s| {
        s.phase = TorrentPhase::DiskError;
        s.disk_errors.gave_up = true;
    });
    let recording = Arc::new(RecordingSink::new());
    let handle = AlertLoopBuilder::new(
        Arc::new(single_profile_source(Arc::new(
            MockEngine::new().with_auto_save_resume(true),
        ))),
        Arc::clone(&disk.state),
        Arc::new(MemoryResumeStore::new()),
        Arc::new(MemoryTorrentStore::new()),
        Arc::clone(&recording) as Arc<dyn MetricsSink>,
        Arc::clone(&disk.clock) as Arc<dyn Clock>,
    )
    .spawn();
    assert!(
        wait_for(|| given_up_gauge(&recording, "p") == Some(1.0)),
        "the loop never published the count",
    );
    assert!(handle.signal_shutdown(ShutdownReason::Test));
    handle.join().expect("loop thread panicked");
}

/// The `checks` field of each `error` event dispatched on this thread.
#[derive(Default)]
struct GiveUps(std::sync::Mutex<Vec<u64>>);

impl tracing::field::Visit for &GiveUps {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "checks" {
            self.0.lock().unwrap().push(value);
        }
    }
    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
}

impl tracing::Subscriber for GiveUps {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() == tracing::Level::ERROR {
            let mut visitor = self;
            event.record(&mut visitor);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn giving_up_is_logged_as_an_error_once() {
    let disk = FailingDisk::new();
    let give_ups = Arc::new(GiveUps::default());
    let logged = || give_ups.0.lock().unwrap().clone();
    crate::testing::with_subscriber(Arc::clone(&give_ups), || {
        disk.file_error();
        for _ in 0..MAX_CHECKS {
            assert!(logged().is_empty(), "said with checks still to start");
            assert!(disk.pass(HOUR * 24));
            disk.file_error();
        }
        assert_eq!(logged(), [MAX_CHECKS as u64]);
        disk.file_error();
        assert_eq!(logged(), [MAX_CHECKS as u64], "said again");
    });
}

/// Unlike a resume, a re-check is not undone where the retry was disarmed as
/// it started: it reads the payload, so it is one of the retry's checks.
#[test]
fn a_recheck_whose_retry_was_disarmed_as_it_started_is_spent() {
    let disk = FailingDisk::new();
    let clock: Arc<dyn Clock> = Arc::clone(&disk.clock) as Arc<dyn Clock>;
    let profile = ProfileId::new("p");
    recheck_unpaused_disk_error(disk.engine.as_ref(), &disk.state, &clock, disk.h, &profile);
    let st = disk.state();
    assert_eq!((disk.checks(), st.disk_errors.checks), (1, 1));
    assert!(st.retry.is_none(), "a disarmed retry was re-armed");
}

#[test]
fn a_torrent_serving_past_failed_peer_reads_is_checked_a_bounded_number_of_times() {
    // The same for the error that pauses nothing, whose retry is a re-check:
    // a peer asks for the bad block again every hour, for over a year.
    let disk = FailingDisk::new();
    for _ in 0..10_000 {
        disk.file_error();
        disk.still_serving();
        if disk.pass(HOUR) {
            disk.file_error();
        }
    }
    assert_eq!(disk.checks(), MAX_CHECKS);
}

#[test]
fn a_disk_that_fails_again_after_every_passing_check_is_not_checked_without_end() {
    // A check that passes retires the timer, and the next error armed a
    // fresh one, at the first step: a disk that fails only under load was
    // re-read every minute.
    let disk = FailingDisk::new();
    for _ in 0..10_000 {
        if disk.state.get(&disk.h.infohash).unwrap().phase == TorrentPhase::Seeding {
            disk.file_error();
            disk.still_serving();
        }
        if disk.pass(HOUR) {
            disk.check_passes();
        }
    }
    assert_eq!(disk.checks(), MAX_CHECKS);
}

#[test]
fn a_torrent_sound_for_a_day_is_retried_afresh_and_one_merely_quiet_is_not() {
    let spend = |disk: &FailingDisk| {
        disk.file_error();
        for _ in 0..100 {
            if disk.pass(HOUR * 24) {
                disk.file_error();
            }
        }
        assert_eq!(disk.checks(), MAX_CHECKS);
    };

    // The storage was repaired and the operator's recheck passed.
    let disk = FailingDisk::new();
    spend(&disk);
    disk.clock.advance(HOUR);
    disk.check_passes();
    assert!(!disk.pass(HOUR * 24));
    disk.file_error();
    let retry = disk.state.get(&disk.h.infohash).unwrap().retry;
    assert_eq!(retry.expect("armed afresh").attempts, 1);
    assert!(disk.pass(crate::state::RetryState::INITIAL_DELAY));

    // No check has passed since: a month without an error proves nothing.
    let disk = FailingDisk::new();
    spend(&disk);
    disk.pass(HOUR * 24 * 30);
    disk.file_error();
    assert!(disk.state.get(&disk.h.infohash).unwrap().retry.is_none());

    // A check passed, and the disk failed again the same day.
    let disk = FailingDisk::new();
    spend(&disk);
    disk.clock.advance(HOUR);
    disk.check_passes();
    disk.pass(HOUR * 22);
    disk.file_error();
    assert!(disk.state.get(&disk.h.infohash).unwrap().retry.is_none());
}
