//! Lifting a pause a batch at a time: every bulk resume, a fence's lift, a
//! profile set online or a boot, goes through [`resume_paced`].

use std::collections::HashSet;
use std::sync::atomic;
use std::sync::Arc;
use std::time::Duration;

use torrentd_engine::EngineError;
use torrentd_engine::MetricsSink;
use torrentd_engine::ProfileId;
use torrentd_engine::StateMap;
use torrentd_engine::TorrentHandle;
use tracing::debug;
use tracing::error;
use tracing::info;
use tracing::warn;

use super::reported_running;
use super::running_now;
use crate::metrics_sink::PromSink;
use crate::pacing::Pacer;
use crate::pacing::REANNOUNCE_PACE;
use crate::profile_registry::Gated;
use crate::profile_registry::ProfileEntry;
use crate::profile_registry::ProfileRegistry;
use crate::profile_registry::ProfileStatus;
use crate::profile_registry::ResumeGate;

/// Which pause a [`spawn_lift`] is undoing, for its logs.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Lift {
    /// The kill-switch watch's fence, once the ruleset checks intact again.
    KillSwitch,
    /// Any fence, by the operator setting the profile online.
    SetOnline,
    /// The operator's offline, by setting the profile online or by
    /// online-all ([`OnlinePace`]).
    Offline,
    /// The boot's own, over what its scans loaded ([`pace_boot`]).
    Boot,
}

impl Lift {
    fn as_str(self) -> &'static str {
        match self {
            Self::KillSwitch => "kill_switch",
            Self::SetOnline => "set_online",
            Self::Offline => "offline",
            Self::Boot => "boot",
        }
    }
}

/// How the daemon paces a profile going online
/// ([`crate::profile_registry::OnlinePacing`]): the running torrents are read
/// from the state map, and resumed through [`spawn_lift`].
pub(crate) struct OnlinePace<'a> {
    pub(crate) profiles: &'a Arc<ProfileRegistry>,
    pub(crate) state: &'a StateMap,
    pub(crate) metrics: &'a Arc<PromSink>,
}

impl crate::profile_registry::OnlinePacing for OnlinePace<'_> {
    fn torrents(&self, id: &ProfileId) -> Vec<(TorrentHandle, bool)> {
        // The torrent's own paused flag: the session's pause does not set it.
        // The kill-switch fence reads what is running the same way.
        match self.profiles.resolve(id).active() {
            Some(entry) => running_now(entry, self.state),
            None => reported_running(id, self.state),
        }
    }

    fn start(&self, entry: &ProfileEntry, handles: Vec<TorrentHandle>) {
        info!(
            target: "torrentd::vpn_monitor",
            profile_id = %entry.id(),
            torrent_count = handles.len(),
            "profile set online; resuming its torrents a batch at a time",
        );
        spawn_lift(self.profiles, self.metrics, entry, handles, Lift::Offline);
    }
}

/// Start every profile the boot scans filled, its torrents a batch at a time
/// through [`spawn_lift`], so a boot's announces, UDP ones included, go out
/// [`REANNOUNCE_BATCH`](crate::pacing::REANNOUNCE_BATCH) a second in each
/// profile rather than all at once.
///
/// The sessions were paused before the scans
/// ([`ProfileRegistry::pause_for_boot`]), so nothing has announced yet. Each
/// torrent that is to run is recorded and paused
/// ([`ProfileRegistry::hold_loaded`]) before its session resumes, so the boot
/// returns at once and a daemon that stops before the last batch loads the
/// rest unpaused. `keep` says whether an earlier run's hold on a torrent this
/// boot did not load still stands. A profile held offline is left paused, and
/// what is held in it with it: setting it online paces it.
///
/// A profile fenced by now has its session resumed too, since the fence's
/// pause is on each torrent: its run stops at once, and the fence's lift
/// resumes them.
///
/// Must be called inside the runtime, on its blocking pool.
pub(crate) fn pace_boot(
    profiles: &Arc<ProfileRegistry>,
    metrics: &Arc<PromSink>,
    keep: impl Fn(&ProfileId, &torrentd_engine::InfoHash) -> bool,
) {
    for entry in profiles.iter() {
        let id = entry.id();
        if profiles.held_offline(id) {
            continue;
        }
        let paced = profiles.hold_loaded(entry, |ih| keep(id, ih));
        if let Err(err) = entry.engine.resume_session() {
            error!(
                target: "torrentd::vpn_monitor",
                profile_id = %id,
                error.cause = %err,
                "could not start the profile's session after the boot scans; it stays off the \
                 network until it is set offline and online again, or the daemon restarts",
            );
            continue;
        }
        if paced.is_empty() {
            continue;
        }
        info!(
            target: "torrentd::vpn_monitor",
            profile_id = %id,
            torrent_count = paced.len(),
            "boot scans done; starting the profile's torrents a batch at a time",
        );
        spawn_lift(profiles, metrics, entry, paced, Lift::Boot);
    }
}

/// Resume `handles`, the torrents a fence or a profile's offline paused in
/// `entry`, from a task on the runtime through [`resume_paced`]: a batch per
/// [`REANNOUNCE_PACE`], since each one resumed sends its trackers a `started`
/// announce. The profile is marked lifted, or its session resumed, by the
/// caller, before this. A fence's lift instead records its run first and
/// drives it through [`spawn_run`].
///
/// The run is recorded on the entry ([`ProfileEntry::begin_resume`]), so a
/// fence that lands before it ends stops it and takes back what it had not
/// reached, a newer lift replaces and stops it, setting the profile offline
/// stops it and holds what it had not reached, and a pause in the profile
/// halts it or leaves the paused torrent out ([`ProfileEntry::halt_resumes`],
/// [`ProfileEntry::exclude_from_resumes`]). What it resumed, or left out for
/// the operator's pause, is then released from what a paced set-online holds,
/// if the run is still the profile's ([`ProfileEntry::end_resume`]); what it
/// did not reach, or refused, stays held. One removed before its batch is
/// released with what it resumed. Must be called inside the runtime: every
/// caller runs on its blocking pool.
pub(crate) fn spawn_lift(
    profiles: &Arc<ProfileRegistry>,
    metrics: &Arc<PromSink>,
    entry: &ProfileEntry,
    handles: Vec<TorrentHandle>,
    lift: Lift,
) -> tokio::task::JoinHandle<Resumed> {
    let run = entry.begin_resume(handles);
    spawn_run(profiles, metrics, entry, run, lift)
}

/// Drive `run`, already recorded on `entry` by [`ProfileEntry::begin_resume`]
/// or [`ProfileEntry::begin_resume_with`], as [`spawn_lift`] does. A fence's
/// lift records its run before it marks the profile active, so a profile that
/// reads active while its torrents still read paused always has the run that
/// will resume them ([`ProfileEntry::resume_pending`]).
pub(crate) fn spawn_run(
    profiles: &Arc<ProfileRegistry>,
    metrics: &Arc<PromSink>,
    entry: &ProfileEntry,
    run: Arc<crate::profile_registry::PacedResume>,
    lift: Lift,
) -> tokio::task::JoinHandle<Resumed> {
    let (profiles, metrics, id) = (profiles.clone(), metrics.clone(), entry.id().clone());
    // Transient, not supervised: a lift ends once its torrents are resumed,
    // and several can run at once. Every caller but a test drops the handle,
    // so a panic here would otherwise leave the profile's torrents paused
    // with nothing but the panic line to say so.
    crate::startup::spawn_transient(
        "fence_lift",
        "the lifted profile's torrents not yet resumed stay paused",
        async move {
            let mut failed = HashSet::new();
            let resumed = resume_paced(
                profiles.clone(),
                id.clone(),
                run.handles(),
                REANNOUNCE_PACE,
                {
                    let run = run.clone();
                    move || run.cancelled()
                },
                run.gate().clone(),
                metrics,
                |h, refusal| {
                    // Removed before its batch came: nothing is left paused,
                    // so nothing is left held.
                    if refusal.removed {
                        debug!(
                            target: "torrentd::vpn_monitor",
                            profile_id = %id,
                            lift = lift.as_str(),
                            infohash = %h.infohash,
                            "a torrent was removed before its paced resume reached it",
                        );
                        return;
                    }
                    failed.insert(h);
                    error!(
                        target: "torrentd::vpn_monitor",
                        profile_id = %id,
                        lift = lift.as_str(),
                        infohash = %h.infohash,
                        error.cause = %refusal.err,
                        "could not resume a torrent while lifting the profile's fence",
                    )
                },
            )
            .await;
            // The run goes in order, so what it reached is the front of its
            // list: resumed, left out for a pause, or refused. A refused one is
            // still paused by the pace, so it stays held.
            let reached: Vec<TorrentHandle> = run.handles()
                [..run.handles().len() - resumed.not_reached]
                .iter()
                .filter(|h| !failed.contains(*h))
                .copied()
                .collect();
            // Released only while the run is still the profile's: one a
            // set-offline, fence, pause or newer lift stopped leaves what is held
            // to whatever stopped it ([`ProfileEntry::end_resume`]).
            let release = {
                let (profiles, id, run) = (profiles.clone(), id.clone(), run.clone());
                crate::startup::tasks::spawn_blocking(move || {
                    if let Some(entry) = profiles.resolve(&id).active() {
                        entry.end_resume(&run, &reached);
                    }
                })
            };
            if let Err(e) = release.await {
                if e.is_panic() {
                    std::panic::resume_unwind(e.into_panic());
                }
            }
            info!(
                target: "torrentd::vpn_monitor",
                profile_id = %id,
                lift = lift.as_str(),
                torrent_count = resumed.resumed,
                failed_count = resumed.refused,
                not_reached = resumed.not_reached,
                excluded_count = resumed.excluded,
                halted = resumed.halted,
                "finished resuming the torrents of a lifted fence; any not reached were stopped \
                 by a fence, a newer lift or a pause of the profile that landed first",
            );
            resumed
        },
    )
}

/// What a [`resume_paced`] run reached.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Resumed {
    /// Torrents the session resumed.
    pub(crate) resumed: u64,
    /// Torrents the session refused to resume.
    pub(crate) refused: u64,
    /// Torrents left paused because the run stopped before them: the profile
    /// was fenced or paused, or the run was cancelled.
    pub(crate) not_reached: usize,
    /// Torrents left out because the operator paused each while the run ran.
    pub(crate) excluded: u64,
    /// Whether a pause of the whole profile stopped the run.
    pub(crate) halted: bool,
}

/// Why the session refused to resume a torrent.
pub(crate) struct Refusal {
    pub(crate) err: EngineError,
    /// Whether the session no longer holds the torrent, by its own list. The
    /// error alone does not say: the shim answers `TorrentNotFound` for any
    /// failed resume. `false` where the list could not be read.
    pub(crate) removed: bool,
}

/// How one batch of [`resume_paced`] ended.
pub(super) enum Batch {
    /// Resumed, each refusal with why, unless a pause stopped it partway.
    Done {
        resumed: u64,
        refused: Vec<(TorrentHandle, Refusal)>,
        excluded: u64,
        /// How many of the batch a pause of the profile left unreached.
        halted: Option<usize>,
    },
    /// Not started: the profile is fenced or gone, or the run was cancelled.
    Stopped,
    /// Fenced while the batch went out; what it resumed was paused again.
    Fenced,
}

/// Resume `handles` in `id`'s session a batch at a time, `pace` apart,
/// through the shared [`Pacer`], and count what the session resumed
/// and refused. Each refusal is also handed to `refused`.
///
/// Every bulk resume goes through this. Each torrent resumed announces
/// `started` to its trackers, and one resumed with the rest of a profile at
/// once hands the trackers a flood from one address and the session's alert
/// queue more tracker alerts than it holds. Each batch runs on the blocking
/// pool, since every call takes the session's lock; between batches the run
/// holds no thread.
///
/// The run stops before a batch once the profile is fenced (`vpn_down`) or
/// `cancelled` says so, and what it has not reached stays paused. `cancelled`
/// is read again on the blocking pool once the batch has read the profile
/// unfenced: a lift that replaces this run cancels it before it marks the
/// profile active, so a batch that reads the profile active only because of
/// that lift sees the cancel and leaves its torrents to the lift's own run,
/// rather than resuming them a second time. A fence can
/// also land while a batch is going out, its walk pausing some of the batch
/// before this resumes them. So after each batch the profile's mark is read
/// again: the fence marks before it walks, so either this read sees the mark
/// and pauses the batch again, or the mark, and the walk after it, came after
/// every resume in the batch.
///
/// A pause in the profile while the run goes on is kept to through `gate`
/// ([`ResumeGate`]): a pause of the whole profile stops the run, its
/// remainder counted as not reached, and a torrent paused on its own is left
/// out.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resume_paced(
    profiles: Arc<ProfileRegistry>,
    id: ProfileId,
    handles: &[TorrentHandle],
    pace: Duration,
    cancelled: impl Fn() -> bool + Clone + Send + 'static,
    gate: Arc<ResumeGate>,
    metrics: Arc<PromSink>,
    mut refused: impl FnMut(TorrentHandle, Refusal),
) -> Resumed {
    let mut out = Resumed::default();
    let mut pacer = Pacer::new(handles.len(), pace);
    while let Some(range) = pacer.next_batch().await {
        let left = handles.len() - range.start;
        let end = range.end;
        if gate.halted() {
            out.not_reached = left;
            out.halted = true;
            break;
        }
        if cancelled() {
            out.not_reached = left;
            break;
        }
        let batch = handles[range].to_vec();
        let ran = crate::startup::tasks::spawn_blocking({
            let (profiles, id, metrics, gate, cancelled) = (
                profiles.clone(),
                id.clone(),
                metrics.clone(),
                gate.clone(),
                cancelled.clone(),
            );
            move || resume_batch(&profiles, &id, batch, &gate, &cancelled, metrics.as_ref())
        })
        .await;
        match ran {
            Ok(Batch::Done {
                resumed,
                refused: failed,
                excluded,
                halted,
            }) => {
                out.resumed += resumed;
                out.refused += failed.len() as u64;
                out.excluded += excluded;
                for (h, refusal) in failed {
                    refused(h, refusal);
                }
                if let Some(in_batch) = halted {
                    out.not_reached = in_batch + (handles.len() - end);
                    out.halted = true;
                    break;
                }
            }
            Ok(Batch::Stopped | Batch::Fenced) => {
                out.not_reached = left;
                break;
            }
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            // Only a runtime shutting down cancels a blocking task.
            Err(_) => {
                out.not_reached = left;
                break;
            }
        }
    }
    out
}

/// Run by [`resume_batch`], in the profile it names, with each torrent's
/// index in the batch before the torrent goes through the gate, outside the
/// gate's lock: so a test can land a pause between two resumes of one
/// batch, which the lock held across each resume otherwise leaves to a race.
#[cfg(test)]
pub(super) static BEFORE_GATED_RESUME: std::sync::Mutex<Option<(ProfileId, BeforeGatedResume)>> =
    std::sync::Mutex::new(None);

/// [`BEFORE_GATED_RESUME`]'s hook.
#[cfg(test)]
pub(super) type BeforeGatedResume = Box<dyn Fn(usize) + Send>;

/// Tell the torrents removed before their batch from those the session still
/// holds and refused. The session is listed at most once a batch, and only
/// where one of `refused` could be a removal.
fn refusals(
    entry: &ProfileEntry,
    refused: Vec<(TorrentHandle, EngineError)>,
) -> Vec<(TorrentHandle, Refusal)> {
    let not_found = |err: &EngineError| {
        matches!(
            err,
            EngineError::Safe(libtorrent_safe::Error::TorrentNotFound(_))
        )
    };
    let loaded: Option<HashSet<TorrentHandle>> = refused
        .iter()
        .any(|(_, err)| not_found(err))
        .then(|| entry.engine.torrents().ok())
        .flatten()
        .map(|all| all.into_iter().collect());
    refused
        .into_iter()
        .map(|(h, err)| {
            let removed = not_found(&err) && loaded.as_ref().is_some_and(|l| !l.contains(&h));
            (h, Refusal { err, removed })
        })
        .collect()
}

/// One batch of [`resume_paced`], on the blocking pool.
pub(super) fn resume_batch(
    profiles: &ProfileRegistry,
    id: &ProfileId,
    batch: Vec<TorrentHandle>,
    gate: &ResumeGate,
    cancelled: &dyn Fn() -> bool,
    metrics: &dyn MetricsSink,
) -> Batch {
    let Some(entry) = profiles.resolve(id).active() else {
        return Batch::Stopped;
    };
    if entry.health().status == ProfileStatus::VpnDown {
        return Batch::Stopped;
    }
    // Read after the mark: a lift cancels the run it replaces before it marks
    // the profile active, so a run whose check before this batch passed while
    // the profile was fenced, and which reads it active only now, sees that
    // cancel here. Its torrents are the lift's run's to resume.
    if cancelled() {
        return Batch::Stopped;
    }
    let mut resumed = Vec::with_capacity(batch.len());
    let mut refused = Vec::new();
    let mut excluded = 0u64;
    let mut halted = None;
    let total = batch.len();
    for (i, h) in batch.into_iter().enumerate() {
        #[cfg(test)]
        if let Some((hooked, hook)) = &*BEFORE_GATED_RESUME
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            if hooked == id {
                hook(i);
            }
        }
        // Noted running before the resume, so a kill-switch fence landing
        // after it, before a state update reports it, resumes it on its
        // lift; put back if the session refuses it.
        let resume = || {
            let before = entry.note_running(h, true);
            entry
                .engine
                .resume_torrent(h)
                .inspect_err(|_| entry.restore_noted(h, before))
        };
        match gate.resume(h, resume) {
            Ok(Ok(())) => resumed.push(h),
            Ok(Err(err)) => refused.push((h, err)),
            Err(Gated::Excluded) => excluded += 1,
            Err(Gated::Halted) => {
                halted = Some(total - i);
                break;
            }
        }
    }
    // Pairs with the fence's, between its mark and its walk.
    atomic::fence(atomic::Ordering::SeqCst);
    if entry.health().status != ProfileStatus::VpnDown {
        return Batch::Done {
            resumed: resumed.len() as u64,
            refused: refusals(entry, refused),
            excluded,
            halted,
        };
    }
    let labels = [("profile_id", id.as_str())];
    for h in resumed {
        // Paused again, so its note no longer holds; the fence that landed
        // owns what its lift resumes.
        entry.restore_noted(h, None);
        if let Err(err) = entry.engine.pause_torrent(h) {
            error!(
                target: "torrentd::vpn_monitor",
                profile_id = %id,
                infohash = %h.infohash,
                error.cause = %err,
                "could not pause again a torrent resumed as the profile was fenced",
            );
            metrics.inc_counter("profile_fence_pause_errors_total", &labels);
        }
    }
    warn!(
        target: "torrentd::vpn_monitor",
        profile_id = %id,
        "profile fenced while its torrents were being resumed; paused the last batch again \
         and stopped",
    );
    Batch::Fenced
}

#[cfg(test)]
mod tests {
    use libtorrent_safe::alert::TorrentStatusView;
    use torrentd_engine::InfoHash;
    use torrentd_engine::MemoryResumeStore;
    use torrentd_engine::MockEngine;
    use torrentd_engine::RecordedCall;
    use torrentd_engine::TorrentEngine;
    use torrentd_engine::TorrentFlags;
    use torrentd_engine::TorrentPhase;

    use super::*;
    use crate::pacing::REANNOUNCE_BATCH;
    use crate::profile_registry::test_host_entry;
    use crate::profile_state::DesiredState;
    use crate::profile_state::DesiredStates;
    use crate::profile_state::PacedHolds;
    use crate::profile_state::PACED_HOLDS_FILE;
    use crate::profile_state::PROFILE_STATE_FILE;

    fn ih(n: usize) -> InfoHash {
        let mut bytes = [0; 20];
        bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
        InfoHash(bytes)
    }

    /// What the boot scans leave: a profile `p` whose paused session holds
    /// `n` torrents, the first of them paused by the operator, with the record
    /// of holds and the resume saves the daemon wires up.
    struct Booted {
        dir: tempfile::TempDir,
        profiles: Arc<ProfileRegistry>,
        engine: Arc<MockEngine>,
        state: Arc<StateMap>,
        metrics: Arc<PromSink>,
        handles: Vec<TorrentHandle>,
    }

    impl Booted {
        /// `held` is what the record says an earlier run held.
        fn new(n: usize, offline: bool, held: &[InfoHash]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let id = ProfileId::new("p");
            let engine = Arc::new(MockEngine::new());
            let mut entry = test_host_entry("p");
            entry.engine = engine.clone();
            let (states, _) = DesiredStates::load(dir.path().join(PROFILE_STATE_FILE));
            if offline {
                states
                    .change(|r| r.set(&id, DesiredState::Offline), |_| ())
                    .unwrap();
            }
            let (holds, _) = PacedHolds::load(dir.path().join(PACED_HOLDS_FILE));
            holds.hold(&id, held.iter().copied()).unwrap();
            let state = Arc::new(StateMap::new());
            let profiles = Arc::new(
                ProfileRegistry::new(vec![entry])
                    .with_states(states)
                    .with_holds(holds)
                    .with_saves(state.clone(), Arc::new(MemoryResumeStore::new())),
            );
            profiles.pause_for_boot();
            let handles: Vec<TorrentHandle> = (0..n)
                .map(|i| {
                    let h = engine.register_handle(ih(i));
                    let paused = i == 0;
                    engine.set_torrent_status(TorrentStatusView {
                        handle: h,
                        state: 5,
                        flags: if paused {
                            TorrentFlags::PAUSED.bits()
                        } else {
                            0
                        },
                        total_uploaded: 0,
                        total_payload_uploaded: 0,
                        upload_rate: 0,
                        download_rate: 0,
                        num_peers: 0,
                        num_seeds: 0,
                        num_connections: 0,
                        progress: 1.0,
                        has_metadata: true,
                        needs_save_resume: false,
                        is_finished: true,
                        is_seeding: true,
                        has_error: false,
                    });
                    // As the scans leave it: running, whatever its flag says.
                    state.track_added(h, &id, true, std::time::Instant::now());
                    h
                })
                .collect();
            Self {
                dir,
                profiles,
                engine,
                state,
                metrics: Arc::new(PromSink::new()),
                handles,
            }
        }

        fn pace(&self, keep: impl Fn(&InfoHash) -> bool) {
            pace_boot(&self.profiles, &self.metrics, |_, ih| keep(ih));
        }

        fn of(&self, call: fn(&RecordedCall) -> Option<TorrentHandle>) -> HashSet<TorrentHandle> {
            self.engine.calls().iter().filter_map(call).collect()
        }

        fn resumed(&self) -> HashSet<TorrentHandle> {
            self.of(|c| match c {
                RecordedCall::ResumeTorrent(h) => Some(*h),
                _ => None,
            })
        }

        /// What a boot after a crash now would load unpaused.
        fn recorded(&self) -> HashSet<InfoHash> {
            PacedHolds::load(self.dir.path().join(PACED_HOLDS_FILE))
                .0
                .held(&ProfileId::new("p"))
        }

        /// Answer every save the daemon has asked for, as the alert loop does.
        fn save(&self) {
            for (ih, _) in self.state.dispatch_resume_saves(usize::MAX) {
                self.state.note_resume_settled(&ih);
            }
        }
    }

    /// A boot starts a batch of what it loaded per pace, in a session that
    /// ran nothing before, leaves the operator's pause alone, and lets a
    /// torrent out of the record only once its resume data is saved.
    #[tokio::test(start_paused = true)]
    async fn a_boot_starts_a_batch_per_pace_and_records_what_it_holds() {
        let n = 2 * REANNOUNCE_BATCH + 1;
        let b = Booted::new(n, false, &[]);
        assert!(b.engine.session_paused().unwrap(), "paused for the scans");
        b.pace(|_| false);
        assert!(!b.engine.session_paused().unwrap());
        let running: HashSet<TorrentHandle> = b.handles[1..].iter().copied().collect();
        let names: HashSet<InfoHash> = running.iter().map(|h| h.infohash).collect();
        assert_eq!(
            b.of(|c| match c {
                RecordedCall::PauseTorrent(h) => Some(*h),
                _ => None,
            }),
            running,
        );
        assert_eq!(b.recorded(), names, "each pause is recorded");
        let calls = b.engine.calls();
        let last_pause = calls
            .iter()
            .rposition(|c| matches!(c, RecordedCall::PauseTorrent(_)));
        let session = calls
            .iter()
            .position(|c| matches!(c, RecordedCall::ResumeSession));
        assert!(last_pause < session, "paused before the session runs");

        tokio::time::sleep(REANNOUNCE_PACE / 2).await;
        assert_eq!(b.resumed().len(), REANNOUNCE_BATCH, "the first batch");
        tokio::time::sleep(REANNOUNCE_PACE).await;
        assert_eq!(b.resumed(), running, "the rest, a pace later");

        // Running, but its saved resume data may be the pause: a crash now
        // still needs the record.
        tokio::time::sleep(3 * REANNOUNCE_PACE).await;
        assert_eq!(b.recorded(), names);
        let id = ProfileId::new("p");
        assert!(
            !b.profiles.holds().holds(&id, &ih(1)),
            "though it holds none back from a re-hash"
        );
        b.save();
        tokio::time::sleep(2 * REANNOUNCE_PACE).await;
        assert!(b.recorded().is_empty(), "{:?}", b.recorded());
    }

    /// A torrent whose resume file could not be written stays in the record,
    /// so the next boot still loads it unpaused.
    #[tokio::test(start_paused = true)]
    async fn a_hold_whose_save_failed_is_kept() {
        let b = Booted::new(3, false, &[]);
        b.pace(|_| false);
        tokio::time::sleep(REANNOUNCE_PACE / 2).await;
        b.save();
        b.state.note_resume_write_failed(&ih(1));
        tokio::time::sleep(2 * REANNOUNCE_PACE).await;
        assert_eq!(b.recorded(), HashSet::from([ih(1)]));

        // A later sweep's save of it reached the disk.
        b.state.update(&ih(1), |st| st.resume_write_failed = false);
        tokio::time::sleep(2 * REANNOUNCE_PACE).await;
        assert!(b.recorded().is_empty(), "{:?}", b.recorded());
    }

    fn not_found(h: TorrentHandle) -> EngineError {
        EngineError::Safe(libtorrent_safe::Error::TorrentNotFound(h.infohash))
    }

    /// A torrent removed before its batch is released: nothing is left paused.
    /// One the session still holds is not, whatever its error says, since the
    /// real session answers every failed resume with `TorrentNotFound`.
    #[tokio::test(start_paused = true)]
    async fn only_a_torrent_the_session_no_longer_holds_is_released_unresumed() {
        for removed in [true, false] {
            let b = Booted::new(2, false, &[]);
            b.pace(|_| false);
            if removed {
                b.engine.remove_torrent(b.handles[1], false).unwrap();
            }
            b.engine
                .inject_error("resume_torrent", not_found(b.handles[1]));
            tokio::time::sleep(REANNOUNCE_PACE / 2).await;
            assert_eq!(b.resumed(), HashSet::from([b.handles[1]]), "asked once");
            b.save();
            tokio::time::sleep(2 * REANNOUNCE_PACE).await;
            let held = b.profiles.holds().holds(&ProfileId::new("p"), &ih(1));
            assert_eq!(held, !removed, "removed: {removed}");
            assert_eq!(b.recorded().contains(&ih(1)), !removed);
        }
    }

    /// Where the session cannot be listed either, the refused torrent may
    /// still be paused, so it stays held.
    #[tokio::test(start_paused = true)]
    async fn a_refused_torrent_stays_held_where_the_session_cannot_be_listed() {
        let b = Booted::new(2, false, &[]);
        b.pace(|_| false);
        b.engine
            .inject_error("resume_torrent", not_found(b.handles[1]));
        b.engine.inject_error("torrents", EngineError::Shutdown);
        tokio::time::sleep(REANNOUNCE_PACE / 2).await;
        b.save();
        tokio::time::sleep(2 * REANNOUNCE_PACE).await;
        assert_eq!(b.recorded(), HashSet::from([ih(1)]));
    }

    /// A torrent whose paced resume was refused, then resumed by hand, leaves
    /// the record once that resume's own save is on disk, with no later run
    /// to release it.
    #[tokio::test(start_paused = true)]
    async fn a_hand_resume_releases_its_hold_once_saved() {
        let b = Booted::new(2, false, &[]);
        b.engine
            .inject_error("resume_torrent", EngineError::Shutdown);
        b.pace(|_| false);
        tokio::time::sleep(3 * REANNOUNCE_PACE).await;
        assert_eq!(b.recorded(), HashSet::from([ih(1)]), "refused");

        let h = b.handles[1];
        let entry = b.profiles.iter().next().unwrap();
        entry
            .resume_by_hand(h, || b.engine.resume_torrent(h), |()| true)
            .unwrap();
        tokio::time::sleep(2 * REANNOUNCE_PACE).await;
        assert_eq!(b.recorded(), HashSet::from([ih(1)]), "not saved yet");
        b.save();
        tokio::time::sleep(2 * REANNOUNCE_PACE).await;
        assert!(b.recorded().is_empty(), "{:?}", b.recorded());
    }

    /// A session that will not start after the scans stays off the network
    /// with its torrents held, and setting the profile online paces them.
    #[tokio::test(start_paused = true)]
    async fn a_session_that_will_not_start_keeps_its_holds_for_a_set_online() {
        let b = Booted::new(REANNOUNCE_BATCH + 3, false, &[]);
        let running: HashSet<TorrentHandle> = b.handles[1..].iter().copied().collect();
        let names: HashSet<InfoHash> = running.iter().map(|h| h.infohash).collect();
        b.engine
            .inject_error("resume_session", EngineError::Shutdown);
        b.pace(|_| false);
        tokio::time::sleep(3 * REANNOUNCE_PACE).await;
        assert!(b.engine.session_paused().unwrap());
        assert!(b.resumed().is_empty(), "{:?}", b.resumed());
        assert_eq!(b.recorded(), names);

        // The next state update: the boot's pauses, and the operator's.
        for h in &b.handles {
            b.state
                .update(&h.infohash, |st| st.phase = TorrentPhase::Paused);
        }
        let id = ProfileId::new("p");
        b.profiles
            .change_states(
                |r| r.set(&id, DesiredState::Online),
                b.metrics.as_ref(),
                &OnlinePace {
                    profiles: &b.profiles,
                    state: &b.state,
                    metrics: &b.metrics,
                },
            )
            .unwrap();
        assert!(!b.engine.session_paused().unwrap());
        tokio::time::sleep(REANNOUNCE_PACE / 2).await;
        assert_eq!(b.resumed().len(), REANNOUNCE_BATCH, "the first batch");
        tokio::time::sleep(REANNOUNCE_PACE).await;
        assert_eq!(b.resumed(), running, "all but the operator's");
    }

    /// A session that will not pause for the scans runs through them, and what
    /// they loaded is still recorded, paused and paced.
    #[tokio::test(start_paused = true)]
    async fn a_session_that_will_not_pause_for_the_scans_is_still_paced() {
        let b = Booted::new(REANNOUNCE_BATCH + 3, false, &[]);
        b.engine.resume_session().unwrap();
        b.engine
            .inject_error("pause_session", EngineError::Shutdown);
        b.profiles.pause_for_boot();
        assert!(!b.engine.session_paused().unwrap());

        b.pace(|_| false);
        let running: HashSet<TorrentHandle> = b.handles[1..].iter().copied().collect();
        assert_eq!(
            b.recorded(),
            running.iter().map(|h| h.infohash).collect::<HashSet<_>>()
        );
        tokio::time::sleep(REANNOUNCE_PACE / 2).await;
        assert_eq!(b.resumed().len(), REANNOUNCE_BATCH, "the first batch");
        tokio::time::sleep(REANNOUNCE_PACE).await;
        assert_eq!(b.resumed(), running);
    }

    /// The operator's pause of a torrent, before its batch, takes it out of
    /// both the run and the record.
    #[tokio::test(start_paused = true)]
    async fn a_pause_during_the_boots_pace_is_kept() {
        let b = Booted::new(REANNOUNCE_BATCH + 3, false, &[]);
        b.pace(|_| false);
        tokio::time::sleep(REANNOUNCE_PACE / 2).await;
        let waiting = *b.handles[1..]
            .iter()
            .find(|h| !b.resumed().contains(h))
            .unwrap();
        let entry = b.profiles.iter().next().unwrap();
        entry.prepare_pause(waiting);
        assert!(!b.recorded().contains(&waiting.infohash));
        tokio::time::sleep(2 * REANNOUNCE_PACE).await;
        assert!(!b.resumed().contains(&waiting));
        assert_eq!(b.resumed().len(), REANNOUNCE_BATCH + 1);
    }

    /// A hold an earlier run left on a torrent this boot did not load stands
    /// only where the caller says it does; a profile held offline is not
    /// started, and what it holds stays held.
    #[tokio::test(start_paused = true)]
    async fn an_earlier_runs_holds_are_kept_as_asked_and_offline_is_left_alone() {
        let b = Booted::new(2, false, &[ih(1), ih(8), ih(9)]);
        b.pace(|h| *h == ih(8));
        assert_eq!(b.recorded(), HashSet::from([ih(1), ih(8)]));

        let b = Booted::new(2, true, &[ih(1)]);
        b.pace(|_| false);
        tokio::time::sleep(2 * REANNOUNCE_PACE).await;
        assert!(b.engine.calls().is_empty(), "{:?}", b.engine.calls());
        assert_eq!(b.recorded(), HashSet::from([ih(1)]));
    }

    /// Where the session cannot be listed or the record not written, the
    /// boot pauses nothing it could not later tell from the operator's, and
    /// the profile starts all the same.
    #[tokio::test(start_paused = true)]
    async fn a_boot_that_cannot_record_its_pauses_makes_none() {
        for unlisted in [true, false] {
            let b = Booted::new(3, false, &[]);
            if unlisted {
                b.engine
                    .inject_error("torrent_statuses", torrentd_engine::EngineError::Shutdown);
            } else {
                // A directory where the record goes: no write replaces it.
                std::fs::create_dir(b.dir.path().join(PACED_HOLDS_FILE)).unwrap();
            }
            b.pace(|_| false);
            assert!(!b.engine.session_paused().unwrap());
            assert!(!b
                .engine
                .calls()
                .iter()
                .any(|c| matches!(c, RecordedCall::PauseTorrent(_))));
        }
    }

    /// A run a kill-switch lift began during the scans is taken over: what it
    /// had not reached reads as paused, and is started with the rest.
    #[tokio::test(start_paused = true)]
    async fn a_lift_still_running_as_the_boot_starts_is_taken_over() {
        let b = Booted::new(2, false, &[]);
        let entry = b.profiles.iter().next().unwrap();
        let lift = entry.begin_resume(vec![b.handles[0]]);
        b.pace(|_| false);
        assert!(lift.cancelled());
        assert_eq!(b.recorded(), HashSet::from([ih(0), ih(1)]));
        tokio::time::sleep(REANNOUNCE_PACE / 2).await;
        assert_eq!(b.resumed(), b.handles.iter().copied().collect());
    }
}
