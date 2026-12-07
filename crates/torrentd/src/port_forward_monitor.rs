//! NAT-PMP port-forward renewal monitor (multi-profile mode).
//!
//! ProtonVPN-style forwarded ports carry a ~60s lease that must be renewed
//! continuously and can change across renewals. Each natpmp profile gets its
//! own renewal task, which re-requests the mapping half the *granted* lease
//! after the last success ([`renew_after`]), or a while after a failure that
//! shrinks with what is left of the lease ([`retry_after`]). When the port changed it rebinds the live libtorrent session
//! (`apply_settings` → `reopen_listen_sockets`), waits for the alert loop to
//! relay the session's `listen_succeeded` for the new endpoint, and only then
//! records the port and reannounces every torrent in the profile — paced,
//! [`crate::pacing::REANNOUNCE_BATCH`] at a time — so
//! trackers learn the new port within seconds to minutes rather than at their next scheduled announce, and never
//! all at once. A `listen_failed` for it, or no outcome within
//! [`torrentd_engine::port_forward::LISTEN_CONFIRM_TIMEOUT`], is a `rebind`
//! failure and is retried like one. A new port another profile already holds
//! is not bound (profile Safety Rule 8). An unchanged port counts as held only
//! while the kernel shows the session listening on it; where it does not, the
//! sockets are reopened on it and confirmed the same way.
//!
//! The tasks are independent so one unresponsive gateway, which costs a
//! renewal the whole retransmit budget, cannot push another profile's
//! renewal past its lease. The first renewal runs as soon as the monitor
//! starts, which `boot` arranges to be as soon as every profile is built —
//! before the resume and torrent scans, not after them.
//!
//! **Failure policy:** if the tunnel is still up but a renewal fails, we `warn`
//! and record metrics but **keep seeding** — a lost mapping only blocks *new
//! inbound* peers and is not a privacy leak. Real tunnel loss is handled
//! independently by [`crate::vpn_monitor`] (which pauses the profile); profiles
//! already marked `VpnDown` are skipped here.

mod lapse;

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use libtorrent_safe::TorrentHandle;
use tokio::sync::broadcast;
use tokio::sync::watch;
use tokio::task::JoinSet;
use torrentd_engine::port_forward::renew_after;
use torrentd_engine::port_forward::ListenEvents;
use torrentd_engine::port_forward::Reannounce;
use torrentd_engine::port_forward::RebindFailure;
use torrentd_engine::port_forward::RebindTarget;
use torrentd_engine::port_forward::LISTEN_CONFIRM_TIMEOUT;
use torrentd_engine::renew_and_rebind;
use torrentd_engine::MetricsSink;
use torrentd_engine::PortForwardMode;
use torrentd_engine::PortForwarder;
use torrentd_engine::PortMapRequest;
use torrentd_engine::ProfileId;
use torrentd_engine::RenewOutcome;
use torrentd_engine::ShutdownReason;
use torrentd_engine::StateMap;
use tracing::info;
use tracing::warn;
use tracing::Instrument as _;

use crate::metrics_sink::PromSink;
use crate::pacing::reannounce_batch;
use crate::pacing::Pacer;
use crate::pacing::REANNOUNCE_PACE;
use crate::profile_registry::ForwardedLease;
use crate::profile_registry::ProfileEntry;
use crate::profile_registry::ProfileRegistry;
use crate::profile_registry::ProfileStatus;
use crate::vpn::NatpmpForwarder;

/// NAT-PMP lease lifetime we request (seconds). Also used by startup for the
/// initial mapping so both paths agree.
pub const LEASE_SECS: u32 = 60;

/// How long after a successful renewal was asked for the next one is due, when
/// the gateway grants the [`LEASE_SECS`] asked for: [`renew_after`] of it, half
/// the lease, so that a renewal that fails still leaves room for retries before
/// it lapses. A gateway that grants a shorter lease gets half of *that*; a
/// longer one does not slow renewal past this.
#[cfg(test)]
const RENEW_INTERVAL: Duration = Duration::from_secs(LEASE_SECS as u64 / 2);

/// The longest a retry waits: of a failed renewal, or of a rebind that did not
/// take. Also what it waits with no lease left to lose, and with none known.
const RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// The shortest a retry waits.
const MIN_RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// The longest a renewal's exchange may take: the renewal client's whole
/// schedule, for TCP and then UDP.
const MAX_EXCHANGE: Duration = Duration::from_millis(7_500);

/// The shortest: RFC 6886 §3.1's first 250ms wait, for each protocol. A tunnel
/// round trip has to fit in it.
const MIN_EXCHANGE: Duration = Duration::from_millis(500);

/// How long the exchange of a renewal may take with `left` of the lease to go: a
/// quarter of it, so that an attempt that fails leaves time for another. With
/// nothing left there is nothing to save time for.
///
/// Together with [`retry_after`] each failed attempt costs some 34% of what was
/// left, so the attempts close up as the lease runs out rather than overrun it.
fn exchange_budget(left: Duration) -> Duration {
    if left.is_zero() {
        return MAX_EXCHANGE;
    }
    (left / 4).clamp(MIN_EXCHANGE, MAX_EXCHANGE)
}

/// How long after a failed attempt the next is due, with `left` of the lease to
/// go: an eighth of it.
fn retry_after(left: Duration) -> Duration {
    if left.is_zero() {
        return RETRY_INTERVAL;
    }
    (left / 8).clamp(MIN_RETRY_INTERVAL, RETRY_INTERVAL)
}

/// How much of `e`'s lease is left at `now`, to the first of its mappings yet
/// to lapse ([`ForwardedLease::left`]); zero when all have or none is known.
fn lease_left(e: &ProfileEntry, now: tokio::time::Instant) -> Duration {
    e.health()
        .forwarded_lease
        .map_or(Duration::ZERO, |l| l.left(now))
}

/// Record in `e`'s health the lease `outcome` was granted, in answer to a request
/// sent at `asked` or after. A failed renewal leaves the one it had.
///
/// Returns whether the mapping is still owed a retry: the gateway renewed TCP
/// and did not answer for UDP, and the UDP mapping an earlier renewal made is
/// about to lapse. UDP keeps the end it had, and TCP has its new one.
fn record_lease(e: &ProfileEntry, outcome: &RenewOutcome, asked: tokio::time::Instant) -> bool {
    let Some(granted) = outcome.lifetime_secs() else {
        return false;
    };
    let until = asked + Duration::from_secs(granted.into());
    let (udp, unanswered) = match *outcome {
        RenewOutcome::Unchanged {
            udp_mapped,
            udp_unanswered,
            ..
        }
        | RenewOutcome::Relistened {
            udp_mapped,
            udp_unanswered,
            ..
        } => (udp_mapped, udp_unanswered),
        RenewOutcome::Rebound { udp_mapped, .. } => (udp_mapped, false),
        // Nothing listens on the port it granted.
        _ => (false, false),
    };
    let mut owed = false;
    e.update_health(|h| {
        let lapsing = h
            .forwarded_lease
            .and_then(|l| l.udp)
            .filter(|&end| unanswered && end > tokio::time::Instant::now());
        owed = lapsing.is_some();
        h.forwarded_lease = Some(ForwardedLease {
            tcp: until,
            udp: udp.then_some(until).or(lapsing),
        });
    });
    owed
}

/// Every metric this monitor emits per profile. Pre-registered at zero so
/// `rate()` and absence-based alerts resolve on a healthy daemon.
const COUNTERS: &[&str] = &[
    "profile_port_forward_renewals_total",
    // Equal to `profile_port_forward_failures_total{stage="rebind"}`; kept so
    // a query written against it keeps meaning what it meant.
    "profile_port_forward_rebind_failures_total",
    "profile_forwarded_port_changes_total",
    "profile_vpn_gateway_reboots_total",
];

/// Every failed attempt, by the step that failed: `renew` when the gateway
/// did not answer or refused the lease (a provider-side problem), `rebind`
/// when it answered and the session could not be confirmed listening on the
/// port, a new one or one it had lost (a local problem).
const FAILURES: &str = "profile_port_forward_failures_total";

/// The `stage` values of [`FAILURES`], each seeded at zero. `port_taken` is a
/// renewal that moved onto a port another profile holds, which is not bound.
const FAILURE_STAGES: [&str; 3] = ["renew", "rebind", "port_taken"];

/// The ports every profile but `except` holds: each live one's forwarded
/// port, and the ports every one's configuration binds. What a NAT-PMP port
/// must not collide with (profile Safety Rule 8).
///
/// A fenced profile's forwarded port is not held. Its torrents are paused and
/// announce nothing, so a second profile on that port is correlatable with
/// nothing; nothing renews the fenced profile's mapping, so the gateway lets
/// it lapse and may hand the port to another profile; and the fence lifts only
/// with a restart, which negotiates afresh. Counting it kept a live profile
/// off a port nobody was announcing, retrying every `RETRY_INTERVAL` with
/// `port_forward_up` lowered, for as long as the daemon ran. The configured
/// ports stay held whatever the status: they are the config's, and unique by
/// validation.
pub(crate) fn ports_held_by_others<'a>(
    entries: impl IntoIterator<Item = &'a ProfileEntry>,
    except: &ProfileId,
) -> BTreeSet<u16> {
    let mut held = BTreeSet::new();
    for e in entries {
        if e.id() == except {
            continue;
        }
        held.extend(e.config.configured_listen_ports());
        let health = e.health();
        if health.status != ProfileStatus::Active {
            continue;
        }
        if let Some(p) = health.forwarded_port {
            held.insert(p);
        }
    }
    held
}

/// Whether a port is one every profile but `id` holds, read from `profiles`
/// each time it is asked rather than copied up front.
///
/// A renewal's NAT-PMP exchange can take up to [`MAX_EXCHANGE`].
/// A copy made before it missed a rebind another profile's renewal made in
/// that window, and both profiles then bound the port the two gateways had
/// handed out. Read when the gateway has answered, the window is the other
/// profile's rebind: its `apply_settings` and then the wait for the session to
/// confirm the new listen socket (up to [`LISTEN_CONFIRM_TIMEOUT`], 5s), since
/// its forwarded port is recorded only once that is confirmed. What still
/// gets through is reported on the next renewal ([`renew_and_rebind`] asks of
/// an unchanged port too).
fn held_by_others_now(
    profiles: Arc<ProfileRegistry>,
    id: ProfileId,
) -> impl Fn(u16) -> bool + Send + 'static {
    move |p| ports_held_by_others(profiles.iter(), &id).contains(&p)
}

/// Whether `id` is fenced (or gone), read from `profiles` each time it is
/// asked.
///
/// [`renew_once`] reads the profile's status once, before the NAT-PMP
/// exchange, and a renewal that then rebinds starts a reannounce that runs
/// for as long as the profile has batches. A fence that lands in either
/// window has to be seen in it: this is asked before the rebind and before
/// each reannounce batch.
fn fenced_now(profiles: Arc<ProfileRegistry>, id: ProfileId) -> impl Fn() -> bool + Send + 'static {
    move || {
        profiles
            .resolve(&id)
            .active()
            .is_none_or(|e| e.health().status != ProfileStatus::Active)
    }
}

/// `listen` is the stream the alert loop publishes listen outcomes into; a
/// rebind waits on it, and defers until the loop has cleared its boot
/// backlog.
pub async fn run(
    profiles: Arc<ProfileRegistry>,
    state: Arc<StateMap>,
    metrics: Arc<PromSink>,
    listen: Arc<ListenEvents>,
    shutdown: broadcast::Receiver<ShutdownReason>,
) {
    run_with(
        profiles,
        state,
        metrics,
        listen,
        shutdown,
        NatpmpForwarder::new(),
    )
    .await;
}

/// [`run`] against `forwarder`, which a test points at a loopback gateway.
async fn run_with(
    profiles: Arc<ProfileRegistry>,
    state: Arc<StateMap>,
    metrics: Arc<PromSink>,
    listen: Arc<ListenEvents>,
    mut shutdown: broadcast::Receiver<ShutdownReason>,
    forwarder: NatpmpForwarder,
) {
    let natpmp: Vec<ProfileId> = profiles
        .iter()
        .filter(|e| e.config.port_forward() == PortForwardMode::Natpmp)
        .map(|e| e.id().clone())
        .collect();
    // Nothing to do unless at least one profile uses natpmp.
    if natpmp.is_empty() {
        return;
    }

    // Seed gauges from the ports negotiated at startup, and pre-register the
    // counters at 0 so `rate()`/alerting queries resolve on a healthy daemon
    // (they are otherwise absent until the first event).
    for e in profiles.iter() {
        if e.config.port_forward() != PortForwardMode::Natpmp {
            continue;
        }
        let labels = [("profile_id", e.id().as_str())];
        lapse::seed_up(e, &*metrics);
        if let Some(p) = e.health().forwarded_port {
            metrics.set_gauge("profile_forwarded_port", p as f64, &labels);
        }
        for name in COUNTERS {
            metrics.add_counter(name, 0, &labels);
        }
        for stage in FAILURE_STAGES {
            metrics.add_counter(
                FAILURES,
                0,
                &[("profile_id", e.id().as_str()), ("stage", stage)],
            );
        }
    }

    // One task per profile. Shutdown is relayed through a watch channel
    // rather than by aborting them, so a renewal already on the wire
    // finishes before the mappings are released below — an abort left it
    // free to re-create a mapping just after the release deleted it.
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let mut renewing = HashMap::new();
    for id in natpmp {
        let task = tasks.spawn(renew_profile(
            profiles.clone(),
            state.clone(),
            metrics.clone() as Arc<dyn MetricsSink>,
            Arc::new(forwarder.clone()),
            listen.clone(),
            id.clone(),
            REANNOUNCE_PACE,
            stop_rx.clone(),
        ));
        renewing.insert(task.id(), id);
    }

    watch_renewals(&mut tasks, &renewing, &mut shutdown, &metrics).await;
    // ignore-result: no receiver left means no task left to stop.
    let _ = stop_tx.send(true);
    while let Some(joined) = tasks.join_next().await {
        if let Err(err) = joined {
            warn!(
                target: "torrentd::port_forward_monitor",
                task_panicked = err.is_panic(),
                error.cause = %err,
                "a port-forward renewal task did not finish cleanly",
            );
        }
    }
    // The releases are blocking UDP exchanges — up to two retransmits per
    // protocol per profile — and this runs on a runtime worker, during the
    // shutdown drain that every other task is also trying to finish.
    let released = crate::startup::tasks::spawn_blocking({
        let profiles = profiles.clone();
        move || release_mappings(&profiles, &forwarder)
    })
    .await;
    if let Err(err) = released {
        warn!(
            target: "torrentd::port_forward_monitor",
            task_panicked = err.is_panic(),
            error.cause = %err,
            "the NAT-PMP release task did not finish cleanly",
        );
    }
    info!(target: "torrentd::port_forward_monitor", "port-forward monitor shutting down");
}

/// Wait for shutdown, joining each of `tasks`, the profiles' renewals, as it
/// ends rather than only at shutdown: one that panicked has left its
/// profile's mapping to lapse, and the monitor's `task_up` stayed 1 while it
/// did. The other profiles' renewals keep running. With every renewal ended
/// only shutdown is left to wait for.
async fn watch_renewals(
    tasks: &mut JoinSet<()>,
    renewing: &HashMap<tokio::task::Id, ProfileId>,
    shutdown: &mut broadcast::Receiver<ShutdownReason>,
    metrics: &PromSink,
) {
    loop {
        tokio::select! {
            // A reason, a lag and a closed sender all mean shut down.
            _ = shutdown.recv() => break,
            Some(joined) = tasks.join_next_with_id() => {
                note_renewal_ended(joined, renewing, metrics);
            }
        }
    }
}

/// Note one profile's renewal ending before shutdown. One that returned did
/// so because its profile left the registry, and is logged at `info`. One
/// that panicked is logged at `error`, and drops the monitor's
/// `task_up{task="port_forward_monitor"}` to 0: its profile's mapping now
/// lapses unrenewed, which `TorrentdTaskDown` exists to say.
fn note_renewal_ended(
    joined: Result<(tokio::task::Id, ()), tokio::task::JoinError>,
    renewing: &HashMap<tokio::task::Id, ProfileId>,
    metrics: &PromSink,
) {
    let (task, err) = match joined {
        Ok((task, ())) => (task, None),
        Err(err) => (err.id(), Some(err)),
    };
    let profile_id = renewing.get(&task).map_or("", ProfileId::as_str);
    match err {
        None => info!(
            target: "torrentd::port_forward_monitor",
            profile_id,
            "a profile's port-forward renewal ended: the profile is gone",
        ),
        Some(err) => {
            tracing::error!(
                target: "torrentd::port_forward_monitor",
                profile_id,
                task_panicked = err.is_panic(),
                error.cause = %err,
                "a profile's port-forward renewal died; its mapping is no longer renewed",
            );
            metrics.set_gauge("task_up", 0.0, &[("task", "port_forward_monitor")]);
        }
    }
}

/// One profile's renewal loop: renew now, then again half the granted lease
/// after each success or [`retry_after`] each failure, until `stop`
/// fires. A port change's paced reannounce runs beside the loop, so it never
/// delays a renewal; a later port change replaces it, and `stop` ends it.
/// `pace` is the reannounce's pause between batches, [`REANNOUNCE_PACE`]
/// outside tests.
#[allow(clippy::too_many_arguments)]
async fn renew_profile(
    profiles: Arc<ProfileRegistry>,
    state: Arc<StateMap>,
    metrics: Arc<dyn MetricsSink>,
    forwarder: Arc<dyn PortForwarder>,
    listen: Arc<ListenEvents>,
    id: ProfileId,
    pace: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let mut delay = Duration::ZERO;
    let mut reannouncing: Option<tokio::task::JoinHandle<()>> = None;
    // The profile's renewal loop's own span, as long-lived as it is. Each
    // renewal is a root span linked to it rather than a child of it: a child
    // would make the daemon's whole uptime one trace that never ends.
    let monitor = tracing::info_span!(parent: None, "port_forward_monitor", profile_id = %id);
    while let Some(e) = profiles.resolve(&id).active() {
        tokio::select! {
            _ = lapse::watched(e, &*metrics, tokio::time::sleep(delay)) => {}
            _ = stop.changed() => break,
        }
        let renewal = tracing::info_span!(
            parent: None,
            "port_forward_monitor.renew",
            profile_id = %id,
            rebound = tracing::field::Empty,
            next_in_s = tracing::field::Empty,
        );
        renewal.follows_from(&monitor);
        let taken = held_by_others_now(profiles.clone(), id.clone());
        // Stopping counts as fenced. The alert loop closes the sockets of a
        // profile it finds on the wrong device and then stops the daemon; a
        // renewal on the wire meanwhile would find no listener and reopen
        // them, after the last check of their device.
        let fenced = {
            let (fenced, stop) = (fenced_now(profiles.clone(), id.clone()), stop.clone());
            move || *stop.borrow() || fenced()
        };
        let renewing = renew_once(e, &*metrics, &forwarder, &listen, taken, fenced);
        let next = lapse::watched(e, &*metrics, renewing)
            .instrument(renewal.clone())
            .await;
        renewal.record("rebound", next.rebound_at.is_some());
        renewal.record("next_in_s", next.delay.as_secs());
        delay = next.delay;
        if let Some(detected) = next.rebound_at {
            // The old port's reannounce has nothing left worth saying.
            if let Some(old) = reannouncing.take() {
                old.abort();
            }
            let handles = state.handles_for_profile(&id);
            // In the renewal's trace, which the port change it announces
            // came from.
            reannouncing = Some(crate::startup::tasks::spawn_in(
                renewal,
                reannounce_paced(
                    e.engine.clone(),
                    handles,
                    metrics.clone(),
                    id.clone(),
                    detected,
                    pace,
                    stop.clone(),
                    fenced_now(profiles.clone(), id.clone()),
                ),
            ));
        }
    }
    if let Some(r) = reannouncing {
        r.abort();
    }
}

/// When the next attempt is due, and whether this one rebound the session.
#[derive(Debug)]
struct Next {
    delay: Duration,
    /// Set when the session was rebound to a new port; when the gateway
    /// answered with it.
    rebound_at: Option<Instant>,
}

impl Next {
    /// The next attempt after one that failed with `left` of the lease to go.
    fn retry(left: Duration) -> Self {
        Self {
            delay: retry_after(left),
            rebound_at: None,
        }
    }
}

/// Reannounce `handles` [`crate::pacing::REANNOUNCE_BATCH`]
/// at a time, `pace` apart, through the shared [`Pacer`], then record how
/// long the whole reannounce took from `detected` and what the session
/// refused.
///
/// A rebind used to reannounce every torrent in the profile in one burst,
/// inside the blocking renewal; at tens of thousands of torrents that was a
/// flood at the trackers and a renewal held for as long as it took.
///
/// `fenced` is asked before each batch, the first included: a profile fenced
/// after the rebind, or between two batches, has its torrents paused, and
/// the batches left are dropped rather than handed to the session. Nothing
/// is recorded for a reannounce cut short that way.
#[allow(clippy::too_many_arguments)]
async fn reannounce_paced(
    engine: Arc<dyn torrentd_engine::TorrentEngine>,
    handles: Vec<TorrentHandle>,
    metrics: Arc<dyn MetricsSink>,
    id: ProfileId,
    detected: Instant,
    pace: Duration,
    mut stop: watch::Receiver<bool>,
    fenced: impl Fn() -> bool,
) {
    let mut dispatched = 0;
    let mut failed = 0;
    let mut pacer = Pacer::new(handles.len(), pace);
    loop {
        let batch = tokio::select! {
            batch = pacer.next_batch() => match batch {
                Some(batch) => batch,
                None => break,
            },
            _ = stop.changed() => return,
        };
        if fenced() {
            info!(
                target: "torrentd::port_forward_monitor",
                profile_id = %id,
                torrent_count = handles.len() - batch.start,
                "the profile was fenced during the reannounce after the port change; \
                 not reannouncing the rest",
            );
            return;
        }
        let (d, f) = reannounce_batch(&*engine, &handles[batch]);
        dispatched += d;
        failed += f;
    }
    record_reannounce(
        &*metrics,
        &id,
        Reannounce {
            dispatched,
            failed,
            elapsed: detected.elapsed(),
        },
    );
}

/// Record a finished reannounce.
fn record_reannounce(metrics: &dyn MetricsSink, id: &ProfileId, r: Reannounce) {
    let labels = [("profile_id", id.as_str())];
    metrics.observe_histogram(
        "profile_port_change_reannounce_seconds",
        r.elapsed.as_secs_f64(),
        &labels,
    );
    info!(
        target: "torrentd::port_forward_monitor",
        profile_id = %id,
        torrent_count = r.dispatched,
        elapsed_ms = r.elapsed.as_millis() as u64,
        "reannounced the profile's torrents after the port change",
    );
    if r.failed > 0 {
        warn!(
            target: "torrentd::port_forward_monitor",
            profile_id = %id,
            torrent_count = r.failed,
            "the session refused a reannounce after the port change; those torrents \
             advertise the new port at their next scheduled announce",
        );
    }
}

/// Renew `e`'s mapping once, record what happened, and say when the next
/// attempt is due. `taken` says whether another profile holds a port; it is
/// asked once the gateway has answered ([`held_by_others_now`]). `fenced`
/// says whether `e` has been fenced since its status was read below; it is
/// asked once the gateway has answered with a new port, before the session
/// is rebound ([`fenced_now`]).
async fn renew_once(
    e: &ProfileEntry,
    metrics: &dyn MetricsSink,
    forwarder: &Arc<dyn PortForwarder>,
    listen: &Arc<ListenEvents>,
    taken: impl Fn(u16) -> bool + Send + 'static,
    fenced: impl Fn() -> bool + Send + 'static,
) -> Next {
    let profile_id = e.id().clone();
    let health = e.health();
    // Tunnel loss is vpn_monitor's job; don't renew a dead tunnel. Checked
    // again soon, so a tunnel that comes back is renewed promptly.
    if health.status == ProfileStatus::VpnDown {
        return Next::retry(Duration::ZERO);
    }
    let (Some(tunnel_ip), Some(previous_port)) = (health.tunnel_ip, health.forwarded_port) else {
        return Next::retry(Duration::ZERO);
    };
    // A profile with a tunnel address is a vpn profile, so this is there;
    // the rebind binds the new port on it.
    let Some(iface) = e.config.vpn_interface().map(str::to_owned) else {
        return Next::retry(Duration::ZERO);
    };
    let previous_epoch = health.forwarded_epoch;

    let gw_str = e.config.port_forward_gateway_or_default();
    let gateway: IpAddr = match gw_str.parse() {
        Ok(ip) => ip,
        Err(err) => {
            warn!(
                target: "torrentd::port_forward_monitor",
                profile_id = %profile_id, gateway = %gw_str, error.cause = %err,
                "invalid port_forward_gateway; skipping renewal",
            );
            return Next {
                delay: renew_after(LEASE_SECS, LEASE_SECS),
                rebound_at: None,
            };
        }
    };

    // The startup negotiation's request again: that is what renews it.
    let asked = tokio::time::Instant::now();
    let req = PortMapRequest {
        answer_within: Some(exchange_budget(lease_left(e, asked))),
        ..e.config.port_map_request(gateway, tunnel_ip, LEASE_SECS)
    };

    // The NAT-PMP exchange retransmits on an exponential schedule and can
    // take seven and a half seconds against an unresponsive gateway.
    // Held on a runtime worker, one wedged gateway stalls a thread for that
    // long on every attempt. The wait for a rebind's listen outcome blocks
    // too, for up to LISTEN_CONFIRM_TIMEOUT more.
    let outcome = {
        let forwarder = forwarder.clone();
        let engine = e.engine.clone();
        let listen = listen.clone();
        let id = profile_id.clone();
        crate::startup::tasks::spawn_blocking(move || {
            renew_and_rebind(
                &*forwarder,
                &*engine,
                &req,
                previous_port,
                previous_epoch,
                RebindTarget {
                    tunnel_ip,
                    iface: &iface,
                    profile: &id,
                    listen: &listen,
                    timeout: LISTEN_CONFIRM_TIMEOUT,
                    fenced: &fenced,
                },
                taken,
            )
        })
        .await
    };
    match outcome {
        Ok(o) => {
            let rebound_at = match &o {
                RenewOutcome::Rebound { detected, .. }
                | RenewOutcome::Relistened { detected, .. } => Some(*detected),
                _ => None,
            };
            let granted = o.lifetime_secs().unwrap_or(LEASE_SECS);
            let owed = record_lease(e, &o, asked);
            if record_outcome(e, metrics, o) && !owed {
                // Half the lease from when it was asked for, not from when the
                // rebind it led to was confirmed.
                let due = renew_after(granted, LEASE_SECS).saturating_sub(asked.elapsed());
                Next {
                    delay: due.max(MIN_RETRY_INTERVAL),
                    rebound_at,
                }
            } else {
                Next {
                    rebound_at,
                    ..Next::retry(lease_left(e, tokio::time::Instant::now()))
                }
            }
        }
        Err(err) => {
            warn!(
                target: "torrentd::port_forward_monitor",
                profile_id = %profile_id,
                error.cause = %err,
                "port-forward renewal task failed; keeping the current mapping",
            );
            Next::retry(lease_left(e, tokio::time::Instant::now()))
        }
    }
}

/// Renew `e`'s mapping once with `forwarder`, synchronously, and record the
/// outcome. For `boot`, which refreshes the leases of profiles already built
/// before it spends up to a tunnel bring-up and a negotiation on the next
/// one; no torrent is loaded yet, so there is nothing to reannounce.
///
/// The alert loop has not started at this point, so a rebind could never be
/// confirmed: a port change found here leaves the session alone and is
/// deferred to the monitor, which retries it every few seconds and confirms
/// it once the loop has cleared its boot backlog.
///
/// Returns whether the mapping is current. A profile with nothing to renew
/// (no tunnel address or no forwarded port) is left alone and reported
/// current. `taken` is every port another profile holds or is configured
/// with; a new port among them is not bound.
pub(crate) fn refresh_during_boot(
    e: &ProfileEntry,
    forwarder: &dyn PortForwarder,
    metrics: &dyn MetricsSink,
    taken: &BTreeSet<u16>,
) -> bool {
    // Never attached: the alert loop is not running yet.
    refresh_with(e, forwarder, metrics, taken, &ListenEvents::new())
}

/// [`refresh_during_boot`], with the listen outcomes handed in.
fn refresh_with(
    e: &ProfileEntry,
    forwarder: &dyn PortForwarder,
    metrics: &dyn MetricsSink,
    taken: &BTreeSet<u16>,
    listen: &ListenEvents,
) -> bool {
    if e.config.port_forward() != PortForwardMode::Natpmp {
        return true;
    }
    let health = e.health();
    let (Some(tunnel_ip), Some(previous_port)) = (health.tunnel_ip, health.forwarded_port) else {
        return true;
    };
    let Ok(gateway) = e.config.port_forward_gateway_or_default().parse::<IpAddr>() else {
        return true;
    };
    let Some(iface) = e.config.vpn_interface() else {
        return true;
    };
    let asked = tokio::time::Instant::now();
    let req = PortMapRequest {
        answer_within: Some(exchange_budget(lease_left(e, asked))),
        ..e.config.port_map_request(gateway, tunnel_ip, LEASE_SECS)
    };
    let outcome = renew_and_rebind(
        forwarder,
        &*e.engine,
        &req,
        previous_port,
        health.forwarded_epoch,
        RebindTarget {
            tunnel_ip,
            iface,
            profile: e.id(),
            listen,
            timeout: LISTEN_CONFIRM_TIMEOUT,
            fenced: &|| e.health().status != ProfileStatus::Active,
        },
        |p| taken.contains(&p),
    );
    // Whatever is owed here is the monitor's to retry; it renews first thing.
    let _ = record_lease(e, &outcome, asked); // ignore-result: the monitor retries
    record_outcome(e, metrics, outcome)
}

/// Apply one renewal's outcome to `e`'s health and to the metrics, and log
/// it. Returns whether the mapping and the session now agree, which is what
/// decides whether the next attempt is a routine renewal or a prompt retry.
pub(crate) fn record_outcome(
    e: &ProfileEntry,
    metrics: &dyn MetricsSink,
    outcome: RenewOutcome,
) -> bool {
    let profile_id = e.id();
    let labels = [("profile_id", profile_id.as_str())];
    // Whatever became of the port, the gateway answered, so its epoch is
    // current and a reboot it shows is counted once, against this baseline.
    if let Some((epoch, rebooted)) = outcome.epoch() {
        e.update_health(|h| h.forwarded_epoch = Some(epoch));
        if rebooted {
            metrics.inc_counter("profile_vpn_gateway_reboots_total", &labels);
            info!(
                target: "torrentd::port_forward_monitor",
                profile_id = %profile_id, gateway_epoch = epoch.secs,
                "NAT-PMP gateway rebooted (its epoch fell behind); this renewal asked for the mapping \
                 again",
            );
        }
    }
    match outcome {
        RenewOutcome::Unchanged {
            port, udp_mapped, ..
        } => {
            metrics.inc_counter("profile_port_forward_renewals_total", &labels);
            metrics.set_gauge("profile_forwarded_port", port as f64, &labels);
            record_udp(metrics, &labels, udp_mapped);
            lapse::record_renewed(e, metrics);
            true
        }
        RenewOutcome::Relistened {
            port, udp_mapped, ..
        } => {
            metrics.inc_counter("profile_port_forward_renewals_total", &labels);
            metrics.set_gauge("profile_forwarded_port", port as f64, &labels);
            record_udp(metrics, &labels, udp_mapped);
            lapse::record_renewed(e, metrics);
            warn!(
                target: "torrentd::port_forward_monitor",
                profile_id = %profile_id, forwarded_port = port,
                "the session had lost its listen socket on the forwarded port; reopened it, \
                 reannouncing its torrents",
            );
            true
        }
        RenewOutcome::Rebound {
            previous,
            new,
            epoch,
            udp_mapped,
            rebooted,
            ..
        } => {
            metrics.inc_counter("profile_port_forward_renewals_total", &labels);
            metrics.inc_counter("profile_forwarded_port_changes_total", &labels);
            metrics.set_gauge("profile_forwarded_port", new as f64, &labels);
            record_udp(metrics, &labels, udp_mapped);
            e.update_health(|h| h.forwarded_port = Some(new));
            lapse::record_renewed(e, metrics);
            info!(
                target: "torrentd::port_forward_monitor",
                profile_id = %profile_id, previous_port = previous, forwarded_port = new,
                gateway_epoch = epoch.secs, gateway_rebooted = rebooted,
                "NAT-PMP port changed; rebound live session, reannouncing its torrents",
            );
            true
        }
        RenewOutcome::PortTaken { previous, new, .. } => {
            metrics.inc_counter(
                FAILURES,
                &[("profile_id", profile_id.as_str()), ("stage", "port_taken")],
            );
            metrics.set_gauge("profile_port_forward_up", 0.0, &labels);
            e.update_health(|h| {
                h.port_forward_ok = false;
            });
            if previous == new {
                warn!(
                    target: "torrentd::port_forward_monitor",
                    profile_id = %profile_id, forwarded_port = new,
                    "the forwarded port this profile is bound to is also another profile's; \
                     two profiles announcing one port are correlatable",
                );
            } else {
                warn!(
                    target: "torrentd::port_forward_monitor",
                    profile_id = %profile_id, previous_port = previous, new_port = new,
                    "NAT-PMP renewed onto a port another profile holds; not binding it, since \
                     two profiles announcing one port are correlatable. Still seeding on the \
                     old port",
                );
            }
            false
        }
        // Not a failure: the rebind was not tried, because nothing could
        // confirm it yet. Uncounted, so a port change during boot does not
        // raise the rebind alert; the gauge still says the session is not on
        // the forwarded port, and the retry comes within seconds and repeats
        // until the alert loop has cleared its boot backlog.
        RenewOutcome::RebindFailed {
            previous,
            new,
            reason: RebindFailure::Unobserved,
            ..
        } => {
            metrics.set_gauge("profile_port_forward_up", 0.0, &labels);
            e.update_health(|h| h.port_forward_ok = false);
            info!(
                target: "torrentd::port_forward_monitor",
                profile_id = %profile_id, previous_port = previous, new_port = new,
                "NAT-PMP renewed with a new port, or one the session does not listen on yet, \
                 before the alert loop cleared its boot backlog; the rebind waits until it can \
                 be confirmed",
            );
            false
        }
        // Not a failure either: the profile was fenced while the gateway
        // answered, and a fenced profile is neither rebound nor reannounced.
        // Uncounted, so a fence does not also raise the rebind alert. The
        // retry finds the profile fenced and renews nothing until the fence
        // lifts.
        RenewOutcome::RebindFailed {
            previous,
            new,
            reason: RebindFailure::Fenced,
            ..
        } => {
            metrics.set_gauge("profile_port_forward_up", 0.0, &labels);
            e.update_health(|h| h.port_forward_ok = false);
            info!(
                target: "torrentd::port_forward_monitor",
                profile_id = %profile_id, previous_port = previous, new_port = new,
                "NAT-PMP renewed with a new port, or one the session does not listen on, after \
                 the profile was fenced or the daemon began stopping; not rebinding the session \
                 or reannouncing",
            );
            false
        }
        RenewOutcome::RebindFailed {
            previous,
            new,
            reason,
            revert_skipped,
            ..
        } => {
            metrics.inc_counter(
                FAILURES,
                &[("profile_id", profile_id.as_str()), ("stage", "rebind")],
            );
            metrics.inc_counter("profile_port_forward_rebind_failures_total", &labels);
            metrics.set_gauge("profile_port_forward_up", 0.0, &labels);
            e.update_health(|h| h.port_forward_ok = false);
            if let RebindFailure::Unchecked(_) = reason {
                warn!(
                    target: "torrentd::port_forward_monitor",
                    profile_id = %profile_id, forwarded_port = new,
                    error.cause = %reason,
                    "NAT-PMP renewed the port but whether the session listens on it could not \
                     be read; its sockets were left as they are, and the next renewal asks again",
                );
            } else if previous == new {
                warn!(
                    target: "torrentd::port_forward_monitor",
                    profile_id = %profile_id, forwarded_port = new,
                    error.cause = %reason,
                    "NAT-PMP renewed the port but the session was not confirmed listening on \
                     it; it accepts no incoming connections until a retry reopens it",
                );
            } else if revert_skipped {
                warn!(
                    target: "torrentd::port_forward_monitor",
                    profile_id = %profile_id, previous_port = previous, new_port = new,
                    error.cause = %reason,
                    "NAT-PMP renewed with a new port but the session was not confirmed \
                     listening on it, and the daemon had already closed the profile's sockets \
                     and paused its session; the old port was not asked for again, not seeding",
                );
            } else {
                warn!(
                    target: "torrentd::port_forward_monitor",
                    profile_id = %profile_id, previous_port = previous, new_port = new,
                    error.cause = %reason,
                    "NAT-PMP renewed with a new port but the session was not confirmed \
                     listening on it; asked for the old port again, still seeding",
                );
            }
            false
        }
        RenewOutcome::RenewFailed(err) => {
            metrics.inc_counter(
                FAILURES,
                &[("profile_id", profile_id.as_str()), ("stage", "renew")],
            );
            metrics.set_gauge("profile_port_forward_up", 0.0, &labels);
            e.update_health(|h| h.port_forward_ok = false);
            warn!(
                target: "torrentd::port_forward_monitor",
                profile_id = %profile_id, error.cause = %err,
                "NAT-PMP renewal failed (tunnel still up); keeping current port, still seeding",
            );
            false
        }
    }
}

/// `1` while the UDP (uTP) mapping sits on the forwarded port, `0` while the
/// session is reachable over TCP only.
fn record_udp(metrics: &dyn MetricsSink, labels: &[(&str, &str)], udp_mapped: bool) {
    metrics.set_gauge(
        "profile_port_forward_udp_mapped",
        if udp_mapped { 1.0 } else { 0.0 },
        labels,
    );
}

/// Best-effort release of every live NAT-PMP mapping on graceful shutdown, so
/// the gateway isn't left holding a stale forward for the rest of the ~60s
/// lease. Skips profiles whose tunnel is already down (nothing reachable to tell).
fn release_mappings(profiles: &ProfileRegistry, forwarder: &NatpmpForwarder) {
    for e in profiles.iter() {
        if e.config.port_forward() != PortForwardMode::Natpmp {
            continue;
        }
        let health = e.health();
        if health.status == ProfileStatus::VpnDown {
            continue;
        }
        let Some(tunnel_ip) = health.tunnel_ip else {
            continue;
        };
        let gw_str = e.config.port_forward_gateway_or_default();
        let Ok(gateway) = gw_str.parse::<IpAddr>() else {
            continue;
        };
        let req = e.config.port_map_request(gateway, tunnel_ip, LEASE_SECS);
        match forwarder.unmap(&req) {
            Ok(()) => info!(
                target: "torrentd::port_forward_monitor",
                profile_id = %e.id(),
                "released NAT-PMP mapping on shutdown",
            ),
            Err(err) => warn!(
                target: "torrentd::port_forward_monitor",
                profile_id = %e.id(), error.cause = %err,
                "failed to release NAT-PMP mapping on shutdown (best-effort)",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use libtorrent_safe::InfoHash;
    use torrentd_engine::metrics::MetricCall;
    use torrentd_engine::GatewayEpoch;
    use torrentd_engine::MockEngine;
    use torrentd_engine::MockForwarder;
    use torrentd_engine::PortForwardError;
    use torrentd_engine::ProfileNetwork;
    use torrentd_engine::RecordingSink;
    use torrentd_engine::TorrentEngine;
    use torrentd_engine::TorrentState;

    use super::*;
    use crate::pacing::REANNOUNCE_BATCH;
    use crate::profile_registry::test_vpn_entry;

    const TUNNEL: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2));

    /// A natpmp profile listening on `port`, with the engine handed back so
    /// a test can read what was asked of it.
    pub(super) fn natpmp_entry(id: &str, port: u16) -> (ProfileEntry, Arc<MockEngine>) {
        let mut config = test_vpn_entry(id, ProfileStatus::Active).config;
        if let ProfileNetwork::Vpn {
            listen_port,
            port_forward,
            ..
        } = &mut config.network
        {
            *listen_port = None;
            *port_forward = PortForwardMode::Natpmp;
        }
        let engine = Arc::new(MockEngine::new());
        let entry = ProfileEntry::new(
            config,
            engine.clone() as Arc<dyn TorrentEngine>,
            Some(TUNNEL),
            Some(port),
            0,
        );
        (entry, engine)
    }

    fn forwarder(m: &MockForwarder) -> Arc<dyn PortForwarder> {
        Arc::new(m.clone())
    }

    /// No other profile holds any port.
    pub(super) fn free(_: u16) -> bool {
        false
    }

    /// The profile stays unfenced throughout.
    pub(super) fn unfenced() -> bool {
        false
    }

    /// A listen stream with a publisher attached, as the alert loop leaves it.
    pub(super) fn attached() -> Arc<ListenEvents> {
        listening(true)
    }

    /// [`attached`], of sessions that do or do not listen on what they were
    /// asked to: a [`MockEngine`] opens no socket the kernel could be asked of.
    fn listening(up: bool) -> Arc<ListenEvents> {
        let l = Arc::new(ListenEvents::with_probe(move |_, _| Ok(up)));
        l.attach();
        l
    }

    /// [`super::refresh_during_boot`], of a session that listens.
    fn refresh_during_boot(
        e: &ProfileEntry,
        forwarder: &dyn PortForwarder,
        metrics: &dyn MetricsSink,
        taken: &BTreeSet<u16>,
    ) -> bool {
        let listen = ListenEvents::with_probe(|_, _| Ok(true));
        refresh_with(e, forwarder, metrics, taken, &listen)
    }

    /// Stand in for the alert loop: once `engine` is asked to rebind, publish
    /// acct_a's listen outcome for `endpoint` (`failure` `None` for success).
    /// A failure is followed, once the rebind reverts, by the session's
    /// success on the previous port, 6881, which the revert waits for.
    fn answer_rebind(
        engine: &Arc<MockEngine>,
        listen: &Arc<ListenEvents>,
        endpoint: &'static str,
        failure: Option<&'static str>,
    ) -> std::thread::JoinHandle<()> {
        let (engine, listen) = (engine.clone(), listen.clone());
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let binds = || {
                engine
                    .calls()
                    .iter()
                    .filter(|c| matches!(c, torrentd_engine::RecordedCall::ApplySettings(_)))
                    .count()
            };
            while binds() == 0 {
                assert!(Instant::now() < deadline, "no rebind was attempted");
                std::thread::sleep(Duration::from_millis(1));
            }
            listen.publish(
                &ProfileId::new("acct_a"),
                endpoint,
                failure.map(str::to_string),
            );
            if failure.is_some() {
                while binds() < 2 {
                    assert!(Instant::now() < deadline, "no revert was attempted");
                    std::thread::sleep(Duration::from_millis(1));
                }
                listen.publish(&ProfileId::new("acct_a"), "10.2.0.2:6881", None);
            }
        })
    }

    fn failure_stages(sink: &RecordingSink) -> Vec<String> {
        sink.calls()
            .into_iter()
            .filter_map(|c| match c {
                MetricCall::IncCounter { name, labels } if name == FAILURES => labels
                    .into_iter()
                    .find(|(k, _)| k == "stage")
                    .map(|(_, v)| v),
                _ => None,
            })
            .collect()
    }

    fn gauge(sink: &RecordingSink, name: &str) -> Option<f64> {
        sink.calls().into_iter().rev().find_map(|c| match c {
            MetricCall::SetGauge { name: n, value, .. } if n == name => Some(value),
            _ => None,
        })
    }

    fn histograms(sink: &RecordingSink, name: &str) -> usize {
        sink.calls()
            .iter()
            .filter(|c| matches!(c, MetricCall::Histogram { name: n, .. } if n == name))
            .count()
    }

    fn reannounced(engine: &MockEngine) -> Vec<TorrentHandle> {
        engine
            .calls()
            .into_iter()
            .filter_map(|c| match c {
                torrentd_engine::RecordedCall::ForceReannounce(h) => Some(h),
                _ => None,
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_renewal_is_retried_in_seconds_and_a_success_waits_the_interval() {
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::new();
        fwd.push_err(PortForwardError::Timeout {
            gateway: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        });
        fwd.push_ok(6881);
        let listen = attached();

        let next = renew_once(&entry, &sink, &forwarder(&fwd), &listen, free, unfenced).await;
        assert_eq!(next.delay, RETRY_INTERVAL, "a failure is retried promptly");
        assert!(!entry.health().port_forward_ok);

        let next = renew_once(&entry, &sink, &forwarder(&fwd), &listen, free, unfenced).await;
        assert_eq!(next.delay, RENEW_INTERVAL);
        assert!(entry.health().port_forward_ok);
    }

    /// The next renewal is due at half the lease the gateway *granted*. At
    /// a9eb5a1 it was a fixed 30 seconds, and a gateway granting 40 had its
    /// lease lapse between renewals.
    #[tokio::test(start_paused = true)]
    async fn the_next_renewal_is_scheduled_from_the_granted_lease() {
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let fwd = MockForwarder::new();
        fwd.push_ok_lifetime(6881, 40);
        let listen = attached();
        let next = renew_once(
            &entry,
            &RecordingSink::new(),
            &forwarder(&fwd),
            &listen,
            free,
            unfenced,
        )
        .await;
        assert_eq!(next.delay, Duration::from_secs(20));

        // Longer than asked for: still half the requested lease.
        fwd.push_ok_lifetime(6881, 3600);
        let next = renew_once(
            &entry,
            &RecordingSink::new(),
            &forwarder(&fwd),
            &listen,
            free,
            unfenced,
        )
        .await;
        assert_eq!(next.delay, RENEW_INTERVAL);
    }

    /// The attempts that run their whole exchange inside a lease of `secs`
    /// against a gateway that answers none of them, from the renewal on.
    fn attempts_before_the_lease_ends(secs: u32) -> usize {
        let lease = Duration::from_secs(secs.into());
        let mut at = renew_after(secs, LEASE_SECS);
        let mut attempts = 0;
        loop {
            at += exchange_budget(lease.saturating_sub(at));
            if at > lease {
                return attempts;
            }
            attempts += 1;
            at += retry_after(lease.saturating_sub(at));
        }
    }

    /// The margin docs/operations.md states: the renewals in a row a lease
    /// outlives is one fewer than these attempts. With a fixed 5s retry and an
    /// exchange that could take 15.5s, a 60s lease outlived one and a 4s lease
    /// none.
    #[test]
    fn the_documented_margin_is_the_one_the_timing_gives() {
        let margins = [60, 40, 20, 10, 4, 2].map(attempts_before_the_lease_ends);
        assert_eq!(margins, [9, 8, 6, 5, 3, 1]);
    }

    /// How long after the first renewal of a lease of `secs` the last TCP
    /// request inside it goes out, against a gateway that answers none. Each
    /// attempt takes TCP's share of its exchange and ends `lag` late.
    fn last_request_within(secs: u32, lag: Duration) -> Duration {
        let lease = Duration::from_secs(secs.into());
        let first = renew_after(secs, LEASE_SECS);
        let (mut at, mut last) = (first, first);
        while at < lease {
            let end = at + NatpmpForwarder::tcp_share(exchange_budget(lease - at));
            for wait in NatpmpForwarder::renewal_timeouts() {
                if at >= end {
                    break;
                }
                if at < lease {
                    last = at;
                }
                at = end.min(at + wait);
            }
            at += lag;
            at += retry_after(lease.saturating_sub(at));
        }
        last - first
    }

    /// The silence docs/operations.md says a lease outlasts, rounded down to a
    /// tenth of a second: the least that attempts up to 50ms late each leave.
    /// It said half the lease, which a 4s lease falls half a second short of.
    #[test]
    fn the_documented_silence_is_the_one_the_timing_gives() {
        let silences = [60, 40, 20, 10, 4, 2].map(|secs| {
            let least = (0..=50)
                .map(|ms| last_request_within(secs, Duration::from_millis(ms)))
                .min();
            least.map(|silence| silence.as_millis() / 100)
        });
        assert_eq!(silences, [294, 194, 94, 44, 15, 5].map(Some));
    }

    /// What is left of the lease sets both how long an exchange may take and
    /// how soon the next one follows a failure. A lease that lapsed, or was
    /// never known, leaves nothing to hurry for.
    #[tokio::test(start_paused = true)]
    async fn a_failed_renewal_is_timed_from_the_remaining_lease() {
        for (left, budget, delay) in [
            (30_000, 7_500, 3_750),
            (8_000, 2_000, 1_000),
            (2_000, 500, 250),
            (100, 500, 250),
            (3_600_000, 7_500, 5_000),
            (0, 7_500, 5_000),
        ] {
            let [left, budget, delay] = [left, budget, delay].map(Duration::from_millis);
            let (entry, _) = natpmp_entry("acct_a", 6881);
            entry.update_health(|h| {
                let until = tokio::time::Instant::now() + left;
                h.forwarded_lease = Some(ForwardedLease {
                    tcp: until,
                    udp: Some(until),
                });
            });
            let fwd = MockForwarder::new();
            fwd.push_err(PortForwardError::Gateway(3));
            let sink = RecordingSink::new();
            let next =
                renew_once(&entry, &sink, &forwarder(&fwd), &attached(), free, unfenced).await;
            assert_eq!(fwd.calls()[0].answer_within, Some(budget), "{left:?} left");
            assert_eq!(next.delay, delay, "{left:?} left");
        }
    }

    /// The boot refresh is bounded by the lease too: its client is the startup
    /// one, whose own schedule could spend 31.5s of it.
    #[tokio::test(start_paused = true)]
    async fn a_boot_refresh_is_bounded_by_the_remaining_lease() {
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let fwd = MockForwarder::with_ports([6881]);
        let (sink, free) = (RecordingSink::new(), BTreeSet::new());
        assert!(refresh_during_boot(&entry, &fwd, &sink, &free));
        tokio::time::advance(Duration::from_secs(40)).await;
        assert!(refresh_during_boot(&entry, &fwd, &sink, &free));
        assert_eq!(
            fwd.calls()[1].answer_within,
            Some(Duration::from_secs(5)),
            "a quarter of the 20s left of the lease the first refresh was granted",
        );
    }

    /// A failed rebind was granted a lease all the same, and its retry is timed
    /// from that one.
    #[tokio::test(start_paused = true)]
    async fn a_failed_rebind_is_retried_within_the_lease_it_was_granted() {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        engine.inject_error("apply_settings", torrentd_engine::EngineError::Shutdown);
        let fwd = MockForwarder::new();
        fwd.push_ok_lifetime(40001, 8);
        let sink = RecordingSink::new();
        let next = renew_once(&entry, &sink, &forwarder(&fwd), &attached(), free, unfenced).await;
        assert_eq!(failure_stages(&sink), ["rebind"]);
        assert_eq!(next.delay, Duration::from_secs(1), "an eighth of 8s");
    }

    /// A renewal whose UDP half goes unanswered leaves the UDP mapping to lapse
    /// when the lease before it does, so it is retried within that one. Once it
    /// has lapsed there is nothing to retry for, and the routine interval is
    /// back. It waited the whole interval, until the UDP lease had ended.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_udp_renewal_is_retried_before_the_udp_lease_ends() {
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::new();
        let (dyn_fwd, listen) = (forwarder(&fwd), attached());
        fwd.push_ok(6881);
        fwd.push_ok_udp_unanswered(6881);
        let renew = async || {
            renew_once(&entry, &sink, &dyn_fwd, &listen, free, unfenced)
                .await
                .delay
        };

        assert_eq!(renew().await, RENEW_INTERVAL);
        tokio::time::advance(RENEW_INTERVAL).await;
        assert_eq!(renew().await, Duration::from_millis(3_750));
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(renew().await, Duration::from_millis(1_250), "10s left");
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(renew().await, RENEW_INTERVAL, "the UDP mapping lapsed");
    }

    /// A TCP lease renewed alone outlives the UDP one, and a failure past the
    /// end of that is timed from what TCP has left. It was timed as if the
    /// whole lease had lapsed, 5s later, by when a short TCP lease had.
    #[tokio::test(start_paused = true)]
    async fn a_failure_past_the_udp_lease_is_timed_from_the_tcp_one() {
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::new();
        let (dyn_fwd, listen) = (forwarder(&fwd), attached());
        fwd.push_ok(6881);
        fwd.push_ok_udp_unanswered(6881);
        fwd.push_err(PortForwardError::Gateway(3));
        let renew = async || {
            renew_once(&entry, &sink, &dyn_fwd, &listen, free, unfenced)
                .await
                .delay
        };

        assert_eq!(renew().await, RENEW_INTERVAL);
        tokio::time::advance(RENEW_INTERVAL).await;
        assert_eq!(renew().await, Duration::from_millis(3_750));
        tokio::time::advance(Duration::from_secs(22)).await;
        assert_eq!(renew().await, Duration::from_secs(1), "UDP has 8s left");
        tokio::time::advance(Duration::from_secs(22)).await;
        assert_eq!(renew().await, Duration::from_secs(2), "TCP has 16s left");
        tokio::time::advance(Duration::from_secs(16)).await;
        assert_eq!(renew().await, RETRY_INTERVAL, "both have lapsed");
        let budgets: Vec<_> = fwd.calls().iter().map(|c| c.answer_within).collect();
        assert_eq!(
            budgets[2..],
            [2_000, 4_000, 7_500].map(|ms| Some(Duration::from_millis(ms))),
        );
    }

    /// A UDP half the gateway answered, by refusing it or by granting another
    /// port, leaves nothing owed a retry: the routine interval stands.
    #[tokio::test(start_paused = true)]
    async fn an_answered_udp_failure_waits_the_routine_interval() {
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::new();
        let (dyn_fwd, listen) = (forwarder(&fwd), attached());
        fwd.push_ok(6881);
        fwd.push_ok_tcp_only(6881);
        for _ in 0..2 {
            let next = renew_once(&entry, &sink, &dyn_fwd, &listen, free, unfenced).await;
            assert_eq!(next.delay, RENEW_INTERVAL);
            tokio::time::advance(RENEW_INTERVAL).await;
        }
    }

    /// The (external, internal) ports one renewal of `entry`, then one boot
    /// refresh, ask for.
    async fn requests_of(entry: &ProfileEntry, port: u16) -> Vec<(u16, u16)> {
        let fwd = MockForwarder::with_ports([port]);
        renew_once(
            entry,
            &RecordingSink::new(),
            &forwarder(&fwd),
            &attached(),
            free,
            unfenced,
        )
        .await;
        refresh_during_boot(entry, &fwd, &RecordingSink::new(), &BTreeSet::new());
        let calls = fwd.calls();
        assert!(calls.iter().all(|c| c.bind_ip == TUNNEL));
        calls
            .iter()
            .map(|c| (c.suggested_port, c.internal_port))
            .collect()
    }

    #[tokio::test]
    async fn a_renewal_sends_proton_s_request_whatever_port_is_held() {
        let (entry, _) = natpmp_entry("acct_a", 51413);
        assert_eq!(requests_of(&entry, 51413).await, [(1, 0), (1, 0)]);
    }

    #[tokio::test]
    async fn a_standard_renewal_asks_for_the_listen_port() {
        let (mut entry, _) = natpmp_entry("acct_a", 6891);
        if let ProfileNetwork::Vpn { listen_port, .. } = &mut entry.config.network {
            *listen_port = Some(6891);
        }
        assert_eq!(
            requests_of(&entry, 6891).await,
            [(6891, 6891), (6891, 6891)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_port_change_reannounces_the_profile_s_torrents_and_no_one_else_s() {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let state = Arc::new(StateMap::new());
        let mine = engine.register_handle(InfoHash([1; 20]));
        let theirs = engine.register_handle(InfoHash([2; 20]));
        state.insert(
            mine.infohash,
            TorrentState::newly_added(mine, ProfileId::new("acct_a"), Instant::now()),
        );
        state.insert(
            theirs.infohash,
            TorrentState::newly_added(theirs, ProfileId::new("acct_b"), Instant::now()),
        );
        let sink = Arc::new(RecordingSink::new());
        let fwd = MockForwarder::with_ports([40001]);
        let listen = attached();
        let session = answer_rebind(&engine, &listen, "10.2.0.2:40001", None);

        let next = renew_once(&entry, &*sink, &forwarder(&fwd), &listen, free, unfenced).await;
        session.join().unwrap();

        assert_eq!(next.delay, RENEW_INTERVAL);
        let detected = next.rebound_at.expect("the session was rebound");
        assert!(
            reannounced(&engine).is_empty(),
            "the renewal itself announces nothing"
        );
        assert_eq!(entry.health().forwarded_port, Some(40001));
        assert_eq!(sink.count_for("profile_forwarded_port_changes_total"), 1);

        let (_stop_tx, stop) = watch::channel(false);
        reannounce_paced(
            entry.engine.clone(),
            state.handles_for_profile(entry.id()),
            sink.clone() as Arc<dyn MetricsSink>,
            entry.id().clone(),
            detected,
            Duration::ZERO,
            stop,
            unfenced,
        )
        .await;
        assert_eq!(reannounced(&engine), vec![mine]);
        assert_eq!(
            histograms(&sink, "profile_port_change_reannounce_seconds"),
            1,
            "the time from port change to reannounce is observed",
        );
    }

    /// The reannounce goes out a batch at a time. At a9eb5a1 every torrent in
    /// the profile was reannounced in one burst inside the renewal.
    #[tokio::test]
    async fn the_reannounce_after_a_port_change_is_paced_in_batches() {
        let engine = Arc::new(MockEngine::new());
        let handles: Vec<TorrentHandle> = (0..=(REANNOUNCE_BATCH as u8))
            .map(|i| engine.register_handle(InfoHash([i; 20])))
            .collect();
        let (_stop_tx, stop) = watch::channel(false);
        let task = tokio::spawn(reannounce_paced(
            engine.clone() as Arc<dyn TorrentEngine>,
            handles.clone(),
            Arc::new(RecordingSink::new()) as Arc<dyn MetricsSink>,
            ProfileId::new("acct_a"),
            Instant::now(),
            Duration::from_secs(2),
            stop,
            unfenced,
        ));
        let deadline = Instant::now() + Duration::from_secs(1);
        while reannounced(&engine).len() < REANNOUNCE_BATCH && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            reannounced(&engine).len(),
            REANNOUNCE_BATCH,
            "one batch, then the pace"
        );
        task.await.unwrap();
        assert_eq!(reannounced(&engine), handles, "and then the rest");
    }

    /// Stand in for the alert loop for each of the first `rebinds` rebinds:
    /// every endpoint `engine` is asked to listen on, acct_a's success for it
    /// is published.
    fn confirm_rebinds(
        engine: &Arc<MockEngine>,
        listen: &Arc<ListenEvents>,
        rebinds: usize,
    ) -> std::thread::JoinHandle<()> {
        let (engine, listen) = (engine.clone(), listen.clone());
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut answered = 0;
            while answered < rebinds {
                let binds: Vec<String> = engine
                    .calls()
                    .into_iter()
                    .filter_map(|c| match c {
                        torrentd_engine::RecordedCall::ApplySettings(s) => s.listen_interfaces,
                        _ => None,
                    })
                    .collect();
                // Each bind names the tunnel device (`wg0:<port>`); the
                // session answers for the address it listens on there.
                for bind in binds.iter().skip(answered) {
                    let (_, port) = bind.rsplit_once(':').expect("a device:port bind");
                    listen.publish(&ProfileId::new("acct_a"), &format!("{TUNNEL}:{port}"), None);
                }
                answered = answered.max(binds.len());
                if answered < rebinds {
                    assert!(Instant::now() < deadline, "too few rebinds were attempted");
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        })
    }

    /// `2 * REANNOUNCE_BATCH` torrents in `acct_a`, so a reannounce is two
    /// batches a pace apart, and the renewal loop driving them, its first
    /// `rebinds` rebinds confirmed.
    fn two_batch_profile(
        fwd: &MockForwarder,
        pace: Duration,
        rebinds: usize,
    ) -> (
        Arc<MockEngine>,
        Arc<RecordingSink>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let state = Arc::new(StateMap::new());
        for i in 0..(2 * REANNOUNCE_BATCH) {
            let h = engine.register_handle(InfoHash([i as u8; 20]));
            state.insert(
                h.infohash,
                TorrentState::newly_added(h, ProfileId::new("acct_a"), Instant::now()),
            );
        }
        let sink = Arc::new(RecordingSink::new());
        let listen = attached();
        // Detached: it ends once the rebinds are answered.
        let _session = confirm_rebinds(&engine, &listen, rebinds);
        let (stop_tx, stop) = watch::channel(false);
        let task = tokio::spawn(renew_profile(
            Arc::new(ProfileRegistry::new(vec![entry])),
            state,
            sink.clone() as Arc<dyn MetricsSink>,
            forwarder(fwd),
            listen,
            ProfileId::new("acct_a"),
            pace,
            stop,
        ));
        (engine, sink, stop_tx, task)
    }

    /// A second port change aborts the first one's reannounce: the batches it
    /// had left would advertise a port the profile no longer holds.
    ///
    /// On the paused clock: at 0s the renewal moves to 40001 and reannounce A
    /// sends its first batch; at 2s (half the 4s lease) it moves to 40002, A
    /// is aborted in its pace, and B sends its first batch; B's second goes
    /// at 12s. Were A not aborted its second batch would go at 10s and it
    /// would record a second reannounce.
    #[tokio::test(start_paused = true)]
    async fn a_later_port_change_aborts_the_running_reannounce() {
        let fwd = MockForwarder::new();
        fwd.push_ok_lifetime(40001, 4);
        fwd.push_ok(40002);
        let (engine, sink, stop_tx, task) = two_batch_profile(&fwd, Duration::from_secs(10), 2);

        tokio::time::sleep(Duration::from_secs(15)).await;
        assert_eq!(fwd.call_count(), 2, "two renewals, each a port change");
        assert_eq!(
            reannounced(&engine).len(),
            3 * REANNOUNCE_BATCH,
            "A's first batch and all of B; A's second never went",
        );
        assert_eq!(
            histograms(&sink, "profile_port_change_reannounce_seconds"),
            1,
            "only the second reannounce finished",
        );
        stop_tx.send(true).unwrap();
        task.await.unwrap();
    }

    /// Stopping the monitor ends a reannounce still in its pace.
    #[tokio::test(start_paused = true)]
    async fn stop_ends_a_running_reannounce() {
        let fwd = MockForwarder::with_ports([40001]);
        let (engine, sink, stop_tx, task) = two_batch_profile(&fwd, Duration::from_secs(10), 1);

        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(
            reannounced(&engine).len(),
            REANNOUNCE_BATCH,
            "the first batch"
        );
        stop_tx.send(true).unwrap();
        task.await.unwrap();

        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(
            reannounced(&engine).len(),
            REANNOUNCE_BATCH,
            "nothing after the stop",
        );
        assert_eq!(
            histograms(&sink, "profile_port_change_reannounce_seconds"),
            0
        );
    }

    /// Profile Safety Rule 8, for the ports a gateway assigns: a renewal that
    /// lands on a port another profile holds is not bound, and says so.
    #[tokio::test(start_paused = true)]
    async fn a_renewal_onto_another_profile_s_port_is_not_bound() {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::with_ports([40001]);
        let next = renew_once(
            &entry,
            &sink,
            &forwarder(&fwd),
            &attached(),
            |p| p == 40001,
            unfenced,
        )
        .await;
        assert_eq!(next.delay, RETRY_INTERVAL);
        assert!(next.rebound_at.is_none());
        assert_eq!(
            entry.health().forwarded_port,
            Some(6881),
            "still the old port"
        );
        assert!(!engine
            .calls()
            .iter()
            .any(|c| matches!(c, torrentd_engine::RecordedCall::ApplySettings(_))));
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
    }

    /// A forwarder that, while its exchange is on the wire, has another
    /// profile's renewal rebind onto the port it is about to hand out.
    #[derive(Debug)]
    struct RacedForwarder {
        profiles: Arc<ProfileRegistry>,
        other: ProfileId,
        port: u16,
    }

    impl PortForwarder for RacedForwarder {
        fn map(&self, _: &PortMapRequest) -> Result<torrentd_engine::MapResult, PortForwardError> {
            let other = self.profiles.resolve(&self.other).active().unwrap();
            other.update_health(|h| h.forwarded_port = Some(self.port));
            Ok(torrentd_engine::MapResult {
                port: self.port,
                epoch: GatewayEpoch::now(1),
                udp_mapped: true,
                udp_unanswered: false,
                lifetime_secs: LEASE_SECS,
            })
        }
    }

    /// The held ports are read once the gateway has answered, not copied
    /// before the exchange. At the head this replaces they were copied first,
    /// and a port another profile rebound onto during the (up to ~8s)
    /// exchange was bound a second time.
    #[tokio::test]
    async fn a_port_another_profile_took_during_the_exchange_is_not_bound() {
        let (a, engine) = natpmp_entry("acct_a", 6881);
        let (b, _) = natpmp_entry("acct_b", 6882);
        let profiles = Arc::new(ProfileRegistry::new(vec![a, b]));
        let fwd: Arc<dyn PortForwarder> = Arc::new(RacedForwarder {
            profiles: profiles.clone(),
            other: ProfileId::new("acct_b"),
            port: 40001,
        });
        let id = ProfileId::new("acct_a");
        let a = profiles.resolve(&id).active().unwrap();
        let sink = RecordingSink::new();

        let next = renew_once(
            a,
            &sink,
            &fwd,
            &attached(),
            held_by_others_now(profiles.clone(), id.clone()),
            unfenced,
        )
        .await;

        assert!(next.rebound_at.is_none(), "not rebound");
        assert_eq!(a.health().forwarded_port, Some(6881));
        assert!(!engine
            .calls()
            .iter()
            .any(|c| matches!(c, torrentd_engine::RecordedCall::ApplySettings(_))));
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
    }

    /// A forwarder whose exchange the VPN monitor's fence lands in: while it
    /// is on the wire, `profile` is marked `VpnDown`, and then the gateway
    /// answers with a new port.
    #[derive(Debug)]
    struct FencedDuringExchange {
        profiles: Arc<ProfileRegistry>,
        profile: ProfileId,
        port: u16,
    }

    impl PortForwarder for FencedDuringExchange {
        fn map(&self, _: &PortMapRequest) -> Result<torrentd_engine::MapResult, PortForwardError> {
            let e = self.profiles.resolve(&self.profile).active().unwrap();
            e.update_health(|h| h.status = ProfileStatus::VpnDown);
            Ok(torrentd_engine::MapResult {
                port: self.port,
                epoch: GatewayEpoch::now(1),
                udp_mapped: true,
                udp_unanswered: false,
                lifetime_secs: LEASE_SECS,
            })
        }
    }

    /// The status is read again once the gateway has answered. At the head
    /// this replaces it was read only before the exchange, so a fence that
    /// landed in the exchange was followed by a rebind and then a reannounce
    /// for the fenced profile.
    #[tokio::test(start_paused = true)]
    async fn a_fence_during_the_exchange_is_not_followed_by_a_rebind() {
        let (a, engine) = natpmp_entry("acct_a", 6881);
        let profiles = Arc::new(ProfileRegistry::new(vec![a]));
        let id = ProfileId::new("acct_a");
        let fwd: Arc<dyn PortForwarder> = Arc::new(FencedDuringExchange {
            profiles: profiles.clone(),
            profile: id.clone(),
            port: 40001,
        });
        let a = profiles.resolve(&id).active().unwrap();
        let sink = RecordingSink::new();

        let next = renew_once(
            a,
            &sink,
            &fwd,
            &attached(),
            free,
            fenced_now(profiles.clone(), id.clone()),
        )
        .await;

        assert!(next.rebound_at.is_none(), "nothing to reannounce");
        assert_eq!(next.delay, RETRY_INTERVAL);
        assert_eq!(a.health().forwarded_port, Some(6881), "not rebound");
        assert!(!engine
            .calls()
            .iter()
            .any(|c| matches!(c, torrentd_engine::RecordedCall::ApplySettings(_))));
        assert!(
            failure_stages(&sink).is_empty(),
            "a fence is not a rebind failure"
        );
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
    }

    /// A fence that lands while the reannounce is running stops it before
    /// its next batch, and one that lands between the rebind and the first
    /// batch stops it before anything is sent. At the head this replaces the
    /// reannounce never looked at the profile's status.
    #[tokio::test(start_paused = true)]
    async fn a_fence_stops_the_reannounce_before_its_next_batch() {
        let (a, engine) = natpmp_entry("acct_a", 6881);
        let handles: Vec<TorrentHandle> = (0..=(REANNOUNCE_BATCH as u8))
            .map(|i| engine.register_handle(InfoHash([i; 20])))
            .collect();
        let profiles = Arc::new(ProfileRegistry::new(vec![a]));
        let id = ProfileId::new("acct_a");
        let a = profiles.resolve(&id).active().unwrap();
        let sink = Arc::new(RecordingSink::new());
        let (_stop_tx, stop) = watch::channel(false);
        let reannounce = |stop| {
            tokio::spawn(reannounce_paced(
                a.engine.clone(),
                handles.clone(),
                sink.clone() as Arc<dyn MetricsSink>,
                id.clone(),
                Instant::now(),
                Duration::from_secs(10),
                stop,
                fenced_now(profiles.clone(), id.clone()),
            ))
        };

        let task = reannounce(stop.clone());
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(
            reannounced(&engine).len(),
            REANNOUNCE_BATCH,
            "the first batch"
        );
        a.update_health(|h| h.status = ProfileStatus::VpnDown);
        task.await.unwrap();
        assert_eq!(
            reannounced(&engine).len(),
            REANNOUNCE_BATCH,
            "nothing after the fence"
        );

        reannounce(stop).await.unwrap();
        assert_eq!(
            reannounced(&engine).len(),
            REANNOUNCE_BATCH,
            "a reannounce that starts fenced sends nothing"
        );
        assert_eq!(
            histograms(&sink, "profile_port_change_reannounce_seconds"),
            0,
            "a reannounce cut short is not observed"
        );
    }

    /// Two profiles already bound to one port — the race above won by both —
    /// are reported on the next renewal, and counted under `port_taken`.
    #[tokio::test(start_paused = true)]
    async fn a_port_two_profiles_are_already_bound_to_is_reported() {
        let (entry, _) = natpmp_entry("acct_a", 40001);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::with_ports([40001]);
        let next = renew_once(
            &entry,
            &sink,
            &forwarder(&fwd),
            &attached(),
            |p| p == 40001,
            unfenced,
        )
        .await;
        assert_eq!(next.delay, RETRY_INTERVAL);
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
        assert_eq!(sink.count_for(FAILURES), 1);
        assert!(!entry.health().port_forward_ok);
    }

    /// The gateway answered a port-taken renewal, so its epoch is recorded
    /// and a reboot is counted, as on an unchanged renewal.
    #[test]
    fn a_port_taken_renewal_records_the_gateways_epoch() {
        let (entry, _) = natpmp_entry("acct_a", 40001);
        entry.update_health(|h| h.forwarded_epoch = Some(GatewayEpoch::now(500)));
        let sink = RecordingSink::new();
        assert!(!record_outcome(
            &entry,
            &sink,
            RenewOutcome::PortTaken {
                previous: 40001,
                new: 40002,
                epoch: GatewayEpoch::now(7),
                rebooted: true,
                lifetime_secs: LEASE_SECS,
            },
        ));
        assert_eq!(entry.health().forwarded_epoch.map(|e| e.secs), Some(7));
        assert_eq!(entry.health().forwarded_port, Some(40001), "not rebound");
        assert_eq!(sink.count_for("profile_vpn_gateway_reboots_total"), 1);
    }

    /// A rebind that fails keeps the epoch the gateway answered with, and its
    /// reboot is counted once: the retry is judged against the new epoch.
    /// Dropped, the reboot went uncounted until a rebind took.
    #[test]
    fn a_failed_rebind_records_the_gateways_epoch() {
        for reason in [
            RebindFailure::Apply,
            RebindFailure::Unobserved,
            RebindFailure::Fenced,
        ] {
            let (entry, _) = natpmp_entry("acct_a", 40001);
            entry.update_health(|h| h.forwarded_epoch = Some(GatewayEpoch::now(500)));
            let sink = RecordingSink::new();
            let fwd = MockForwarder::new();
            fwd.push_ok_epoch(40002, 7);
            assert!(!record_outcome(
                &entry,
                &sink,
                RenewOutcome::RebindFailed {
                    previous: 40001,
                    new: 40002,
                    epoch: GatewayEpoch::now(7),
                    rebooted: true,
                    lifetime_secs: LEASE_SECS,
                    reason,
                    revert_skipped: false,
                },
            ));
            assert_eq!(entry.health().forwarded_epoch.map(|e| e.secs), Some(7));
            assert_eq!(entry.health().forwarded_port, Some(40001), "not rebound");

            // The retry, from the same gateway.
            assert!(!refresh_during_boot(&entry, &fwd, &sink, &BTreeSet::new()));
            assert_eq!(sink.count_for("profile_vpn_gateway_reboots_total"), 1);
        }
    }

    #[test]
    fn the_ports_other_profiles_hold_are_their_forwarded_and_configured_ones() {
        let (a, _) = natpmp_entry("acct_a", 40001);
        let (b, _) = natpmp_entry("acct_b", 40002);
        let c = test_vpn_entry("acct_c", ProfileStatus::Active);
        let static_ports = c.config.configured_listen_ports();
        assert!(
            !static_ports.is_empty(),
            "the fixture carries a static port"
        );
        let held = ports_held_by_others([&a, &b, &c], a.id());
        assert!(!held.contains(&40001), "a profile's own port is not taken");
        assert!(held.contains(&40002));
        assert!(held.is_superset(&static_ports));
    }

    /// A fenced profile's forwarded port is released: its torrents are paused
    /// and announce nothing, and nothing renews its mapping. Counting it kept
    /// a live profile retrying off that port for the rest of the run. Its
    /// configured ports stay held. Drop the status check and the first
    /// assertion fails.
    #[test]
    fn a_fenced_profiles_forwarded_port_is_not_held() {
        let (a, _) = natpmp_entry("acct_a", 40001);
        let (b, _) = natpmp_entry("acct_b", 40002);
        let c = test_vpn_entry("acct_c", ProfileStatus::VpnDown);
        b.update_health(|h| h.status = ProfileStatus::VpnDown);

        let held = ports_held_by_others([&a, &b, &c], a.id());
        assert!(!held.contains(&40002), "fenced: {held:?}");
        assert!(
            held.is_superset(&c.config.configured_listen_ports()),
            "a fenced profile's configured ports are still the config's: {held:?}"
        );

        // Through the live reader a renewal uses.
        let profiles = Arc::new(ProfileRegistry::new(vec![a, b]));
        let taken = held_by_others_now(profiles.clone(), ProfileId::new("acct_a"));
        assert!(!taken(40002));
        profiles
            .iter()
            .find(|e| e.id().as_str() == "acct_b")
            .unwrap()
            .update_health(|h| h.status = ProfileStatus::Active);
        assert!(taken(40002), "held again once live");
    }

    #[test]
    fn a_rebind_failure_is_counted_apart_from_a_renewal_failure() {
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();

        assert!(!record_outcome(
            &entry,
            &sink,
            RenewOutcome::RenewFailed(PortForwardError::Gateway(3)),
        ));
        assert!(!record_outcome(
            &entry,
            &sink,
            rebind_failed(RebindFailure::Apply, false),
        ));

        assert_eq!(sink.count_for("profile_port_forward_failures_total"), 2);
        assert_eq!(
            failure_stages(&sink),
            ["renew", "rebind"],
            "each failure names its stage"
        );
        assert_eq!(
            sink.count_for("profile_port_forward_rebind_failures_total"),
            1
        );
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_rebind_the_session_fails_to_listen_on_is_a_rebind_failure_and_not_announced() {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::with_ports([40001]);
        let listen = attached();
        // apply_settings succeeds; the session then fails to open the socket.
        let session = answer_rebind(
            &engine,
            &listen,
            "10.2.0.2:40001",
            Some("address already in use"),
        );

        let next = renew_once(&entry, &sink, &forwarder(&fwd), &listen, free, unfenced).await;
        session.join().unwrap();

        assert_eq!(
            next.delay, RETRY_INTERVAL,
            "retried like any rebind failure"
        );
        assert!(
            next.rebound_at.is_none(),
            "nothing for the caller to reannounce"
        );
        assert_eq!(failure_stages(&sink), ["rebind"]);
        assert_eq!(
            sink.count_for("profile_port_forward_rebind_failures_total"),
            1
        );
        assert!(reannounced(&engine).is_empty(), "no reannounce dispatched");
        assert_eq!(sink.count_for("profile_forwarded_port_changes_total"), 0);
        let health = entry.health();
        assert_eq!(
            health.forwarded_port,
            Some(6881),
            "the new port is not reported"
        );
        assert!(!health.port_forward_ok);
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
    }

    /// A renewal of the port the profile already has, with nothing listening
    /// on it, does not read as up until the reopened socket is confirmed.
    #[tokio::test(start_paused = true)]
    async fn a_lost_listener_is_down_until_it_is_reopened() {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::with_ports([6881]);
        let listen = listening(false);
        // Fails, then comes up: the retry needs no one's help.
        let session = std::thread::spawn({
            let (engine, listen) = (engine.clone(), listen.clone());
            move || {
                for (binds, failure) in [(2, Some("in use")), (4, None)] {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while engine.calls().len() < binds {
                        assert!(Instant::now() < deadline, "the listener was not reopened");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let failure = failure.map(str::to_string);
                    listen.publish(&ProfileId::new("acct_a"), "10.2.0.2:6881", failure);
                }
            }
        });
        let dyn_fwd = forwarder(&fwd);

        let next = renew_once(&entry, &sink, &dyn_fwd, &listen, free, unfenced).await;
        assert_eq!(next.delay, RETRY_INTERVAL);
        assert!(next.rebound_at.is_none(), "nothing to reannounce yet");
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
        assert!(!entry.health().port_forward_ok);
        assert_eq!(failure_stages(&sink), ["rebind"]);
        assert_eq!(sink.count_for("profile_port_forward_renewals_total"), 0);

        let next = renew_once(&entry, &sink, &dyn_fwd, &listen, free, unfenced).await;
        session.join().unwrap();
        assert!(next.delay > RETRY_INTERVAL, "a routine renewal again");
        assert!(next.rebound_at.is_some(), "its torrents are reannounced");
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(1.0));
        assert!(entry.health().port_forward_ok);
        assert_eq!(entry.health().forwarded_port, Some(6881));
        assert_eq!(sink.count_for("profile_port_forward_renewals_total"), 1);
        assert_eq!(sink.count_for("profile_forwarded_port_changes_total"), 0);
        let lease = entry.health().forwarded_lease.unwrap();
        assert_eq!(lease.udp, Some(lease.tcp), "UDP is mapped too");
    }

    /// This thread's log, until the guard is dropped.
    fn captured_log() -> (
        crate::tracing_init::Buf,
        torrentd_engine::testing::SubscriberGuard,
    ) {
        let log = crate::tracing_init::Buf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        (log, torrentd_engine::testing::set_subscriber(subscriber))
    }

    /// The fence drill tells a held renewal from no renewal by this line's
    /// start, `HELD` in `deploy/drill/probe.py`.
    #[test]
    fn the_fence_drill_reads_a_held_renewal_s_log_line() {
        let probe = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/drill/probe.py"),
        )
        .unwrap();
        let (_, held) = probe.split_once("\nHELD = (").expect("HELD is defined");
        let (held, _) = held.split_once("\n)").expect("HELD's parenthesis ends");
        // Adjacent string literals, which Python joins.
        let held: String = held.split('"').skip(1).step_by(2).collect();
        assert!(!held.is_empty());

        let (entry, _) = natpmp_entry("acct_a", 6881);
        let (log, guard) = captured_log();
        let outcome = rebind_failed(RebindFailure::Fenced, false);
        record_outcome(&entry, &RecordingSink::new(), outcome);
        drop(guard);
        let log = log.text();
        assert!(log.contains(&held), "{held:?} is not in {log}");
    }

    /// A rebind from 6881 onto 40001 that failed for `reason`.
    fn rebind_failed(reason: RebindFailure, revert_skipped: bool) -> RenewOutcome {
        RenewOutcome::RebindFailed {
            previous: 6881,
            new: 40001,
            epoch: GatewayEpoch::now(1),
            rebooted: false,
            lifetime_secs: LEASE_SECS,
            reason,
            revert_skipped,
        }
    }

    /// A revert the closed stream refused is not logged as asked for: the
    /// profile's sockets are closed. Still a counted rebind failure.
    #[test]
    fn a_skipped_revert_is_not_logged_as_asking_for_the_old_port() {
        for (skipped, says, not) in [
            (true, "old port was not asked for", "still seeding"),
            (false, "asked for the old port again", "not asked for"),
        ] {
            let (entry, sink) = (natpmp_entry("acct_a", 6881).0, RecordingSink::new());
            let (log, guard) = captured_log();
            let outcome = rebind_failed(RebindFailure::TimedOut, skipped);
            assert!(!record_outcome(&entry, &sink, outcome));
            drop(guard);
            let log = log.text();
            assert!(log.contains(says) && !log.contains(not), "{log}");
            assert_eq!(failure_stages(&sink), ["rebind"]);
        }
    }

    /// Sockets that cannot be read may hold the listener, so nothing is closed
    /// and the log does not say connections are refused; but the profile is
    /// not known to listen, so it is counted and reads down.
    #[tokio::test]
    async fn an_unreadable_listener_is_counted_and_down_and_left_alone() {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let listen = ListenEvents::with_probe(|_, _| Err(std::io::Error::other("no /proc")));
        listen.attach();
        let fwd = MockForwarder::with_ports([6881]);

        let (log, guard) = captured_log();
        let listen = Arc::new(listen);
        let next = renew_once(&entry, &sink, &forwarder(&fwd), &listen, free, unfenced).await;
        drop(guard);
        let log = log.text();

        assert_eq!(next.delay, RETRY_INTERVAL);
        assert!(next.rebound_at.is_none());
        assert_eq!(failure_stages(&sink), ["rebind"]);
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
        assert!(!entry.health().port_forward_ok);
        assert!(engine.calls().is_empty(), "got {:?}", engine.calls());
        assert!(log.contains("could not be read"), "{log}");
        assert!(log.contains("no /proc"), "{log}");
        assert!(!log.contains("accepts no incoming connections"), "{log}");
    }

    /// A renewal on the wire when the daemon stops leaves the sockets as they
    /// are: the alert loop may have closed them, and checks no new ones.
    #[tokio::test]
    async fn a_lost_listener_is_not_reopened_once_the_monitor_stops() {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let (stop_tx, stop) = watch::channel(false);
        /// Stops the monitor, then answers.
        #[derive(Debug)]
        struct StopThenAnswer(watch::Sender<bool>, MockForwarder);
        impl PortForwarder for StopThenAnswer {
            fn map(
                &self,
                req: &PortMapRequest,
            ) -> Result<torrentd_engine::MapResult, PortForwardError> {
                self.0.send(true).unwrap();
                self.1.map(req)
            }
        }
        renew_profile(
            Arc::new(ProfileRegistry::new(vec![entry])),
            Arc::new(StateMap::new()),
            Arc::new(RecordingSink::new()) as Arc<dyn MetricsSink>,
            Arc::new(StopThenAnswer(stop_tx, MockForwarder::with_ports([6881]))),
            listening(false),
            ProfileId::new("acct_a"),
            Duration::ZERO,
            stop,
        )
        .await;
        assert!(engine.calls().is_empty(), "got {:?}", engine.calls());
    }

    #[test]
    fn a_boot_refresh_of_a_session_that_does_not_listen_is_not_up() {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::with_ports([6881]);

        let free = BTreeSet::new();
        assert!(!super::refresh_during_boot(&entry, &fwd, &sink, &free));
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
        assert!(failure_stages(&sink).is_empty(), "deferred, not failed");
        assert!(engine.calls().is_empty(), "nothing could confirm a reopen");
    }

    #[test]
    fn a_port_change_at_boot_is_deferred_uncounted() {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::with_ports([40001]);
        assert!(entry.health().port_forward_ok, "a fresh entry starts up");

        assert!(!refresh_during_boot(&entry, &fwd, &sink, &BTreeSet::new()));

        assert!(
            !engine
                .calls()
                .iter()
                .any(|c| matches!(c, torrentd_engine::RecordedCall::ApplySettings(_))),
            "nothing can confirm a rebind before the alert loop runs",
        );
        assert!(failure_stages(&sink).is_empty(), "a deferral is no failure");
        assert_eq!(entry.health().forwarded_port, Some(6881));
        // Deferred, not ignored: the session is still on the old port, so the
        // profile reports the forward down until the retried rebind lands.
        assert!(!entry.health().port_forward_ok);
        assert_eq!(gauge(&sink, "profile_port_forward_up"), Some(0.0));
    }

    #[test]
    fn a_tcp_only_mapping_lowers_the_udp_gauge() {
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let sink = RecordingSink::new();
        let fwd = MockForwarder::new();
        fwd.push_ok_tcp_only(6881);
        fwd.push_ok(6881);

        let free = BTreeSet::new();
        assert!(refresh_during_boot(&entry, &fwd, &sink, &free));
        assert_eq!(gauge(&sink, "profile_port_forward_udp_mapped"), Some(0.0));
        assert!(refresh_during_boot(&entry, &fwd, &sink, &free));
        assert_eq!(gauge(&sink, "profile_port_forward_udp_mapped"), Some(1.0));
    }

    #[test]
    fn a_boot_refresh_leaves_a_static_profile_alone() {
        let entry = test_vpn_entry("acct_a", ProfileStatus::Active);
        let fwd = MockForwarder::with_ports([40001]);
        assert!(refresh_during_boot(
            &entry,
            &fwd,
            &RecordingSink::new(),
            &BTreeSet::new()
        ));
        assert_eq!(fwd.call_count(), 0);
    }

    /// A 12-byte NAT-PMP request (RFC 6886 §3.3), as it was on the wire.
    type Request = [u8; 12];

    fn request(opcode: u8, internal: u16, external: u16, lifetime: u32) -> Request {
        let mut req = [0; 12];
        req[1] = opcode;
        req[4..6].copy_from_slice(&internal.to_be_bytes());
        req[6..8].copy_from_slice(&external.to_be_bytes());
        req[8..12].copy_from_slice(&lifetime.to_be_bytes());
        req
    }

    const UDP: u8 = 1;
    const TCP: u8 = 2;

    /// A fake NAT-PMP gateway on loopback. It grants every mapping on
    /// `granted`, and answers each release (lifetime 0, §3.4) after
    /// `release_delay`, reporting every request on `seen`. It exits after the
    /// second release or when nothing arrives for five seconds.
    fn fake_gateway(
        granted: u16,
        release_delay: Duration,
        seen: tokio::sync::mpsc::UnboundedSender<Request>,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let gw = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let port = gw.local_addr().unwrap().port();
        let thread = std::thread::spawn(move || {
            let mut releases = 0;
            while releases < 2 {
                let mut req = [0u8; 12];
                let Ok((_, peer)) = gw.recv_from(&mut req) else {
                    return;
                };
                let release = req[8..12] == [0; 4];
                let mut resp = [0u8; 16];
                resp[1] = req[1] | 0x80;
                resp[4..8].copy_from_slice(&1u32.to_be_bytes());
                resp[8..10].copy_from_slice(&req[4..6]);
                if release {
                    releases += 1;
                    std::thread::sleep(release_delay);
                } else {
                    resp[10..12].copy_from_slice(&granted.to_be_bytes());
                    resp[12..16].copy_from_slice(&LEASE_SECS.to_be_bytes());
                }
                gw.send_to(&resp, peer).unwrap();
                let _ = seen.send(req);
            }
        });
        (port, thread)
    }

    /// A natpmp profile on loopback whose session is on `port`, configured
    /// with `configured` as its listen port: `None` is Proton's mapping, and
    /// a port is `port_forward_mapping = "listen_port"`.
    fn loopback_entry(configured: Option<u16>, port: u16) -> ProfileEntry {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut config = test_vpn_entry("acct_a", ProfileStatus::Active).config;
        if let ProfileNetwork::Vpn {
            listen_port,
            port_forward,
            port_forward_gateway,
            ..
        } = &mut config.network
        {
            *listen_port = configured;
            *port_forward = PortForwardMode::Natpmp;
            *port_forward_gateway = Some(loopback.to_string());
        }
        ProfileEntry::new(
            config,
            Arc::new(MockEngine::new()) as Arc<dyn TorrentEngine>,
            Some(loopback),
            Some(port),
            0,
        )
    }

    /// A 4s lease over real datagrams, every one of its renewal and of that
    /// renewal's first retry lost: the second retry is answered before the
    /// lease ends. The exchange alone could take 15.5s and the retry came 5s
    /// after it, so a single loss let the mapping lapse.
    #[tokio::test]
    async fn a_4s_lease_outlives_two_lost_renewals() {
        let gw = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gw.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        // Each exchange has a socket of its own: the first is answered, the
        // next two are lost, and the fourth is answered.
        let gateway = std::thread::spawn(move || {
            let mut exchanges = Vec::new();
            let mut granted = Vec::new();
            while granted.len() < 2 {
                let mut req = [0u8; 12];
                let (_, peer) = gw.recv_from(&mut req).unwrap();
                if exchanges.last() != Some(&peer) {
                    exchanges.push(peer);
                }
                if [2, 3].contains(&exchanges.len()) {
                    continue;
                }
                let mut resp = [0u8; 16];
                resp[1] = req[1] | 0x80;
                resp[4..8].copy_from_slice(&1000u32.to_be_bytes());
                resp[10..12].copy_from_slice(&40001u16.to_be_bytes());
                resp[12..16].copy_from_slice(&4u32.to_be_bytes());
                gw.send_to(&resp, peer).unwrap();
                if req[1] == UDP {
                    granted.push(Instant::now());
                }
            }
            (exchanges.len(), granted[1] - granted[0])
        });

        let (stop_tx, stop) = watch::channel(false);
        let monitor = tokio::spawn(renew_profile(
            Arc::new(ProfileRegistry::new(vec![loopback_entry(None, 40001)])),
            Arc::new(StateMap::new()),
            Arc::new(RecordingSink::new()) as Arc<dyn MetricsSink>,
            Arc::new(NatpmpForwarder::for_gateway_port(gw_port)) as Arc<dyn PortForwarder>,
            attached(),
            ProfileId::new("acct_a"),
            Duration::ZERO,
            stop,
        ));
        let (exchanges, between) = tokio::task::spawn_blocking(move || gateway.join().unwrap())
            .await
            .unwrap();
        stop_tx.send(true).unwrap();
        monitor.await.unwrap();
        assert_eq!(exchanges, 4, "the renewal, two lost, and the one answered");
        assert!(
            between < Duration::from_secs(4),
            "renewed {between:?} after the 4s lease was granted",
        );
    }

    /// A standard profile's shutdown deletes name its listen port, for UDP
    /// and for TCP: with internal port 0 they would be the delete-all, and
    /// take every other mapping the tunnel address holds.
    #[tokio::test]
    async fn shutdown_deletes_only_a_standard_profiles_own_mappings() {
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        let (gw_port, gateway) = fake_gateway(6891, Duration::ZERO, seen_tx);
        let entry = loopback_entry(Some(6891), 6891);

        let (shutdown_tx, shutdown) = broadcast::channel(1);
        let monitor = tokio::spawn(run_with(
            Arc::new(ProfileRegistry::new(vec![entry])),
            Arc::new(StateMap::new()),
            Arc::new(PromSink::new()),
            attached(),
            shutdown,
            NatpmpForwarder::for_gateway_port(gw_port),
        ));
        for opcode in [TCP, UDP] {
            let map = request(opcode, 6891, 6891, LEASE_SECS);
            assert_eq!(seen.recv().await, Some(map));
        }

        shutdown_tx.send(ShutdownReason::Test).unwrap();
        tokio::time::timeout(Duration::from_secs(10), monitor)
            .await
            .expect("the monitor returns after its releases")
            .unwrap();
        for opcode in [UDP, TCP] {
            let delete = request(opcode, 6891, 0, 0);
            assert_eq!(seen.recv().await, Some(delete));
        }
        gateway.join().unwrap();
        assert_eq!(seen.recv().await, None, "nothing else was sent");
    }

    /// Shutdown releases every live mapping, and does it off the runtime's
    /// workers. The test runs on a single-threaded runtime whose one worker
    /// also drives a ticker: were the release run inline — as it was before
    /// D13 moved it onto `spawn_blocking` — the ticker would stand still for
    /// the whole of the slow gateway's answers.
    #[tokio::test]
    async fn shutdown_releases_the_mappings_off_the_runtime_workers() {
        const RELEASE_DELAY: Duration = Duration::from_millis(200);
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        let (gw_port, gateway) = fake_gateway(40001, RELEASE_DELAY, seen_tx);
        let entry = loopback_entry(None, 40001);

        let (shutdown_tx, shutdown) = broadcast::channel(1);
        let monitor = tokio::spawn(run_with(
            Arc::new(ProfileRegistry::new(vec![entry])),
            Arc::new(StateMap::new()),
            Arc::new(PromSink::new()),
            attached(),
            shutdown,
            NatpmpForwarder::for_gateway_port(gw_port),
        ));
        // The first renewal runs at once: TCP, then UDP.
        assert_eq!(seen.recv().await, Some(request(TCP, 0, 1, LEASE_SECS)));
        assert_eq!(seen.recv().await, Some(request(UDP, 0, 1, LEASE_SECS)));

        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ticker = tokio::spawn({
            let ticks = ticks.clone();
            async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    ticks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        });

        shutdown_tx.send(ShutdownReason::Test).unwrap();
        let before = ticks.load(std::sync::atomic::Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(10), monitor)
            .await
            .expect("the monitor returns after its releases")
            .unwrap();
        let during = ticks.load(std::sync::atomic::Ordering::Relaxed) - before;
        ticker.abort();

        assert_eq!(seen.recv().await, Some(request(UDP, 0, 0, 0)));
        assert_eq!(seen.recv().await, Some(request(TCP, 0, 0, 0)));
        gateway.join().unwrap();
        // Two answers 200ms apart: some 40 ticks when the worker is free,
        // one or two when the release holds it.
        assert!(
            during >= 10,
            "the runtime's worker was held by the release: {during} ticks",
        );
    }

    /// A renewal that panics mid-run is seen when it dies, not at shutdown:
    /// logged at ERROR with its profile, and the monitor's `task_up` drops
    /// to 0, while the other profile's renewal keeps running. Against the
    /// monitor that only joined its renewals at shutdown, `task_up` stayed 1.
    #[tokio::test]
    async fn a_renewal_that_panics_drops_the_monitors_task_up_and_the_rest_run_on() {
        let log = crate::tracing_init::Buf::default();
        let (_handle, subscriber) =
            crate::tracing_init::for_tests(crate::config::LogLevel::Info, log.clone());
        let _guard = torrentd_engine::testing::set_subscriber(subscriber);
        let metrics = PromSink::new();
        metrics.set_gauge("task_up", 1.0, &[("task", "port_forward_monitor")]);
        let up = || {
            String::from_utf8(metrics.render())
                .unwrap()
                .lines()
                .find(|l| {
                    !l.starts_with('#')
                        && l.contains("task_up{")
                        && l.contains("task=\"port_forward_monitor\"")
                })
                .map(str::to_owned)
                .expect("task_up is exported")
        };

        let mut tasks = JoinSet::new();
        let mut renewing = HashMap::new();
        let healthy = tasks.spawn(std::future::pending::<()>());
        renewing.insert(healthy.id(), ProfileId::new("acct_a"));
        let dying = tasks.spawn(async { panic!("injected renewal panic") });
        renewing.insert(dying.id(), ProfileId::new("acct_b"));

        let (shutdown_tx, mut shutdown) = broadcast::channel(1);
        let watching = async {
            watch_renewals(&mut tasks, &renewing, &mut shutdown, &metrics).await;
        };
        let checked = async {
            for _ in 0..1_000 {
                if up().ends_with(" 0") {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let line = up();
            assert!(line.ends_with(" 0"), "{line}");
            shutdown_tx.send(ShutdownReason::Test).unwrap();
        };
        tokio::join!(watching, checked);

        assert!(!healthy.is_finished(), "the other renewal was left running");
        assert_eq!(tasks.len(), 1, "only the dead renewal was joined");
        let text = log.text();
        let died: serde_json::Value = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .find(|l: &serde_json::Value| {
                l["message"]
                    == "a profile's port-forward renewal died; its mapping is no longer renewed"
            })
            .unwrap_or_else(|| panic!("the dead renewal is logged: {text}"));
        assert_eq!(died["level"], "ERROR", "{died}");
        assert_eq!(died["profile_id"], "acct_b", "{died}");
        assert_eq!(died["task_panicked"], true, "{died}");
    }
}
