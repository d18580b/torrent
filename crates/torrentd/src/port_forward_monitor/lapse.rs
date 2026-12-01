//! What a profile's forward reads when its TCP lease ends: down, whether or
//! not a renewal is on the wire, and whatever that renewal was granted by the
//! time it ended.

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;
use torrentd_engine::MetricsSink;
use tracing::warn;

use crate::profile_registry::ForwardedLease;
use crate::profile_registry::ProfileEntry;
use crate::profile_registry::ProfileHealth;

/// How long before a lease ends the forward reads down. The gauge is lowered
/// by a task, which a loaded host runs late, and no renewal sent in the last
/// [`super::MIN_RETRY_INTERVAL`] of a lease is one to count on.
const MARGIN: Duration = super::MIN_RETRY_INTERVAL;

/// When the forward must read down unless it is renewed by then. A lease of
/// [`MARGIN`] or less never reads up.
fn lapses_at(lease: ForwardedLease) -> Instant {
    lease.tcp.checked_sub(MARGIN).unwrap_or(lease.tcp)
}

/// Whether a forward this healthy reads up: the last renewal left it so, and
/// the TCP lease it was granted has not lapsed. A lease that is not known is
/// taken to stand.
pub(super) fn reads_up(h: &ProfileHealth) -> bool {
    h.port_forward_ok && stands(h)
}

fn stands(h: &ProfileHealth) -> bool {
    h.forwarded_lease
        .is_none_or(|lease| Instant::now() < lapses_at(lease))
}

/// Publish what the forward reads as the monitor starts, which is what the
/// boot left of it. UDP is mapped where its lease is the pair's: one that ends
/// before TCP's is what an earlier exchange mapped and the last did not.
pub(super) fn seed_up(e: &ProfileEntry, metrics: &dyn MetricsSink) {
    let h = e.health();
    let up = reads_up(&h);
    if up {
        let udp = h
            .forwarded_lease
            .is_some_and(|l| l.udp.is_some_and(|udp| udp >= l.tcp));
        super::record_udp(metrics, &[("profile_id", e.id().as_str())], udp);
    }
    set(e, metrics, up);
}

/// Record that a renewal ended without the forward: the gateway did not grant
/// it, or the session was not confirmed listening on it.
pub(super) fn record_down(e: &ProfileEntry, metrics: &dyn MetricsSink) {
    set(e, metrics, false);
}

/// Record that a renewal succeeded: the forward reads up, unless what it was
/// granted, which [`super::record_lease`] has recorded, lapsed before it ended.
pub(super) fn record_renewed(e: &ProfileEntry, metrics: &dyn MetricsSink) {
    if stands(&e.health()) {
        set(e, metrics, true);
    } else {
        record_lapse(e, metrics);
    }
}

/// `work`, the forward reading down from when its lease ends, should that come
/// first. Nothing but `work` may renew `e` meanwhile.
pub(super) async fn watched<T>(
    e: &ProfileEntry,
    metrics: &dyn MetricsSink,
    work: impl Future<Output = T>,
) -> T {
    let h = e.health();
    let ends = h.forwarded_lease.filter(|_| h.port_forward_ok);
    let mut work = std::pin::pin!(work);
    if let Some(lease) = ends {
        tokio::select! {
            biased;
            out = &mut work => return out,
            () = tokio::time::sleep_until(lapses_at(lease)) => record_lapse(e, metrics),
        }
    }
    work.await
}

fn record_lapse(e: &ProfileEntry, metrics: &dyn MetricsSink) {
    set(e, metrics, false);
    warn!(
        target: "torrentd::port_forward_monitor",
        profile_id = %e.id(),
        "the NAT-PMP lease ended before a renewal held it; the port is not forwarded until one \
         does, and nothing is paused for it",
    );
}

/// The gauge and the health the API reports say the same. A forward that reads
/// down maps nothing over UDP; its gauge is lowered second and raised first,
/// so that no scrape in between shows a forward up over TCP alone.
fn set(e: &ProfileEntry, metrics: &dyn MetricsSink, up: bool) {
    let labels = [("profile_id", e.id().as_str())];
    metrics.set_gauge(
        "profile_port_forward_up",
        if up { 1.0 } else { 0.0 },
        &labels,
    );
    if !up {
        super::record_udp(metrics, &labels, false);
    }
    e.update_health(|h| h.port_forward_ok = up);
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::watch;
    use torrentd_engine::metrics::MetricCall;
    use torrentd_engine::GatewayEpoch;
    use torrentd_engine::MapResult;
    use torrentd_engine::MockEngine;
    use torrentd_engine::MockForwarder;
    use torrentd_engine::PortForwardError;
    use torrentd_engine::PortForwarder;
    use torrentd_engine::PortMapRequest;
    use torrentd_engine::RecordingSink;

    use super::super::tests::attached;
    use super::super::tests::free;
    use super::super::tests::natpmp_entry;
    use super::super::tests::unfenced;
    use super::super::*;
    use super::Instant;
    use super::*;

    /// Every value the up gauge was set to, in turn.
    fn ups(sink: &RecordingSink) -> Vec<f64> {
        sink.calls()
            .into_iter()
            .filter_map(|c| match c {
                MetricCall::SetGauge { name, value, .. } if name == "profile_port_forward_up" => {
                    Some(value)
                }
                _ => None,
            })
            .collect()
    }

    fn leased(left: Duration) -> (ProfileEntry, Arc<MockEngine>) {
        let (entry, engine) = natpmp_entry("acct_a", 6881);
        let until = Instant::now() + left;
        entry.update_health(|h| {
            h.forwarded_lease = Some(ForwardedLease {
                tcp: until,
                udp: None,
            });
        });
        (entry, engine)
    }

    /// Grants a lease of `secs`, `late` after it is asked for, noting what the
    /// up gauge read by then.
    #[derive(Debug)]
    struct Late {
        late: Duration,
        secs: u32,
        sink: Arc<RecordingSink>,
        read: std::sync::Mutex<Vec<f64>>,
    }

    impl PortForwarder for Late {
        fn map(&self, _: &PortMapRequest) -> Result<MapResult, PortForwardError> {
            std::thread::sleep(self.late);
            *self.read.lock().unwrap() = ups(&self.sink);
            Ok(MapResult {
                port: 6881,
                epoch: GatewayEpoch::answering(std::time::Instant::now(), 1000),
                udp_mapped: false,
                udp_unanswered: true,
                lifetime_secs: self.secs,
            })
        }
    }

    /// Run the renewal loop of `entry` against `fwd` until `sink`'s up gauge
    /// has been set `n` times, and return what to.
    async fn loop_until(
        entry: ProfileEntry,
        fwd: Arc<dyn PortForwarder>,
        sink: &Arc<RecordingSink>,
        n: usize,
    ) -> Vec<f64> {
        let (stop_tx, stop) = watch::channel(false);
        let renewing = tokio::spawn(renew_profile(
            Arc::new(ProfileRegistry::new(vec![entry])),
            Arc::new(StateMap::new()),
            sink.clone() as Arc<dyn MetricsSink>,
            fwd,
            attached(),
            ProfileId::new("acct_a"),
            Duration::ZERO,
            stop,
        ));
        for _ in 0..1000 {
            if ups(sink).len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        stop_tx.send(true).unwrap();
        renewing.await.unwrap();
        ups(sink)
    }

    /// A renewal that took longer than the lease it was granted leaves nothing
    /// forwarded, and the next one is prompt. It read up.
    #[tokio::test]
    async fn a_renewal_that_outlasts_its_lease_does_not_read_up() {
        let sink = Arc::new(RecordingSink::new());
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let fwd: Arc<dyn PortForwarder> = Arc::new(Late {
            late: Duration::from_millis(1100),
            secs: 1,
            sink: sink.clone(),
            read: Default::default(),
        });
        let next = renew_once(&entry, &*sink, &fwd, &attached(), free, unfenced).await;
        assert_eq!(ups(&sink), [0.0]);
        assert!(!entry.health().port_forward_ok);
        assert_eq!(next.delay, MIN_RETRY_INTERVAL);
    }

    /// The lease ends while a renewal waits for its answer. It read up until
    /// the renewal had failed.
    #[tokio::test]
    async fn a_lease_that_ends_during_a_renewal_reads_down_meanwhile() {
        let sink = Arc::new(RecordingSink::new());
        let (entry, _) = leased(Duration::from_millis(500));
        let fwd = Arc::new(Late {
            late: Duration::from_millis(1500),
            secs: 60,
            sink: sink.clone(),
            read: Default::default(),
        });
        let ups = loop_until(entry, fwd.clone(), &sink, 2).await;
        assert_eq!(*fwd.read.lock().unwrap(), [0.0], "during the renewal");
        assert_eq!(ups, [0.0, 1.0], "and up with the new lease");
    }

    /// A lease of a second ends before its renewal is due, and reads down in
    /// between.
    #[tokio::test]
    async fn a_lease_that_ends_between_renewals_reads_down() {
        let sink = Arc::new(RecordingSink::new());
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let fwd = MockForwarder::new();
        fwd.push_ok_lifetime(6881, 1);
        fwd.push_ok_lifetime(6881, 60);
        let ups = loop_until(entry, Arc::new(fwd), &sink, 3).await;
        assert_eq!(ups, [1.0, 0.0, 1.0]);
    }

    /// The margin is from the end of the TCP lease: UDP's standing longer is
    /// nothing to read up for.
    #[tokio::test(start_paused = true)]
    async fn a_forward_reads_up_until_the_margin_before_its_tcp_lease_ends() {
        let (entry, _) = leased(Duration::from_secs(4));
        let h = entry.health();
        tokio::time::advance(Duration::from_millis(3749)).await;
        assert!(reads_up(&h));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(!reads_up(&h));

        let (entry, _) = natpmp_entry("acct_a", 6881);
        assert!(reads_up(&entry.health()), "no lease is known");
        entry.update_health(|h| h.port_forward_ok = false);
        assert!(!reads_up(&entry.health()), "the last renewal failed");
    }

    /// The monitor starts from what the boot left: a forward whose refresh
    /// failed, or whose lease ended meanwhile, does not read up until renewed.
    #[tokio::test]
    async fn the_monitor_starts_a_lapsed_forward_down() {
        let (refused, _) = leased(Duration::from_secs(60));
        refused.update_health(|h| h.port_forward_ok = false);
        let (lapsed, _) = leased(Duration::ZERO);
        let (held, _) = leased(Duration::from_secs(60));
        for (entry, up) in [(refused, 0), (lapsed, 0), (held, 1)] {
            let sink = Arc::new(PromSink::new());
            let (_shutdown_tx, shutdown) = broadcast::channel(1);
            let monitor = run_with(
                Arc::new(ProfileRegistry::new(vec![entry])),
                Arc::new(StateMap::new()),
                sink.clone(),
                attached(),
                shutdown,
                NatpmpForwarder::new(),
            );
            // Polled once, on a runtime of one thread: it has seeded the
            // gauge, and no renewal it spawned has run.
            tokio::select! {
                biased;
                () = monitor => panic!("it runs until shutdown"),
                () = std::future::ready(()) => {}
            }
            let rendered = String::from_utf8(sink.render()).unwrap();
            let line = format!("torrentd_profile_port_forward_up{{profile_id=\"acct_a\"}} {up}");
            assert!(rendered.lines().any(|l| l == line), "want {line}");
        }
    }

    /// The gauges as last set, TCP's then UDP's, and never a UDP-only gap
    /// between the two on the way down, which reads as a partial mapping.
    fn both(sink: &RecordingSink) -> (f64, f64) {
        let (mut up, mut udp) = (f64::NAN, f64::NAN);
        for c in sink.calls() {
            match c {
                MetricCall::SetGauge { name, value, .. } if name == "profile_port_forward_up" => {
                    up = value;
                }
                MetricCall::SetGauge { name, value, .. }
                    if name == "profile_port_forward_udp_mapped" =>
                {
                    assert!(value == 1.0 || up != 1.0, "UDP lowered with the forward up");
                    udp = value;
                }
                _ => {}
            }
        }
        (up, udp)
    }

    /// One renewal of a session that listens on its port, with no alert loop
    /// to confirm a rebind.
    fn renew(
        e: &ProfileEntry,
        fwd: &MockForwarder,
        sink: &RecordingSink,
        taken: &BTreeSet<u16>,
    ) -> bool {
        let listen = ListenEvents::with_probe(|_, _| Ok(true));
        refresh_with(e, fwd, sink, taken, &listen)
    }

    /// However a renewal ends with the forward down, nothing is mapped over
    /// UDP either. The gauge kept what the last successful renewal found.
    #[tokio::test]
    async fn a_failed_renewal_lowers_the_udp_gauge() {
        let sink = RecordingSink::new();
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let fwd = MockForwarder::new();
        fwd.push_ok(6881);
        fwd.push_err(PortForwardError::Gateway(3));
        let free = BTreeSet::new();
        assert!(renew(&entry, &fwd, &sink, &free));
        assert_eq!(both(&sink), (1.0, 1.0));
        assert!(!renew(&entry, &fwd, &sink, &free));
        assert_eq!(both(&sink), (0.0, 0.0));

        // Renewed, onto a port another profile holds; and onto one that
        // nothing can confirm a rebind to yet.
        for taken in [BTreeSet::from([40001]), BTreeSet::new()] {
            let sink = RecordingSink::new();
            let (entry, _) = natpmp_entry("acct_a", 6881);
            let fwd = MockForwarder::with_ports([6881, 40001]);
            assert!(renew(&entry, &fwd, &sink, &taken));
            assert!(!renew(&entry, &fwd, &sink, &taken));
            assert_eq!(both(&sink), (0.0, 0.0));
        }
    }

    /// The gauge outlived the mapping where no renewal ended at all: while one
    /// waited past the lease, and on a fenced profile, which is not renewed.
    #[tokio::test]
    async fn a_lapsed_lease_lowers_the_udp_gauge() {
        let sink = Arc::new(RecordingSink::new());
        let (entry, _) = natpmp_entry("acct_a", 6881);
        let fwd = MockForwarder::new();
        fwd.push_ok_lifetime(6881, 1);
        let free = BTreeSet::new();
        assert!(renew(&entry, &fwd, &sink, &free));
        assert_eq!(both(&sink), (1.0, 1.0));
        entry.update_health(|h| h.status = ProfileStatus::VpnDown);
        loop_until(entry, Arc::new(fwd), &sink, 2).await;
        assert_eq!(both(&sink), (0.0, 0.0));
    }

    /// The gauge is there from the boot, so an alert on it needs no renewal
    /// first: what the negotiation mapped, and 0 where the forward is down.
    #[tokio::test]
    async fn the_monitor_starts_from_what_the_boot_mapped_over_udp() {
        let until = Instant::now() + Duration::from_secs(60);
        let earlier = until - Duration::from_secs(30);
        for (udp, ok, want) in [
            (Some(until), true, (1.0, 1.0)),
            (None, true, (1.0, 0.0)),
            // The last renewal was answered for TCP alone.
            (Some(earlier), true, (1.0, 0.0)),
            (Some(until), false, (0.0, 0.0)),
        ] {
            let (entry, _) = natpmp_entry("acct_a", 6881);
            entry.update_health(|h| {
                h.forwarded_lease = Some(ForwardedLease { tcp: until, udp });
                h.port_forward_ok = ok;
            });
            let sink = RecordingSink::new();
            seed_up(&entry, &sink);
            assert_eq!(both(&sink), want, "udp {udp:?}, ok {ok}");
        }
    }

    /// A fenced profile is not renewed, and its mapping goes as its lease ends
    /// all the same: it reads down then, having been asked for nothing.
    #[tokio::test]
    async fn a_fenced_profiles_lease_reads_down_when_it_ends() {
        let sink = Arc::new(RecordingSink::new());
        let (entry, _) = leased(Duration::from_millis(500));
        entry.update_health(|h| h.status = ProfileStatus::VpnDown);
        let fwd = MockForwarder::new();
        let ups = loop_until(entry, Arc::new(fwd.clone()), &sink, 1).await;
        assert_eq!(ups, [0.0]);
        assert!(fwd.calls().is_empty(), "a fenced profile was renewed");
    }
}
