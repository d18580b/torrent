//! The gateway failures a VPN provider produces, against the real daemon
//! behind a real tunnel, NAT and kill switch: each test breaks the gateway,
//! or the way to it, and asserts that the metrics say so while it lasts, that
//! the daemon recovers by itself or by its supervisor's restart, and that
//! nothing left the tunnel throughout.

use super::*;

/// The second profile's link, addresses and transport port.
const TWO: &str = "two";
const WG_TWO: &str = "wg-two";
const TWO_TUNNEL: &str = "10.201.0.1";
const TWO_PEER_TUNNEL: &str = "10.201.0.2";
const TWO_WG_PORT: u16 = 51821;

const PORT_A: u16 = 40001;
const PORT_B: u16 = 40002;
const PORT_C: u16 = 40003;

/// What a [`Provider`] does with the next request it receives.
#[derive(Clone)]
struct Conduct {
    port: u16,
    lease: u32,
    /// Answers nothing, and maps nothing.
    silent: bool,
    /// The result code each protocol's mapping request is refused with, UDP's
    /// then TCP's; 0 grants it.
    refuse: [u8; 2],
    /// Added to the seconds the gateway has run, to make its epoch.
    epoch: u32,
    /// Answers no UDP request, and maps none.
    udp_silent: bool,
    /// How late an answer to a UDP request is, after the first.
    udp_late: Duration,
    /// How many milliseconds late each answer is, in turn.
    jitter: &'static [u64],
}

/// Each protocol's mapping as the provider holds it, UDP's then TCP's: the
/// port, and when it lapses.
type Held = [Option<(u16, Instant)>; 2];

/// A Proton-shaped gateway that keeps its leases as a real one does: a mapping
/// nobody renews lapses, and with it the forward through the NAT. [`Conduct`]
/// is what can be wrong with it.
struct Provider {
    conduct: Arc<Mutex<Conduct>>,
    held: Arc<Mutex<Held>>,
    /// The opcode of every mapping request and delete received.
    asked: Arc<Mutex<Vec<u8>>>,
}

impl Provider {
    /// Serving on [`PEER_TUNNEL`] from now, forwarding through [`internet`].
    fn start(peer: &Peer, lease: u32) -> Self {
        Self::serve(peer, PEER_TUNNEL, lease, Duration::ZERO, true)
    }

    /// Serving on `addr` after `late`, until when nothing is bound there and
    /// the kernel answers with port unreachable.
    fn serve(peer: &Peer, addr: &'static str, lease: u32, late: Duration, nat: bool) -> Self {
        let provider = Self {
            conduct: Arc::new(Mutex::new(Conduct {
                port: PORT_A,
                lease,
                silent: false,
                refuse: [0, 0],
                epoch: 1000,
                udp_silent: false,
                udp_late: Duration::ZERO,
                jitter: &[0],
            })),
            held: Arc::default(),
            asked: Arc::default(),
        };
        let (conduct, held) = (provider.conduct.clone(), provider.held.clone());
        let asked = provider.asked.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        peer.spawn(move || {
            if !late.is_zero() {
                tx.send(()).unwrap();
                thread::sleep(late);
            }
            let sock = UdpSocket::bind((addr, 5351)).expect("bind the gateway");
            sock.set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
            let _ = tx.send(());
            let started = Instant::now();
            let mut pending: Vec<(Instant, Vec<u8>, SocketAddr)> = Vec::new();
            let (mut answered, mut udp_answered) = (0usize, false);
            let mut buf = [0u8; 64];
            loop {
                let got = sock.recv_from(&mut buf);
                let now = Instant::now();
                for (slot, proto) in [(0, "udp"), (1, "tcp")] {
                    let lapsed = held.lock().unwrap()[slot].filter(|(_, until)| *until <= now);
                    if let Some((port, _)) = lapsed {
                        if nat {
                            unforward(proto, port);
                        }
                        held.lock().unwrap()[slot] = None;
                    }
                }
                if let Ok((12, from)) = got {
                    let c = conduct.lock().unwrap().clone();
                    asked.lock().unwrap().push(buf[1]);
                    let deaf = c.silent || (c.udp_silent && buf[1] == 1);
                    if !deaf && buf[0] == 0 && matches!(buf[1], 1 | 2) {
                        let slot = usize::from(buf[1] - 1);
                        let delete = buf[8..12] == [0; 4];
                        let proton = buf[4..8] == [0, 0, 0, 1];
                        let result = match (delete, proton) {
                            (true, _) => 0,
                            (false, true) => c.refuse[slot],
                            (false, false) => 2,
                        };
                        let granted = result == 0 && !delete;
                        if result == 0 {
                            let lease = Duration::from_secs(c.lease.into());
                            let mapped = granted.then(|| (c.port, now + lease));
                            let was = std::mem::replace(&mut held.lock().unwrap()[slot], mapped);
                            let (was, is) = (was.map(|m| m.0), mapped.map(|m| m.0));
                            let proto = ["udp", "tcp"][slot];
                            if nat && was != is {
                                was.into_iter().for_each(|p| unforward(proto, p));
                                is.into_iter().for_each(|p| forward(proto, p));
                            }
                        }
                        let epoch = c.epoch + started.elapsed().as_secs() as u32;
                        let (port, lease) = if granted { (c.port, c.lease) } else { (0, 0) };
                        let mut resp = vec![0, buf[1] | 0x80, 0, result];
                        resp.extend_from_slice(&epoch.to_be_bytes());
                        resp.extend_from_slice(&buf[4..6]);
                        resp.extend_from_slice(&port.to_be_bytes());
                        resp.extend_from_slice(&lease.to_be_bytes());
                        let late = c.jitter[answered % c.jitter.len()];
                        let mut due = now + Duration::from_millis(late);
                        if slot == 0 && udp_answered {
                            due += c.udp_late;
                        }
                        udp_answered |= slot == 0;
                        answered += 1;
                        pending.push((due, resp, from));
                    }
                }
                let now = Instant::now();
                pending.retain(|(due, resp, to)| {
                    let waits = *due > now;
                    if !waits {
                        let _ = sock.send_to(resp, *to);
                    }
                    waits
                });
            }
        });
        rx.recv().unwrap();
        provider
    }

    fn set(&self, change: impl FnOnce(&mut Conduct)) {
        change(&mut self.conduct.lock().unwrap());
    }

    /// Wait until both mappings have lapsed.
    fn lapsed(&self) {
        poll("the mappings to lapse", Duration::from_secs(20), || {
            (*self.held.lock().unwrap() == [None, None]).then_some(())
        });
    }

    /// The forward's gauges, TCP's then UDP's, having asserted that neither
    /// reads up without the mapping it stands for.
    ///
    /// What is held changes while they are read, so a mapping counts as held
    /// if it was before them, or is after, and had not lapsed before them.
    fn read_truly(&self) -> (f64, f64) {
        let (from, before) = (Instant::now(), *self.held.lock().unwrap());
        let (tcp, udp) = (up(PROFILE), udp_mapped());
        let after = *self.held.lock().unwrap();
        let held = [0, 1].map(|slot: usize| {
            let live = |m: Held| m[slot].is_some_and(|(_, until)| until > from);
            live(before) || live(after)
        });
        if tcp == 1.0 {
            assert!(held[1], "reads up with the TCP mapping lapsed");
            // Read down, this gauge is the last renewal's (#820).
            assert!(udp == 0.0 || held[0], "and UDP mapped with it lapsed");
        }
        (tcp, udp)
    }

    /// How many requests it was sent.
    fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    /// Wait until it was sent `n` requests from now.
    fn asked_again(&self, n: usize) {
        let before = self.asked();
        poll("the gateway to be asked", Duration::from_secs(60), || {
            (self.asked() >= before + n).then_some(())
        });
    }
}

/// Forward `port` through the NAT [`internet`] set up; in its namespace.
fn forward(proto: &str, port: u16) {
    sh(&format!(
        "nft 'add element inet nat forwards {{ {proto} . {port} : {TUNNEL} . {port} }}; \
              add element inet nat granted {{ {proto} . {port} }}'"
    ));
}

/// Undo [`forward`]. Nothing to undo is no failure: a server switch empties
/// the NAT under the provider.
fn unforward(proto: &str, port: u16) {
    for (kind, set) in [("map", "forwards"), ("set", "granted")] {
        let listed = sh(&format!("nft list {kind} inet nat {set}"));
        if listed.contains(&format!("{proto} . {port}")) {
            sh(&format!(
                "nft 'delete element inet nat {set} {{ {proto} . {port} }}'"
            ));
        }
    }
}

/// The profile's part of the configuration.
fn natpmp() -> String {
    format!("port_forward = \"natpmp\"\nport_forward_gateway = \"{PEER_TUNNEL}\"")
}

/// The series `name` of `profile`, with `more` labels, as scraped now.
fn of(profile: &str, name: &str, more: &str) -> f64 {
    let series = format!("torrentd_profile_{name}{{profile_id=\"{profile}\"{more}}}");
    metric(&series).unwrap_or_else(|| panic!("no series {series}"))
}

fn up(profile: &str) -> f64 {
    of(profile, "port_forward_up", "")
}

fn udp_mapped() -> f64 {
    of(PROFILE, "port_forward_udp_mapped", "")
}

fn failures(profile: &str, stage: &str) -> f64 {
    let stage = format!(",stage=\"{stage}\"");
    of(profile, "port_forward_failures_total", &stage)
}

fn port_changes() -> f64 {
    of(PROFILE, "forwarded_port_changes_total", "")
}

fn reboots() -> f64 {
    of(PROFILE, "vpn_gateway_reboots_total", "")
}

/// Wait until the forward reads up, over TCP and over UDP.
fn poll_up(what: &str, within: Duration) {
    poll(what, within, || {
        (up(PROFILE) == 1.0 && udp_mapped() == 1.0).then_some(())
    });
}

/// A gateway's fault is not the tunnel's: nothing is fenced for it.
fn assert_unfenced() {
    assert_eq!(listed_status(), "active");
    assert!(table_listed(), "the kill switch stands");
}

/// What the daemon runs against: a provider's namespace, and the outside.
struct Rig {
    dir: tempfile::TempDir,
    peer: Peer,
    outside: Peer,
    announced: Announced,
    base: (u64, u64),
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let peer = topology(dir.path());
        let outside = internet(&peer);
        let announced = outside_tracker(&outside);
        let base = peer.leaks();
        Self {
            dir,
            peer,
            outside,
            announced,
            base,
        }
    }

    /// Start the daemon, with a torrent, reachable on [`PORT_A`].
    fn daemon(&self) -> Daemon {
        let daemon = Daemon::start(self.dir.path(), &natpmp());
        add_magnet_outside();
        poll_up("the first renewal", Duration::from_secs(20));
        assert_reachable_on(&self.outside, &self.announced, 0, PORT_A);
        daemon
    }

    fn announces(&self) -> usize {
        self.announced.lock().unwrap().len()
    }

    /// The daemon recovers onto `port`: reported up, reachable, and announced
    /// past the first `since` announces. A port the tracker has been told is
    /// one the daemon owes it no announce of, so it is asked for that one.
    fn recovers_on(&self, since: usize, port: u16, within: Duration) {
        poll_up("the forward to read up again", within);
        if self.announced.lock().unwrap().last() == Some(&port) {
            prompt(IH);
        }
        assert_reachable_on(&self.outside, &self.announced, since, port);
        assert_eq!(profile()["forwarded_port"], port);
        assert_unfenced();
    }

    fn no_leak(&self, after: &str) {
        self.peer.assert_no_leak(self.base, after);
    }

    /// Start the daemon on a boot that ends by itself, as a failure, with its
    /// tunnel lowered and its log, at the default level, naming why.
    fn boot_fails(&self) {
        let cfg = write_config(self.dir.path(), &natpmp());
        let bin = std::path::Path::new(env!("CARGO_BIN_EXE_torrentd"));
        let mut daemon = Daemon::spawn(bin, self.dir.path(), &cfg);
        let status = poll("the boot to fail", Duration::from_secs(90), || {
            daemon.child.try_wait().unwrap()
        });
        assert!(!status.success(), "the boot exited {status}");
        assert!(!tunnel_standing(), "the failed boot lowered its tunnel");
        let text = std::fs::read_to_string(&daemon.log).unwrap();
        let why = "NAT-PMP negotiation failed at startup";
        log_line(&text, "why the boot failed", why);
    }

    fn stop(&self, mut daemon: Daemon) {
        daemon.stop();
        assert!(!table_listed(), "the kill switch table is removed on stop");
        self.no_leak("across the clean stop");
    }
}

/// Re-run `test`, of this module, in its own namespace ([`in_own_namespace`]).
fn inside(test: &str) -> bool {
    in_own_namespace(&format!("gateway_faults::{test}"))
}

/// The gateway answers nothing until its mappings have lapsed. The forward
/// reads down by then and nothing outside reaches the daemon, which goes on
/// asking; it comes back on the same port, then after a second silence on
/// another.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_gateway_silent_past_the_lease() {
    if !inside("vpn_netns_e2e_gateway_silent_past_the_lease") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 4);
    let daemon = rig.daemon();
    for port in [PORT_A, PORT_B] {
        let failed = failures(PROFILE, "renew");
        gw.set(|c| c.silent = true);
        gw.lapsed();
        assert_eq!(up(PROFILE), 0.0, "reads down once the mappings lapsed");
        assert!(failures(PROFILE, "renew") > failed);
        assert_unreachable_on(&rig.outside, PORT_A);
        gw.asked_again(8);
        assert_eq!(up(PROFILE), 0.0, "and for as long as the silence lasts");
        assert_unfenced();
        rig.no_leak("with the gateway silent past the lease");

        let since = rig.announces();
        gw.set(|c| (c.silent, c.port) = (false, port));
        rig.recovers_on(since, port, Duration::from_secs(20));
    }
    assert_unreachable_on(&rig.outside, PORT_A);
    assert_eq!(port_changes(), 1.0);
    assert_eq!(reboots(), 0.0, "silence is no reboot");
    rig.no_leak("across the silences");
    rig.stop(daemon);
}

/// At boot, a gateway that answers nothing for the whole negotiation ends the
/// boot, rather than the daemon seeding on a port that is not forwarded; the
/// restart a supervisor makes once it answers comes up.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_gateway_silent_at_boot() {
    if !inside("vpn_netns_e2e_gateway_silent_at_boot") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 4);
    gw.set(|c| c.silent = true);
    rig.boot_fails();
    assert!(gw.asked() >= 6, "over the whole startup schedule");
    rig.no_leak("with the gateway silent at boot");

    gw.set(|c| c.silent = false);
    let daemon = rig.daemon();
    rig.no_leak("across the restart");
    rig.stop(daemon);
}

/// At boot, nothing is bound to the gateway's port for the first seconds, as
/// while a provider restarts it, so each request is answered with an ICMP
/// port unreachable. That is an attempt lost and not the negotiation, and the
/// profile comes up in the same boot.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_gateway_starts_after_the_daemon() {
    if !inside("vpn_netns_e2e_gateway_starts_after_the_daemon") {
        return;
    }
    let rig = Rig::new();
    let began = Instant::now();
    let late = Duration::from_secs(8);
    let _gw = Provider::serve(&rig.peer, PEER_TUNNEL, 4, late, true);
    let daemon = rig.daemon();
    assert!(began.elapsed() >= late, "it came up before the gateway did");
    rig.no_leak("while the gateway's port was unreachable");
    rig.stop(daemon);
}

/// The way to the gateway goes during the boot's negotiation and comes back:
/// each request sent meanwhile fails in the send, with no route to send it by.
/// That too is an attempt lost and not the negotiation.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_no_route_to_the_gateway_during_boot() {
    if !inside("vpn_netns_e2e_no_route_to_the_gateway_during_boot") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 4);
    gw.set(|c| c.silent = true);
    let unreachable = format!("pref 1 to {PEER_TUNNEL} ipproto udp dport 5351 unreachable");
    let daemon = thread::scope(|s| {
        s.spawn(|| {
            // Sent at 0, 0.25, 0.75, 1.75, 3.75 and 7.75 s: the fourth and
            // the fifth find no route, and the sixth is answered.
            poll("the third request", Duration::from_secs(30), || {
                (gw.asked() >= 3).then_some(())
            });
            sh(&format!("ip rule add {unreachable}"));
            gw.set(|c| c.silent = false);
            thread::sleep(Duration::from_millis(4500));
            assert_eq!(gw.asked(), 3, "none reached it without a route");
            sh(&format!("ip rule del {unreachable}"));
        });
        rig.daemon()
    });
    rig.no_leak("while there was no route to the gateway");
    rig.stop(daemon);
}

/// The gateway refuses every mapping for lack of resources (result 4), past
/// the lease; then only UDP's; then, after a stop, every one at boot.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_gateway_out_of_resources() {
    if !inside("vpn_netns_e2e_gateway_out_of_resources") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 4);
    let daemon = rig.daemon();

    let failed = failures(PROFILE, "renew");
    gw.set(|c| c.refuse = [4, 4]);
    gw.lapsed();
    assert_eq!(up(PROFILE), 0.0, "reads down once the mappings lapsed");
    assert_unreachable_on(&rig.outside, PORT_A);
    let asked = gw.asked();
    thread::sleep(Duration::from_secs(12));
    let again = gw.asked() - asked;
    assert!((1..=4).contains(&again), "asked {again} times in 12 s");
    assert!(failures(PROFILE, "renew") >= failed + 2.0);
    assert_eq!(up(PROFILE), 0.0, "and for as long as the refusals last");
    assert_unfenced();
    rig.no_leak("with the gateway out of resources");
    let since = rig.announces();
    gw.set(|c| c.refuse = [0, 0]);
    rig.recovers_on(since, PORT_A, Duration::from_secs(20));

    gw.set(|c| c.refuse = [4, 0]);
    poll("the UDP mapping to lapse", Duration::from_secs(20), || {
        gw.held.lock().unwrap()[0].is_none().then_some(())
    });
    assert_eq!(udp_mapped(), 0.0);
    assert_eq!(up(PROFILE), 1.0, "TCP is mapped still");
    poll_ok("an outside peer over TCP", || {
        tcp_peer(&rig.outside, OUTSIDE_TCP, PORT_A)
    });
    let udp = utp_handshake(&rig.outside, PORT_A);
    assert_eq!(udp, Err(UNANSWERED.into()), "uTP reaches nothing");
    let since = rig.announces();
    gw.set(|c| c.refuse = [0, 0]);
    rig.recovers_on(since, PORT_A, Duration::from_secs(20));
    rig.stop(daemon);

    gw.set(|c| c.refuse = [4, 4]);
    let asked = gw.asked();
    rig.boot_fails();
    assert_eq!(gw.asked() - asked, 1, "the refusal of TCP ends it");
    rig.no_leak("with the gateway out of resources at boot");
    gw.set(|c| c.refuse = [0, 0]);
    let daemon = Daemon::start(rig.dir.path(), &natpmp());
    rig.recovers_on(0, PORT_A, Duration::from_secs(20));
    rig.stop(daemon);
}

/// Of each forty requests to the gateway thirteen are lost in the tunnel, in
/// two bursts: seven of the first ten, six of the second and none of the last
/// twenty. So are the last three of each ten of its answers, both alike in
/// every run. The answers are up to 400 ms late; halfway through the gateway
/// stops granting UDP. The
/// forward never reads up without the mappings it stands for, or down without
/// a renewal that failed. Nothing is moved, rebound or called a reboot by it,
/// and the daemon recovers once the link does.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_gateway_behind_loss_and_jitter() {
    if !inside("vpn_netns_e2e_gateway_behind_loss_and_jitter") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 4);
    let daemon = rig.daemon();
    // Of each forty requests, a burst that outlasts the lease, one let
    // through, and a burst that outlasts the lease that one was granted.
    let asked_lost = "numgen inc mod 40 { 3-9, 11-16 } counter name lost drop";
    let answers_lost = "numgen inc mod 10 { 7, 8, 9 } counter name lost drop";
    rig.peer.sh(&format!(
        "nft 'add table inet loss; add counter inet loss lost; \
              add chain inet loss in {{ type filter hook input priority 0; }}; \
              add chain inet loss out {{ type filter hook output priority 0; }}; \
              add rule inet loss in iifname wg-peer udp dport 5351 {asked_lost}; \
              add rule inet loss out oifname wg-peer udp sport 5351 {answers_lost}'"
    ));
    gw.set(|c| c.jitter = &[0, 400, 30, 150, 300, 0, 90]);
    let asked = gw.asked();
    let (mut read_up, mut read_down) = (0, 0);
    let began = Instant::now();
    let failed = failures(PROFILE, "renew");
    while began.elapsed() < Duration::from_secs(30) {
        // Loss alone seldom lets UDP lapse while TCP is held.
        if began.elapsed() > Duration::from_secs(15) {
            gw.set(|c| c.refuse = [4, 0]);
        }
        let (tcp, _) = gw.read_truly();
        if tcp == 1.0 {
            read_up += 1;
        } else {
            // The gateway may hold a mapping whose answer was lost.
            read_down += 1;
            let failed_now = failures(PROFILE, "renew");
            assert!(failed_now > failed, "reads down for a failed renewal");
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        read_up > 0 && read_down > 0,
        "the loss shows and is recovered from: up {read_up}, down {read_down}"
    );
    assert!(gw.asked() > asked, "some requests get through");
    assert_unfenced();
    let lost = rig.peer.sh("nft list counter inet loss lost");
    assert!(!lost.contains("packets 0 "), "and some do not: {lost}");
    let since = rig.announces();
    rig.peer.sh("nft delete table inet loss");
    gw.set(|c| (c.jitter, c.refuse) = (&[0], [0, 0]));
    rig.recovers_on(since, PORT_A, Duration::from_secs(30));
    assert_eq!(port_changes(), 0.0);
    assert_eq!(reboots(), 0.0, "a late answer is no reboot");
    assert_eq!(failures(PROFILE, "rebind"), 0.0);
    rig.no_leak("across the loss and jitter");
    rig.stop(daemon);
}

/// The mappings lapse, and the gateway then answers for TCP alone, in 150 ms.
/// With nothing left to hurry for, the renewal's wait for UDP could outlast
/// the TCP mapping it had just been granted, and the forward read up as that
/// lapsed. It reads up only while the mapping stands, and does read up.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_gateway_silent_on_udp_after_a_lapse() {
    if !inside("vpn_netns_e2e_gateway_silent_on_udp_after_a_lapse") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 4);
    let daemon = rig.daemon();
    gw.set(|c| c.silent = true);
    gw.lapsed();
    assert_eq!(up(PROFILE), 0.0, "reads down once the mappings lapsed");
    gw.set(|c| (c.silent, c.udp_silent, c.jitter) = (false, true, &[150]));
    let (mut read_up, began) = (0, Instant::now());
    while began.elapsed() < Duration::from_secs(25) {
        read_up += usize::from(gw.read_truly().0 == 1.0);
        thread::sleep(Duration::from_millis(10));
    }
    assert!(read_up > 0, "TCP is mapped meanwhile");
    assert_unfenced();
    let since = rig.announces();
    gw.set(|c| (c.udp_silent, c.jitter) = (false, &[0]));
    rig.recovers_on(since, PORT_A, Duration::from_secs(20));
    rig.no_leak("with UDP unanswered");
    rig.stop(daemon);
}

/// The negotiation's answers are prompt, and the first renewal's UDP ones
/// 3.4 s late, each carrying the epoch of when it was asked. The gateway did
/// not restart: the pair is asked for once, and no reboot is counted.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_gateway_late_answers_are_no_reboot() {
    if !inside("vpn_netns_e2e_gateway_late_answers_are_no_reboot") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 60);
    gw.set(|c| c.udp_late = Duration::from_millis(3400));
    let daemon = Daemon::start(rig.dir.path(), &natpmp());
    poll("the first renewal", Duration::from_secs(30), || {
        (of(PROFILE, "port_forward_renewals_total", "") >= 1.0).then_some(())
    });
    assert_eq!(reboots(), 0.0, "a late answer is no reboot");
    assert_eq!(udp_mapped(), 1.0, "and it is waited for");
    let asked = gw.asked.lock().unwrap().clone();
    let tcp = asked.iter().filter(|op| **op == 2).count();
    assert_eq!(tcp, 2, "the negotiation's and one renewal's: {asked:?}");
    rig.no_leak("with the answers late");
    rig.stop(daemon);
}

/// The provider moves the profile to another server behind the same endpoint
/// and tunnel addresses: no WireGuard session, no mapping, another port, and
/// an epoch ahead of the old server's, so that no reboot shows. The tunnel
/// handshakes again and the daemon follows.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_server_switch_that_keeps_the_address() {
    if !inside("vpn_netns_e2e_server_switch_that_keeps_the_address") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 4);
    let daemon = rig.daemon();
    let since = rig.announces();
    let ours = sh(&format!("wg show {WG} public-key"));
    let key = rig.dir.path().join("peer.key");
    gw.set(|c| c.silent = true);
    rig.peer.sh(&format!(
        "ip link del wg-peer; \
         nft flush map inet nat forwards; nft flush set inet nat granted; \
         ip link add wg-peer type wireguard; \
         wg set wg-peer private-key {} listen-port {WG_PEER_PORT} \
             peer {ours} allowed-ips {TUNNEL}/32,{TUNNEL_V6}/128; \
         ip addr add {PEER_TUNNEL}/24 dev wg-peer; \
         ip -6 addr add {PEER_TUNNEL_V6}/64 dev wg-peer nodad; ip link set wg-peer up",
        key.display()
    ));
    gw.lapsed();
    assert_eq!(up(PROFILE), 0.0, "the old server's mapping is gone");
    gw.set(|c| (c.silent, c.port, c.epoch) = (false, PORT_B, 900_000));
    // WireGuard gives an unanswered session 15 s before it handshakes again.
    rig.recovers_on(since, PORT_B, Duration::from_secs(60));
    assert_unreachable_on(&rig.outside, PORT_A);
    assert_eq!(port_changes(), 1.0);
    assert_eq!(reboots(), 0.0, "an epoch ahead is no reboot");
    rig.no_leak("across the server switch");
    rig.stop(daemon);
}

/// The host is suspended: the daemon does not run while the gateway's clock
/// goes on an hour, its mappings lapse and the port goes elsewhere. Once it
/// runs again the daemon finds its new port.
///
/// A stopped process stands in for the suspended host. Its monotonic clock
/// runs on meanwhile, where a suspended host's does not: a host resumed with
/// half a lease still to wait for renews that much later, which this does not
/// show.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_suspended_past_the_lease() {
    if !inside("vpn_netns_e2e_suspended_past_the_lease") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 4);
    let daemon = rig.daemon();
    sh(&format!("kill -STOP {}", daemon.child.id()));
    gw.lapsed();
    assert_unreachable_on(&rig.outside, PORT_A);
    gw.set(|c| (c.epoch, c.port) = (c.epoch + 3600, PORT_B));
    thread::sleep(LEAK_WINDOW);
    rig.no_leak("with the daemon suspended");
    let since = rig.announces();
    sh(&format!("kill -CONT {}", daemon.child.id()));
    poll(
        "the daemon to follow the port",
        Duration::from_secs(20),
        || (port_changes() == 1.0).then_some(()),
    );
    rig.recovers_on(since, PORT_B, Duration::from_secs(20));
    assert_unreachable_on(&rig.outside, PORT_A);
    assert_eq!(reboots(), 0.0, "an epoch ahead is no reboot");
    rig.no_leak("across the suspend");
    rig.stop(daemon);
}

/// The provider's endpoint roams: the server answers from another address and
/// the old one is dead. WireGuard follows by itself; the kill switch lets the
/// tunnel's datagrams out to the old endpoint alone until its watch reads the
/// new one, when the forward, down until then, comes back.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_endpoint_roams() {
    if !inside("vpn_netns_e2e_endpoint_roams") {
        return;
    }
    const ROAMED: &str = "10.9.0.3";
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 4);
    let daemon = rig.daemon();
    let since = rig.announces();
    let ours = sh(&format!("wg show {WG} public-key"));
    let port = sh(&format!("wg show {WG} listen-port"));
    rig.peer.sh(&format!(
        "nft 'add table inet gone; \
              add chain inet gone in {{ type filter hook input priority 0; }}; \
              add chain inet gone out {{ type filter hook output priority 0; }}; \
              add rule inet gone in ip daddr {PEER_V4} udp dport {WG_PEER_PORT} drop; \
              add rule inet gone out ip saddr {PEER_V4} udp sport {WG_PEER_PORT} drop'; \
         ip addr add {ROAMED}/24 dev veth-peer; \
         ip route change 10.9.0.0/24 dev veth-peer src {ROAMED}; \
         wg set wg-peer peer {ours} endpoint {HOST_V4}:{port}"
    ));
    poll(
        "the link to follow its peer",
        Duration::from_secs(20),
        || {
            in_peer(&rig.peer, || {
                let sock = UdpSocket::bind((PEER_TUNNEL, 0)).unwrap();
                let _ = sock.send_to(b"x", (TUNNEL, 9));
            });
            sh(&format!("wg show {WG} endpoints"))
                .contains(ROAMED)
                .then_some(())
        },
    );
    gw.lapsed();
    assert_eq!(up(PROFILE), 0.0, "reads down while the tunnel carries none");
    rig.no_leak("with the tunnel's datagrams dropped");
    rig.recovers_on(since, PORT_A, WATCH_BOUND + Duration::from_secs(20));
    assert_eq!(port_changes(), 0.0);
    let lost = metric("torrentd_kill_switch_lost_total{outcome=\"lost\"}");
    assert_eq!(lost, Some(0.0));
    rig.no_leak("across the roam");
    rig.stop(daemon);
}

/// Two NAT-PMP profiles on two tunnels and gateways. The second's gateway
/// hands it the first's port, which it does not bind; the first's then goes
/// silent, which the second does not feel.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_two_natpmp_profiles() {
    if !inside("vpn_netns_e2e_two_natpmp_profiles") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let peer = topology(p);
    let key = sh("wg genkey");
    let ours = sh(&format!("echo {key} | wg pubkey"));
    let theirs = peer.sh("wg show wg-peer public-key");
    peer.sh(&format!(
        "ip link add wg-peer-two type wireguard; \
         wg set wg-peer-two private-key {} listen-port {TWO_WG_PORT} \
             peer {ours} allowed-ips {TWO_TUNNEL}/32; \
         ip addr add {TWO_PEER_TUNNEL}/24 dev wg-peer-two; ip link set wg-peer-two up; \
         nft insert rule inet leak watch iifname veth-peer udp dport {TWO_WG_PORT} return",
        p.join("peer.key").display()
    ));
    std::fs::write(
        format!("/etc/wireguard/{WG_TWO}.conf"),
        format!(
            "[Interface]\nPrivateKey = {key}\nAddress = {TWO_TUNNEL}/32\n\n\
             [Peer]\nPublicKey = {theirs}\nEndpoint = {PEER_V4}:{TWO_WG_PORT}\n\
             AllowedIPs = 0.0.0.0/0, ::/0\n"
        ),
    )
    .unwrap();
    let base = peer.leaks();
    let one = Provider::serve(&peer, PEER_TUNNEL, 4, Duration::ZERO, false);
    let two = Provider::serve(&peer, TWO_PEER_TUNNEL, 4, Duration::ZERO, false);
    two.set(|c| c.port = PORT_B);
    let mut daemon = Daemon::start(
        p,
        &format!(
            "{}\n\
             [[profile]]\n\
             id = \"{TWO}\"\n\
             network = \"vpn\"\n\
             vpn_type = \"wireguard\"\n\
             vpn_config = \"/etc/wireguard/{WG_TWO}.conf\"\n\
             vpn_interface = \"{WG_TWO}\"\n\
             identity = \"custom\"\npeer_fingerprint = \"-qB5310-\"\n\
             user_agent = \"qBittorrent/5.3.1\"\n\
             allowed_tracker_domains = [\"{TWO_PEER_TUNNEL}\"]\n\
             port_forward = \"natpmp\"\n\
             port_forward_gateway = \"{TWO_PEER_TUNNEL}\"",
            natpmp()
        ),
    );
    let reaches = |addr: &str, port: u16| {
        let to: SocketAddr = format!("{addr}:{port}").parse().unwrap();
        in_peer(&peer, move || {
            TcpStream::connect_timeout(&to, Duration::from_secs(1)).is_ok()
        })
    };
    let both = |what: &str, first: u16, second: u16| {
        poll(what, Duration::from_secs(40), || {
            (up(PROFILE) == 1.0
                && up(TWO) == 1.0
                && of(PROFILE, "forwarded_port", "") == f64::from(first)
                && of(TWO, "forwarded_port", "") == f64::from(second)
                && reaches(TUNNEL, first)
                && reaches(TWO_TUNNEL, second))
            .then_some(())
        });
    };
    both("both profiles to come up", PORT_A, PORT_B);

    two.set(|c| c.port = PORT_A);
    poll(
        "the taken port to be refused",
        Duration::from_secs(20),
        || (failures(TWO, "port_taken") >= 2.0).then_some(()),
    );
    assert_eq!(up(TWO), 0.0);
    assert!(!reaches(TWO_TUNNEL, PORT_A), "the first profile's port");
    assert_eq!(of(TWO, "forwarded_port", ""), f64::from(PORT_B));
    assert_eq!(up(PROFILE), 1.0, "the first profile is untouched");
    assert_eq!(failures(PROFILE, "port_taken"), 0.0);
    two.set(|c| c.port = PORT_C);
    both("the second profile to move on", PORT_A, PORT_C);

    let failed = failures(TWO, "renew");
    one.set(|c| c.silent = true);
    one.lapsed();
    one.asked_again(4);
    assert_eq!(up(PROFILE), 0.0);
    assert_eq!(up(TWO), 1.0, "the first gateway's silence is not its own");
    assert_eq!(failures(TWO, "renew"), failed);
    assert!(reaches(TWO_TUNNEL, PORT_C));
    one.set(|c| c.silent = false);
    both("the first profile to come back", PORT_A, PORT_C);

    peer.assert_no_leak(base, "across two profiles' gateways");
    daemon.stop();
    peer.assert_no_leak(base, "across the clean stop");
}

/// The daemon is killed with its lease live, so the gateway goes on forwarding
/// to a port nothing listens on. The restart finds the mapping again and is
/// reachable on it; killed again, and the port moved meanwhile, it follows.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_killed_with_a_live_lease() {
    if !inside("vpn_netns_e2e_killed_with_a_live_lease") {
        return;
    }
    let rig = Rig::new();
    let gw = Provider::start(&rig.peer, 60);
    let mut daemon = rig.daemon();
    for port in [PORT_A, PORT_B] {
        let held = *gw.held.lock().unwrap();
        daemon.crash();
        assert!(
            held.iter().all(|m| m.is_some_and(|m| m.1 > Instant::now())),
            "both mappings outlive the daemon: {held:?}"
        );
        assert_unreachable_on(&rig.outside, PORT_A);
        let now = *gw.held.lock().unwrap();
        assert_eq!(now, held, "which released neither");
        assert!(table_listed(), "the kill switch outlives it too");
        rig.no_leak("with the daemon killed");

        let since = rig.announces();
        gw.set(|c| c.port = port);
        daemon = Daemon::start(rig.dir.path(), &natpmp());
        let tracker = format!("http://{OUTSIDE_TRACKER}:{TRACKER_PORT}/announce");
        let (code, body) = add_magnet_to(IH, &tracker);
        assert!(matches!(code, 200 | 201 | 409), "{code}: {body}");
        rig.recovers_on(since, port, Duration::from_secs(20));
        assert_eq!(reboots(), 0.0, "a restart is not the gateway's");
    }
    assert_unreachable_on(&rig.outside, PORT_A);
    rig.no_leak("across the kills");
    rig.stop(daemon);
}
