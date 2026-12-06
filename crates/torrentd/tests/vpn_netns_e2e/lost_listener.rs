//! A NAT-PMP profile whose session does not listen on its forwarded port.

use super::*;

/// The forwarded port is held by another socket when the daemon starts, so
/// the profile's session, one of two, comes up listening on nothing. Every
/// renewal answers the same port, and none may read as up: the daemon reports
/// the forward down for as long as the port is held, and once it is free
/// reopens the listener by itself.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_natpmp_reopens_a_lost_listener() {
    if !in_own_namespace("lost_listener::vpn_netns_e2e_natpmp_reopens_a_lost_listener") {
        return;
    }
    const PORT: u16 = 40001;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let peer = topology(p);
    let base = peer.leaks();
    let _gw = Gateway::start(&peer, PORT);
    let holder = TcpListener::bind(("0.0.0.0", PORT)).expect("hold the port");

    // A second session, so the failed listen is not fatal: a host one, which
    // the kill switch does not allow beside it.
    let cfg = write_config(
        p,
        &format!(
            "port_forward = \"natpmp\"\n\
             port_forward_gateway = \"{PEER_TUNNEL}\"\n\
             [[profile]]\n\
             id = \"local\"\n\
             network = \"host\"\n\
             listen_interfaces = \"127.0.0.1:6899\"\n\
             identity = \"custom\"\npeer_fingerprint = \"-qB5310-\"\n\
             user_agent = \"qBittorrent/5.3.1\""
        ),
    );
    let text = std::fs::read_to_string(&cfg).unwrap();
    let off = text.replace("network_kill_switch = true", "network_kill_switch = false");
    std::fs::write(&cfg, off).unwrap();
    let mut daemon = Daemon::spawn(
        std::path::Path::new(env!("CARGO_BIN_EXE_torrentd")),
        p,
        &cfg,
    );
    poll(
        "the profile to come up on its tunnel",
        Duration::from_secs(60),
        || {
            if let Some(status) = daemon.child.try_wait().unwrap() {
                panic!("the daemon exited {status} before its profile came up");
            }
            try_http("GET", "/metrics", None)
                .ok()
                .filter(|(code, _)| *code == 200)
                .map(drop)
        },
    );
    let label = format!("{{profile_id=\"{PROFILE}\"}}");
    let up = format!("torrentd_profile_port_forward_up{label}");
    let renewals = format!("torrentd_profile_port_forward_renewals_total{label}");
    let rebinds = format!("torrentd_profile_port_forward_rebind_failures_total{label}");

    // Counted once the alert loop can confirm a reopen, so two are two
    // renewals the gateway answered with the port unchanged.
    poll(
        "two reopens of the listener to fail",
        Duration::from_secs(60),
        || metric(&rebinds).filter(|n| *n >= 2.0),
    );
    assert_eq!(metric(&up), Some(0.0), "nothing listens on the port");
    assert_eq!(metric(&renewals), Some(0.0), "and no renewal says it does");

    drop(holder);
    poll(
        "the listener to be reopened on the forwarded port",
        Duration::from_secs(30),
        || (metric(&up) == Some(1.0) && reachable_through_tunnel(&peer, PORT)).then_some(()),
    );
    let failed = metric(&rebinds);
    thread::sleep(Duration::from_secs(5));
    assert_eq!(metric(&up), Some(1.0), "and the renewals after it agree");
    assert_eq!(metric(&rebinds), failed);
    assert!(reachable_through_tunnel(&peer, PORT));

    peer.assert_no_leak(base, "while the listener was lost and reopened");
    daemon.stop();
    peer.assert_no_leak(base, "across the clean stop");
}
