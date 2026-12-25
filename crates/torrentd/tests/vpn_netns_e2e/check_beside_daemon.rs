//! `torrentd vpn check` over the same tunnel as a running daemon, and cut
//! short by a signal.
//!
//! What it does to the daemon's mapping: it renews it. Its request is the
//! daemon's own, from the daemon's address, and a gateway keys a mapping by
//! client, internal port and protocol (RFC 6886 §3.3), so there is one mapping
//! before and after, with its lease started over and never deleted. That holds
//! for a gateway that keys them so, as miniupnpd and the fake do; what Proton's
//! does is not established here.

use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;

use super::*;

/// `vpn check` on the config in `dir`, in a process group of its own as a
/// shell starts a job, with `more` arguments.
pub(super) fn check(dir: &std::path::Path, more: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_torrentd"));
    cmd.arg("--config")
        .arg(dir.join("cfg.toml"))
        .args(["vpn", "check"])
        .args(more)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0);
    cmd
}

/// Signal the whole group of `child`, as a terminal's Ctrl-C does.
pub(super) fn signal_group(child: &Child, signal: libc::c_int) {
    let group = libc::pid_t::try_from(child.id()).unwrap();
    // SAFETY: `kill` takes no memory. The child leads its group and is not
    // reaped yet, so the group is still its own.
    let rc = unsafe { libc::kill(-group, signal) };
    assert_eq!(rc, 0, "kill: {}", std::io::Error::last_os_error());
}

/// `child`'s exit, which has to come soon.
pub(super) fn ended(mut child: Child, what: &str) -> std::process::Output {
    poll(what, Duration::from_secs(20), || child.try_wait().unwrap());
    child.wait_with_output().unwrap()
}

/// The verdict of the check `name` in a `--json` report.
pub(super) fn verdict(out: &std::process::Output, name: &str) -> String {
    let text = String::from_utf8_lossy(&out.stdout);
    let report: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{e}: {text}{}", String::from_utf8_lossy(&out.stderr)));
    report["profiles"][0]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no {name} in {text}"))["verdict"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A peer out there, connected to the daemon by its mapping of `port`, and
/// counted by it. It stays connected while the stream is held.
pub(super) fn held_peer(outside: &Peer, port: u16) -> TcpStream {
    let conn = poll_ok(&format!("an outside peer to connect to {port}"), || {
        tcp_peer(outside, OUTSIDE_HELD, port)
    });
    poll(
        "the daemon to count the peer",
        Duration::from_secs(10),
        || (num_peers() >= 1).then_some(()),
    );
    conn
}

/// Whether `conn` still stands: nothing to read, or bytes, but no end.
pub(super) fn still_connected(conn: &mut TcpStream) -> bool {
    conn.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 4096];
    loop {
        match conn.read(&mut buf) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(e) => return e.kind() == std::io::ErrorKind::WouldBlock,
        }
    }
}

/// Run the check three times beside the daemon, and assert that it mapped both
/// halves each time, that an outside peer connected to `port` stayed connected
/// and that the daemon noticed nothing.
fn check_thrice(dir: &std::path::Path, outside: &Peer, port: u16) {
    let series = |name: &str| {
        let series = format!("torrentd_profile_{name}{{profile_id=\"{PROFILE}\"}}");
        metric(&series).unwrap_or_else(|| panic!("no series {series}"))
    };
    let before = series("port_forward_renewals_total");
    let mut held = held_peer(outside, port);
    for _ in 0..3 {
        let out = check(dir, &["--json"]).output().unwrap();
        assert_eq!(verdict(&out, "port_forward"), "pass");
        assert_eq!(verdict(&out, "port_forward_udp"), "pass");
    }
    // Looked at before the renewal is waited for: with no check run at all,
    // the daemon drops a peer that says nothing after some 20 s.
    assert!(still_connected(&mut held), "across the checks");
    drop(held);
    poll(
        "a renewal after the checks",
        Duration::from_secs(60),
        || (series("port_forward_renewals_total") > before).then_some(()),
    );
    assert_eq!(series("port_forward_up"), 1.0);
    assert_eq!(series("port_forward_udp_mapped"), 1.0);
    assert_eq!(series("forwarded_port_changes_total"), 0.0);
    assert_eq!(series("vpn_gateway_reboots_total"), 0.0);
    for stage in ["renew", "rebind", "port_taken"] {
        let failures = format!(
            "torrentd_profile_port_forward_failures_total{{profile_id=\"{PROFILE}\",stage=\"{stage}\"}}"
        );
        assert_eq!(metric(&failures), Some(0.0), "{stage}");
    }
}

/// In Proton's form, against a gateway that keys mappings as RFC 6886 says:
/// the check sends the daemon's two requests and no delete, and an outside
/// peer connected to the daemon stays connected.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_check_renews_the_daemons_proton_mapping() {
    if !in_own_namespace(
        "check_beside_daemon::vpn_netns_e2e_check_renews_the_daemons_proton_mapping",
    ) {
        return;
    }
    const PORT: u16 = 40001;
    let dir = tempfile::tempdir().unwrap();
    let peer = topology(dir.path());
    let outside = internet(&peer);
    let announced = outside_tracker(&outside);
    let base = peer.leaks();
    let gw = Gateway::start_with_nat(&peer, PORT);
    let mut daemon = Daemon::start(
        dir.path(),
        &format!("port_forward = \"natpmp\"\nport_forward_gateway = \"{PEER_TUNNEL}\""),
    );
    add_magnet_outside();
    assert_reachable_on(&outside, &announced, 0, PORT);

    check_thrice(dir.path(), &outside, PORT);
    let mut asked = gw.requests.lock().unwrap().clone();
    asked.sort_unstable();
    asked.dedup();
    assert_eq!(
        asked.len(),
        2,
        "the daemon's requests and no other: {asked:?}"
    );
    let since = announced.lock().unwrap().len();
    prompt(IH);
    assert_reachable_on(&outside, &announced, since, PORT);
    peer.assert_no_leak(base, "across the checks");
    daemon.stop();
    peer.assert_no_leak(base, "across the clean stop");
}

/// For the listen port, against miniupnpd, which shares no code with the
/// daemon: one mapping of each protocol before the checks and after them, and
/// none once the daemon released its own.
#[test]
#[ignore = "needs ip, wg, nft, unshare, nsenter and netns-tools, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_check_renews_the_daemons_mapping_at_miniupnpd() {
    if !in_own_namespace(
        "check_beside_daemon::vpn_netns_e2e_check_renews_the_daemons_mapping_at_miniupnpd",
    ) {
        return;
    }
    const PORT: u16 = 41001;
    let dir = tempfile::tempdir().unwrap();
    let peer = topology(dir.path());
    let outside = internet(&peer);
    let announced = outside_tracker(&outside);
    let _miniupnpd = miniupnpd(&peer, dir.path());
    let rules = || {
        peer.sh("nft list chain inet nat prerouting_miniupnpd")
            .matches("dnat ip to ")
            .count()
    };
    let mut daemon = Daemon::start(
        dir.path(),
        &format!(
            "port_forward = \"natpmp\"\nport_forward_gateway = \"{PEER_TUNNEL}\"\n\
             port_forward_mapping = \"listen_port\"\nlisten_port = {PORT}"
        ),
    );
    add_magnet_outside();
    assert_reachable_on(&outside, &announced, 0, PORT);
    assert_eq!(rules(), 2, "one rule for TCP and one for UDP");

    check_thrice(dir.path(), &outside, PORT);
    assert_eq!(rules(), 2, "and no second mapping");
    daemon.stop();
    assert_eq!(rules(), 0, "it was the daemon's, which released it");
}

/// Interrupted while it waits for a gateway that says nothing, a check lowers
/// the tunnel it raised, its rules and its record, and says so; interrupted
/// beside a daemon, it leaves the daemon's alone. The signal goes to the whole
/// group, so that the tools a raise and a teardown run are in its way.
#[test]
#[ignore = "needs ip, wg, nft, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_an_interrupted_check_lowers_only_what_it_raised() {
    if !in_own_namespace(
        "check_beside_daemon::vpn_netns_e2e_an_interrupted_check_lowers_only_what_it_raised",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let peer = topology(p);
    let gw = Gateway::start(&peer, 40001);
    let extra = format!("port_forward = \"natpmp\"\nport_forward_gateway = \"{PEER_TUNNEL}\"");
    write_config(p, &extra);
    let hush = || {
        peer.sh("nft 'add table inet hush; \
                  add chain inet hush in { type filter hook input priority 0; }; \
                  add counter inet hush heard; \
                  add rule inet hush in udp dport 5351 counter name heard drop'")
    };
    // Waiting in the NAT-PMP exchange: a request of its own was dropped.
    let asking = || {
        poll("the gateway to be asked", Duration::from_secs(20), || {
            let heard = peer.sh("nft list counter inet hush heard");
            (!heard.contains("packets 0 ")).then_some(())
        });
    };
    let record = p.join(format!("wireguard-{WG}.raised"));

    hush();
    for (signal, code) in [(libc::SIGINT, 130), (libc::SIGTERM, 143)] {
        peer.sh("nft reset counter inet hush heard");
        let child = check(p, &["--json", "--bring-up"]).spawn().unwrap();
        asking();
        assert!(tunnel_standing(), "raised by the check");
        assert!(record.exists());
        signal_group(&child, signal);
        let out = ended(child, "the check to end on the signal");
        assert_eq!(out.status.code(), Some(code), "{:?}", out.status);
        assert_eq!(verdict(&out, "bring_down"), "pass");
        assert_eq!(verdict(&out, "interrupted"), "unknown");
        assert!(!tunnel_standing(), "lowered by it");
        assert_eq!(tunnel_rules(), "");
        assert!(!record.exists());
    }

    // Started ignoring SIGINT, as `nohup` or a script's `&` starts a command:
    // it is not cut short, and runs until the gateway has timed out.
    peer.sh("nft reset counter inet hush heard");
    let mut ignoring = check(p, &["--json", "--bring-up"]);
    // SAFETY: `signal` is async-signal-safe and touches no memory of ours.
    unsafe {
        ignoring.pre_exec(|| match libc::signal(libc::SIGINT, libc::SIG_IGN) {
            libc::SIG_ERR => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    let child = ignoring.spawn().unwrap();
    asking();
    signal_group(&child, libc::SIGINT);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{:?}", out.status);
    assert_eq!(verdict(&out, "port_forward"), "fail");
    assert_eq!(verdict(&out, "bring_down"), "pass");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("interrupted"), "{text}");
    assert!(!tunnel_standing());

    // Wherever in the raise or the teardown it lands. One too early to be
    // caught ends the check before it raised anything.
    for ms in (0..600).step_by(20) {
        let child = check(p, &["--json", "--bring-up"]).spawn().unwrap();
        thread::sleep(Duration::from_millis(ms));
        signal_group(&child, libc::SIGINT);
        let out = ended(child, "the check to end on the signal");
        let (code, killed) = (out.status.code(), out.status.signal());
        assert!(
            code == Some(130) || killed == Some(libc::SIGINT),
            "{ms} ms: {:?}",
            out.status
        );
        assert!(!tunnel_standing(), "left standing by a signal at {ms} ms");
        assert_eq!(tunnel_rules(), "", "{ms} ms");
        assert!(!record.exists(), "{ms} ms");
    }

    peer.sh("nft delete table inet hush");
    let mut daemon = Daemon::start(p, &extra);
    let asked = gw.requests.lock().unwrap().len();
    assert!(asked > 0, "the daemon negotiated");
    let child = check(p, &["--json", "--bring-up"]).spawn().unwrap();
    hush();
    thread::sleep(Duration::from_millis(300));
    signal_group(&child, libc::SIGINT);
    let out = ended(child, "the check to end on the signal");
    if out.status.signal().is_none() {
        assert_eq!(out.status.code(), Some(130));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("bring_down"), "{text}");
    }
    assert!(tunnel_standing(), "the daemon's");
    assert!(!tunnel_rules().is_empty());
    assert!(record.exists());
    assert_eq!(listed_status(), "active");
    peer.sh("nft delete table inet hush");
    daemon.stop();
}
