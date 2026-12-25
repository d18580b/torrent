//! What `vpn check` says of a mapping and of a teardown, and what a signal
//! leaves raised.

use super::*;

const IP: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 2);

/// A host on which `--bring-up` raises `wg-acct-a`.
fn raising() -> FakeHost {
    let host = FakeHost::new()
        .with_exists_seq([false, true])
        .with_addrs([("wg-acct-a", Some(IP))]);
    host.vpn.set_ip("wg-acct-a", IpAddr::V4(IP));
    host.fwd.push_ok(51413);
    host
}

fn natpmp() -> Config {
    cfg_with_natpmp_profile("port_forward_gateway = \"10.2.0.1\"")
}

fn run(host: &FakeHost, egress: Option<SocketAddr>) -> ProfileReport {
    let cfg = natpmp();
    profile_checks(&cfg, &cfg.profile[0], true, egress, host)
}

fn verdict(r: &ProfileReport, name: &str) -> Option<Verdict> {
    find(&r.checks, name).map(|c| c.verdict)
}

/// The address could not be read in each case, which read as a pass and as
/// the host as it was found.
#[test]
fn a_teardown_claims_only_what_it_read() {
    for (link, want) in [
        (Some(false), Verdict::Pass),
        (Some(true), Verdict::Fail),
        (None, Verdict::Unknown),
    ] {
        let mut host = raising();
        host.link = link;
        let r = run(&host, None);
        assert_eq!(host.vpn.bring_down_calls(), ["wg-acct-a"], "{link:?}");
        assert_eq!(verdict(&r, "bring_down"), Some(want), "{link:?}");
    }
}

/// A daemon raised the link between the look for it and the raise, which
/// refused it: it stands, and lowering it would be the daemon's outage.
#[test]
fn a_link_the_raise_refused_as_anothers_is_not_lowered() {
    let host = raising();
    host.vpn.set_foreign("wg-acct-a");
    let r = run(&host, None);
    assert!(host.vpn.bring_down_calls().is_empty());
    assert_eq!(verdict(&r, "bring_up"), Some(Verdict::Fail));
    let detail = &find(&r.checks, "bring_up").unwrap().detail;
    assert!(!detail.contains("appeared"), "it is there: {detail}");
}

#[test]
fn a_mapping_is_reported_with_its_granted_lease_and_its_udp_half() {
    type Script = fn(&MockForwarder);
    let cases: [(Script, &str, Verdict, &str); 3] = [
        (
            |f| f.push_ok_lifetime(51413, 17),
            "for 17s (asked for 60s)",
            Verdict::Pass,
            "51413",
        ),
        (
            |f| f.push_ok_tcp_only(51413),
            "for 60s",
            Verdict::Fail,
            "refused the UDP request",
        ),
        (
            |f| f.push_ok_udp_unanswered(51413),
            "for 60s",
            Verdict::Fail,
            "did not answer the UDP request",
        ),
    ];
    for (script, lease, udp, why) in cases {
        let host = FakeHost::new().with_addrs([("wg-acct-a", Some(IP))]);
        script(&host.fwd);
        let cfg = natpmp();
        let r = profile_checks(&cfg, &cfg.profile[0], false, None, &host);
        let tcp = find(&r.checks, "port_forward").unwrap();
        assert_eq!(tcp.verdict, Verdict::Pass);
        assert!(tcp.detail.contains(lease), "{}", tcp.detail);
        assert_eq!(verdict(&r, "port_forward_udp"), Some(udp));
        let detail = &find(&r.checks, "port_forward_udp").unwrap().detail;
        assert!(detail.contains(why), "{detail}");
    }
}

/// Before the raise there is nothing to lower; from the raise on, what was
/// raised is lowered, and nothing more is asked of the tunnel.
#[test]
fn a_signal_skips_the_rest_and_lowers_what_was_raised() {
    for (at, raised, mapped) in [
        ("tool_available", false, false),
        ("bring_up", true, false),
        ("handshake_age", true, false),
        ("route_probe wg-acct-a 10.2.0.2 192.0.2.1", true, true),
    ] {
        let mut host = raising();
        host.signal_at = Some(at);
        let r = run(&host, Some("192.0.2.1:53".parse().unwrap()));
        let lowered = host.vpn.bring_down_calls();
        assert_eq!(host.vpn.bring_up_calls().len(), usize::from(raised), "{at}");
        assert_eq!(lowered.len(), usize::from(raised), "{at}");
        assert_eq!(host.fwd.call_count() > 0, mapped, "{at}");
        assert_eq!(verdict(&r, "egress"), None, "{at}");
        assert_eq!(verdict(&r, "interrupted"), Some(Verdict::Unknown), "{at}");
    }
}

#[test]
fn a_signal_lowers_nothing_this_command_did_not_raise() {
    let mut host = FakeHost::new()
        .with_existing("wg-acct-a")
        .with_addrs([("wg-acct-a", Some(IP))]);
    host.signal_at = Some("interface_exists");
    let r = run(&host, None);
    assert!(host.vpn.bring_down_calls().is_empty());
    assert!(host.vpn.bring_up_calls().is_empty());
    assert_eq!(verdict(&r, "interrupted"), Some(Verdict::Unknown));
}

/// An openvpn whose server never answered makes no link and goes on trying,
/// so it would raise the tunnel after the check had gone: it is stopped, and
/// its socket, there being no link, says whether it was.
#[test]
fn an_openvpn_that_never_raised_its_link_is_stopped() {
    type Session = Result<vpn::OpenvpnSession, vpn::SessionProbeUnavailable>;
    let gone: Session = Err(vpn::SessionProbeUnavailable::Unreachable);
    let running: Session = Ok(vpn::OpenvpnSession::Down("WAIT".into()));
    let mute: Session = Err(vpn::SessionProbeUnavailable::Io);
    let cfg = openvpn::cfg_with_openvpn_profile();
    for (link, session, want) in [
        (Some(false), &gone, Verdict::Pass),
        (Some(false), &running, Verdict::Fail),
        (Some(true), &gone, Verdict::Fail),
        (Some(false), &mute, Verdict::Unknown),
        (None, &gone, Verdict::Unknown),
    ] {
        // No address is scripted, so the bring-up times out.
        let mut host = FakeHost::new()
            .with_exists_seq([false, false])
            .with_session(session.clone());
        host.link = link;
        host.signal_at = Some("bring_up");
        let r = profile_checks(&cfg, &cfg.profile[0], true, None, &host);
        assert_eq!(host.vpn.bring_down_calls(), ["wg-acct-a"]);
        assert_eq!(verdict(&r, "bring_up"), Some(Verdict::Fail));
        assert_eq!(
            verdict(&r, "bring_down"),
            Some(want),
            "{link:?} {session:?}"
        );
        assert_eq!(verdict(&r, "interrupted"), Some(Verdict::Unknown));
    }
}
