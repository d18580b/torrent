//! An OpenVPN profile's `handshake` line: openvpn's own account of its
//! connection, asked over the management socket the daemon gave it, as the
//! health monitor asks it.

use super::*;

/// [`cfg_with_profile`]'s one profile, as an OpenVPN profile on the same
/// interface.
pub(super) fn cfg_with_openvpn_profile() -> Config {
    let mut cfg = cfg_with_profile("");
    match &mut cfg.profile[0].network {
        torrentd_engine::ProfileNetwork::Vpn { vpn_type, .. } => {
            *vpn_type = VpnType::Openvpn;
        }
        torrentd_engine::ProfileNetwork::Host { .. } => unreachable!("a vpn profile"),
    }
    cfg
}

/// An OpenVPN profile's checks for an interface holding an address, with
/// openvpn's management socket answering `session`.
fn openvpn_report(
    session: Result<vpn::OpenvpnSession, vpn::SessionProbeUnavailable>,
) -> (Config, FakeHost, ProfileReport) {
    let cfg = cfg_with_openvpn_profile();
    let host = FakeHost::new()
        .with_existing("wg-acct-a")
        .with_session(session)
        .with_sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "2")
        .with_sysctl("/proc/sys/net/ipv4/conf/wg-acct-a/rp_filter", "2")
        .with_addrs([("wg-acct-a", Some(Ipv4Addr::new(10, 8, 0, 2)))]);
    let r = profile_checks(&cfg, &cfg.profile[0], false, None, &host);
    (cfg, host, r)
}

/// The openvpn the daemon spawned is asked over its management socket, under
/// the daemon's own state directory, as the health monitor asks it; before,
/// the line was a skip whatever openvpn said.
#[test]
fn an_openvpn_profile_s_liveness_is_read_from_its_management_socket() {
    let (cfg, host, r) = openvpn_report(Ok(vpn::OpenvpnSession::Connected));

    let hs = find(&r.checks, "handshake").expect("the handshake line is reported");
    assert_eq!(hs.verdict, Verdict::Pass, "detail: {}", hs.detail);
    assert!(hs.detail.contains("CONNECTED"), "detail: {}", hs.detail);
    let health = find(&r.checks, "health").expect("the health line is reported");
    assert_eq!(health.verdict, Verdict::Pass, "detail: {}", health.detail);
    let expected = format!("openvpn_session {} wg-acct-a", cfg.state_dir().display());
    let events = host.events();
    assert!(
        events.contains(&expected),
        "asked under the daemon's state directory, through the seam: {events:?}",
    );
    assert!(
        !events.iter().any(|e| e.starts_with("handshake_age")),
        "no `wg` probe for an OpenVPN profile: {events:?}",
    );
    let report = Report {
        host: Vec::new(),
        profiles: vec![r],
    };
    assert_eq!(report.exit_code(), EXIT_OK);
}

/// openvpn out of `CONNECTED` — reconnecting after its server stopped
/// answering, with its tun device and address still standing — is the dead
/// tunnel the monitor fences, and the run fails on it.
#[test]
fn an_openvpn_that_is_not_connected_fails_the_check_naming_its_state() {
    let (_cfg, _host, r) = openvpn_report(Ok(vpn::OpenvpnSession::Down("RECONNECTING".into())));

    let hs = find(&r.checks, "handshake").expect("the handshake line is reported");
    assert_eq!(hs.verdict, Verdict::Fail, "detail: {}", hs.detail);
    assert!(
        hs.detail.contains("RECONNECTING") && hs.detail.contains("180s"),
        "the state and the threshold are named: {}",
        hs.detail,
    );
    // One sample has no run of polls behind it: the monitor's own verdict on
    // it is still inside the threshold, and the `handshake` line carries the
    // failure.
    let health = find(&r.checks, "health").expect("the health line is reported");
    assert_eq!(health.verdict, Verdict::Pass, "detail: {}", health.detail);
    let report = Report {
        host: Vec::new(),
        profiles: vec![r],
    };
    assert_eq!(report.exit_code(), EXIT_FAILED);
}

/// No openvpn of the daemon's on the interface (raised some other way, or a
/// user who may not reach the socket) leaves nothing to ask: a skip, which
/// does not colour the status. A socket that answered and then failed is an
/// unknown, as the monitor counts it toward `probe_unavailable`.
#[test]
fn an_unreachable_openvpn_socket_is_a_skip_and_a_failed_exchange_unknown() {
    let (_cfg, _host, r) = openvpn_report(Err(vpn::SessionProbeUnavailable::Unreachable));
    let hs = find(&r.checks, "handshake").expect("the handshake line is reported");
    assert_eq!(hs.verdict, Verdict::Skip, "detail: {}", hs.detail);
    assert!(
        hs.detail.contains("management socket"),
        "detail: {}",
        hs.detail
    );
    let health = find(&r.checks, "health").expect("the health line is reported");
    assert_eq!(health.verdict, Verdict::Pass, "detail: {}", health.detail);
    let report = Report {
        host: Vec::new(),
        profiles: vec![r],
    };
    assert_eq!(report.exit_code(), EXIT_OK);

    for why in [
        vpn::SessionProbeUnavailable::Io,
        vpn::SessionProbeUnavailable::Unparseable,
    ] {
        let (_cfg, _host, r) = openvpn_report(Err(why));
        let hs = find(&r.checks, "handshake").expect("the handshake line is reported");
        assert_eq!(
            hs.verdict,
            Verdict::Unknown,
            "{why:?} detail: {}",
            hs.detail
        );
        assert!(!hs.needs_capability, "{why:?}: another run may settle it");
        assert!(hs.detail.contains(why.as_str()), "detail: {}", hs.detail);
    }
}
