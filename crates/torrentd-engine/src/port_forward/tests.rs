use std::net::Ipv4Addr;

use libtorrent_safe::TorrentHandle;

use super::*;
use crate::mock::MockEngine;
use crate::mock::RecordedCall;
use crate::EngineError;

fn req() -> PortMapRequest {
    PortMapRequest {
        gateway: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        bind_ip: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
        internal_port: PortMapRequest::PROTON_INTERNAL_PORT,
        suggested_port: PortMapRequest::PROTON_EXTERNAL_PORT,
        lifetime_secs: 60,
        answer_within: None,
    }
}

/// No other profile holds any port.
fn port_free(_: u16) -> bool {
    false
}

const TUNNEL: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2));

/// A listen stream with no publisher, of a session that listens.
fn unattached() -> ListenEvents {
    ListenEvents::with_probe(|_, _| Ok(true))
}

/// A listen stream with a publisher attached, as the alert loop leaves it.
fn attached() -> Arc<ListenEvents> {
    let l = Arc::new(unattached());
    l.attach();
    l
}

/// [`attached`], of a session that listens on nothing.
fn attached_not_listening() -> Arc<ListenEvents> {
    let l = Arc::new(ListenEvents::with_probe(|_, _| Ok(false)));
    l.attach();
    l
}

/// Stand in for the session and its alert loop: for each non-empty bind `eng`
/// is asked for, publish the outcome `answers` holds next (`None` for none at
/// all), on that bind's port.
fn answer_binds(
    eng: &Arc<MockEngine>,
    listen: &Arc<ListenEvents>,
    profile: &ProfileId,
    answers: Vec<Option<String>>,
) -> std::thread::JoinHandle<()> {
    let (eng, listen, profile) = (eng.clone(), listen.clone(), profile.clone());
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        for (i, failure) in answers.into_iter().enumerate() {
            let bind = loop {
                let binds = applied_binds(&eng);
                if let Some(bind) = binds.into_iter().filter(|b| !b.is_empty()).nth(i) {
                    break bind;
                }
                assert!(Instant::now() < deadline, "too few binds");
                std::thread::sleep(Duration::from_millis(1));
            };
            let (_, port) = bind.rsplit_once(':').expect("a device:port bind");
            listen.publish(&profile, &format!("{TUNNEL}:{port}"), failure);
        }
    })
}

/// The issue: a rebind to B that times out and a revert to A the session
/// refuses leave no listener. The renewal that then answered A said
/// `Unchanged` and applied nothing, for as long as the gateway kept A.
#[test]
fn a_renewal_after_a_failed_revert_reopens_the_listener() {
    let fwd = MockForwarder::with_ports([40001, 6881]);
    let eng = Arc::new(MockEngine::new());
    let p = ProfileId::new("p");
    // The session is on A until it is asked for B, then on nothing.
    let held = Arc::new(AtomicBool::new(true));
    let listen = Arc::new(ListenEvents::with_probe({
        let held = held.clone();
        move |at, iface| {
            assert_eq!((at, iface), (SocketAddr::new(TUNNEL, 6881), "wg0"));
            Ok(held.load(Ordering::SeqCst))
        }
    }));
    listen.attach();

    let short = RebindTarget {
        timeout: Duration::from_millis(50),
        ..target(&p, &listen)
    };
    let out = renew_and_rebind(&fwd, &*eng, &req(), 6881, None, short, port_free);
    assert!(
        matches!(
            out,
            RenewOutcome::RebindFailed {
                reason: RebindFailure::TimedOut,
                ..
            }
        ),
        "got {out:?}"
    );
    held.store(false, Ordering::SeqCst);

    // The first two binds were B's and the revert's; only the reopen's is
    // answered here.
    let session = std::thread::spawn({
        let (eng, listen, p) = (eng.clone(), listen.clone(), p.clone());
        move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while applied_binds(&eng).len() < 4 {
                assert!(Instant::now() < deadline, "the listener was not reopened");
                std::thread::sleep(Duration::from_millis(1));
            }
            listen.publish(&p, "10.2.0.2:6881", None);
        }
    });
    let out = renew_and_rebind(
        &fwd,
        &*eng,
        &req(),
        6881,
        None,
        target(&p, &listen),
        port_free,
    );
    session.join().unwrap();
    assert!(
        matches!(out, RenewOutcome::Relistened { port: 6881, .. }),
        "got {out:?}"
    );
    // Emptied first: the session may already name A, and libtorrent reopens
    // nothing for a setting that does not change.
    assert_eq!(
        applied_binds(&eng),
        ["wg0:40001", "wg0:6881", "", "wg0:6881"]
    );
}

/// A reopen that fails says so, is not marked as a rebind, reverts to
/// nothing, and is tried again by the next renewal.
#[test]
fn a_reopen_that_fails_is_reported_and_tried_again() {
    let fwd = MockForwarder::with_ports([6881]);
    let eng = Arc::new(MockEngine::new());
    let (p, listen) = (ProfileId::new("p"), attached_not_listening());
    let session = answer_binds(
        &eng,
        &listen,
        &p,
        vec![Some("address already in use".to_string()), None],
    );
    let renew = || {
        renew_and_rebind(
            &fwd,
            &*eng,
            &req(),
            6881,
            None,
            target(&p, &listen),
            port_free,
        )
    };
    let out = renew();
    assert!(
        matches!(
            &out,
            RenewOutcome::RebindFailed {
                previous: 6881,
                new: 6881,
                reason: RebindFailure::ListenFailed(_),
                ..
            }
        ),
        "got {out:?}"
    );
    assert_eq!(applied_binds(&eng), ["", "wg0:6881"]);
    let out = renew();
    session.join().unwrap();
    assert!(
        matches!(out, RenewOutcome::Relistened { port: 6881, .. }),
        "got {out:?}"
    );
    assert_eq!(applied_binds(&eng), ["", "wg0:6881", "", "wg0:6881"]);
}

/// With no listener left and a new port handed out, that port may be the one
/// the session already names, a refused revert having left it there.
#[test]
fn a_rebind_with_no_listener_left_reopens_rather_than_reapplies() {
    let fwd = MockForwarder::with_ports([40001]);
    let eng = Arc::new(MockEngine::new());
    let (p, listen) = (ProfileId::new("p"), attached_not_listening());
    let session = answer_binds(&eng, &listen, &p, vec![None]);
    let out = renew_and_rebind(
        &fwd,
        &*eng,
        &req(),
        6881,
        None,
        target(&p, &listen),
        port_free,
    );
    session.join().unwrap();
    assert!(
        matches!(out, RenewOutcome::Rebound { new: 40001, .. }),
        "got {out:?}"
    );
    assert_eq!(applied_binds(&eng), ["", "wg0:40001"]);
}

/// The listener is not reopened where a rebind would not be: on a fenced
/// profile, before outcomes are published, where the close is refused, and
/// where the port is another profile's. Nor where the sockets cannot be read,
/// which would close a listener that may be there. None of them reads as up.
#[test]
fn a_lost_listener_is_left_alone_where_a_rebind_would_be() {
    let p = ProfileId::new("p");
    let renew = |listen: &ListenEvents, eng: &MockEngine, fenced: bool, taken: bool| {
        let fenced = move || fenced;
        renew_and_rebind(
            &MockForwarder::with_ports([6881]),
            eng,
            &req(),
            6881,
            None,
            RebindTarget {
                fenced: &fenced,
                ..target(&p, listen)
            },
            |_| taken,
        )
    };
    let eng = MockEngine::new();
    let lost = attached_not_listening();
    let reason = |out: RenewOutcome| match out {
        RenewOutcome::RebindFailed {
            previous: 6881,
            new: 6881,
            reason,
            ..
        } => reason,
        other => panic!("got {other:?}"),
    };
    assert_eq!(
        reason(renew(&lost, &eng, true, false)),
        RebindFailure::Fenced
    );
    let unobserved = ListenEvents::with_probe(|_, _| Ok(false));
    assert_eq!(
        reason(renew(&unobserved, &eng, false, false)),
        RebindFailure::Unobserved
    );
    let unreadable = ListenEvents::with_probe(|_, _| Err(io::Error::other("no /proc")));
    unreadable.attach();
    assert_eq!(
        reason(renew(&unreadable, &eng, false, false)),
        RebindFailure::Unchecked("no /proc".to_string())
    );
    assert!(matches!(
        renew(&lost, &eng, false, true),
        RenewOutcome::PortTaken { .. }
    ));
    assert!(applied_binds(&eng).is_empty(), "the session is left alone");

    eng.inject_error("apply_settings", EngineError::Shutdown);
    assert_eq!(
        reason(renew(&lost, &eng, false, false)),
        RebindFailure::Apply
    );
}

fn target<'a>(profile: &'a ProfileId, listen: &'a ListenEvents) -> RebindTarget<'a> {
    RebindTarget {
        tunnel_ip: TUNNEL,
        iface: "wg0",
        profile,
        listen,
        timeout: Duration::from_secs(5),
        fenced: &never_fenced,
    }
}

/// A profile that stays live through the renewal.
fn never_fenced() -> bool {
    false
}

/// Stand in for the alert loop: once `eng` is asked to rebind, publish
/// the session's answer for `endpoint` (`failure` `None` for a success).
fn answer_rebind(
    eng: &Arc<MockEngine>,
    listen: &Arc<ListenEvents>,
    profile: &ProfileId,
    endpoint: &'static str,
    failure: Option<&'static str>,
) -> std::thread::JoinHandle<()> {
    answer_rebind_with(eng, listen, vec![(profile.clone(), endpoint, failure)])
}

/// [`answer_rebind`], publishing each of `answers` in order.
fn answer_rebind_with(
    eng: &Arc<MockEngine>,
    listen: &Arc<ListenEvents>,
    answers: Vec<(ProfileId, &'static str, Option<&'static str>)>,
) -> std::thread::JoinHandle<()> {
    let (eng, listen) = (eng.clone(), listen.clone());
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !eng
            .calls()
            .iter()
            .any(|c| matches!(c, RecordedCall::ApplySettings(_)))
        {
            assert!(Instant::now() < deadline, "no rebind was attempted");
            std::thread::sleep(Duration::from_millis(1));
        }
        for (profile, endpoint, failure) in answers {
            listen.publish(&profile, endpoint, failure.map(str::to_string));
        }
    })
}

/// Stand in for the alert loop on a revert: once `eng` has been asked
/// for a second bind, publish `profile`'s success on `endpoint`.
fn answer_revert(
    eng: &Arc<MockEngine>,
    listen: &Arc<ListenEvents>,
    profile: &ProfileId,
    endpoint: &'static str,
) -> std::thread::JoinHandle<()> {
    let (eng, listen, profile) = (eng.clone(), listen.clone(), profile.clone());
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while applied_binds(&eng).len() < 2 {
            assert!(Instant::now() < deadline, "no revert was attempted");
            std::thread::sleep(Duration::from_millis(1));
        }
        listen.publish(&profile, endpoint, None);
    })
}

fn applied_binds(eng: &MockEngine) -> Vec<String> {
    eng.calls()
        .into_iter()
        .filter_map(|c| match c {
            RecordedCall::ApplySettings(s) => s.listen_interfaces,
            _ => None,
        })
        .collect()
}

fn reannounced(eng: &MockEngine) -> Vec<TorrentHandle> {
    eng.calls()
        .into_iter()
        .filter_map(|c| match c {
            RecordedCall::ForceReannounce(h) => Some(h),
            _ => None,
        })
        .collect()
}

#[test]
fn mode_serde_is_lowercase() {
    assert_eq!(PortForwardMode::default(), PortForwardMode::Static);
    assert_eq!(
        serde_json::to_string(&PortForwardMode::Natpmp).unwrap(),
        "\"natpmp\""
    );
    let m: PortForwardMode = serde_json::from_str("\"static\"").unwrap();
    assert_eq!(m, PortForwardMode::Static);
}

#[test]
fn mock_repeats_last_result_when_script_exhausted() {
    let m = MockForwarder::with_ports([51413]);
    assert_eq!(m.map(&req()).unwrap().port, 51413);
    // Script exhausted → repeats the last value.
    assert_eq!(m.map(&req()).unwrap().port, 51413);
    assert_eq!(m.call_count(), 2);
}

#[test]
fn renew_unchanged_does_not_rebind() {
    let fwd = MockForwarder::with_ports([6881]);
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), attached());
    let out = renew_and_rebind(
        &fwd,
        &eng,
        &req(),
        6881,
        None,
        target(&p, &listen),
        port_free,
    );
    assert!(matches!(
        out,
        RenewOutcome::Unchanged {
            port: 6881,
            udp_mapped: true,
            lifetime_secs: MockForwarder::LIFETIME_SECS,
            ..
        }
    ));
    // No apply_settings and no reannounce when the port is stable.
    assert!(!eng.calls().iter().any(|c| matches!(
        c,
        RecordedCall::ApplySettings(_) | RecordedCall::ForceReannounce(_)
    )));
}

#[test]
fn renew_changed_rebinds_the_live_session_and_leaves_the_reannounce_to_the_caller() {
    let fwd = MockForwarder::with_ports([40001]);
    let eng = Arc::new(MockEngine::new());
    let (p, listen) = (ProfileId::new("p"), attached());
    let session = answer_rebind(&eng, &listen, &p, "10.2.0.2:40001", None);
    let out = renew_and_rebind(
        &fwd,
        &*eng,
        &req(),
        6881,
        None,
        target(&p, &listen),
        port_free,
    );
    session.join().unwrap();
    assert!(
        matches!(
            out,
            RenewOutcome::Rebound {
                previous: 6881,
                new: 40001,
                ..
            }
        ),
        "expected a rebind, got {out:?}"
    );
    // Exactly one apply_settings, binding the new port on the tunnel
    // device rather than its address.
    assert_eq!(applied_binds(&eng), vec!["wg0:40001".to_string()]);
    assert!(
        reannounced(&eng).is_empty(),
        "the reannounce is paced by the caller, after the rebind returns",
    );
}

#[test]
fn a_refused_rebind_reannounces_nothing() {
    let fwd = MockForwarder::with_ports([40001]);
    let eng = MockEngine::new();
    eng.inject_error("apply_settings", EngineError::Shutdown);
    let (p, listen) = (ProfileId::new("p"), attached());
    let out = renew_and_rebind(
        &fwd,
        &eng,
        &req(),
        6881,
        None,
        target(&p, &listen),
        port_free,
    );
    assert!(matches!(
        out,
        RenewOutcome::RebindFailed {
            previous: 6881,
            new: 40001,
            reason: RebindFailure::Apply,
            ..
        }
    ));
    assert!(reannounced(&eng).is_empty());
}

/// Two profiles on two gateways can be handed the same port, and a
/// tracker operator can correlate two addresses announcing one port. The
/// session is not rebound onto a port another profile holds.
#[test]
fn a_new_port_another_profile_holds_is_not_bound() {
    let fwd = MockForwarder::with_ports([40001]);
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), attached());
    let out = renew_and_rebind(&fwd, &eng, &req(), 6881, None, target(&p, &listen), |p| {
        p == 40001
    });
    assert!(
        matches!(
            out,
            RenewOutcome::PortTaken {
                previous: 6881,
                new: 40001,
                ..
            }
        ),
        "got {out:?}"
    );
    assert!(!eng
        .calls()
        .iter()
        .any(|c| matches!(c, RecordedCall::ApplySettings(_))));
}

/// Two renewals on two gateways can both rebind onto one port before
/// either sees the other's. The next renewal of either finds its port
/// unchanged; asked only of a new port, the collision (Safety Rule 8)
/// then went unreported for as long as it stood.
#[test]
fn an_unchanged_port_another_profile_now_holds_is_reported() {
    let fwd = MockForwarder::with_ports([40001]);
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), attached());
    let out = renew_and_rebind(&fwd, &eng, &req(), 40001, None, target(&p, &listen), |p| {
        p == 40001
    });
    assert!(
        matches!(
            out,
            RenewOutcome::PortTaken {
                previous: 40001,
                new: 40001,
                ..
            }
        ),
        "got {out:?}"
    );
}

/// A port-taken renewal still carries the gateway's epoch, and says
/// whether it went backwards: the gateway answered. Dropped, the next
/// renewal compared against an older epoch and could miss a reboot.
#[test]
fn a_port_taken_renewal_carries_the_gateways_epoch() {
    let fwd = MockForwarder::new();
    fwd.push_ok_epoch(40001, 7);
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), attached());
    let out = renew_and_rebind(
        &fwd,
        &eng,
        &req(),
        6881,
        seen_ago(500, 30),
        target(&p, &listen),
        |p| p == 40001,
    );
    assert!(
        matches!(
            out,
            RenewOutcome::PortTaken {
                epoch: GatewayEpoch { secs: 7, .. },
                rebooted: true,
                ..
            }
        ),
        "got {out:?}"
    );
}

/// Half the granted lease, with a floor. At a9eb5a1 the lease the gateway
/// granted was never read and every renewal ran on a fixed 30 seconds —
/// a lapse on a gateway granting 40.
#[test]
fn a_renewal_is_due_at_half_the_granted_lease() {
    assert_eq!(renew_after(60, 60), Duration::from_secs(30));
    assert_eq!(renew_after(40, 60), Duration::from_secs(20));
    assert_eq!(renew_after(4, 60), Duration::from_secs(2));
    assert_eq!(renew_after(3, 60), Duration::from_millis(1500));
    assert_eq!(renew_after(1, 60), MIN_RENEW_AFTER);
}

/// A lease longer than the one requested does not stretch the renewal
/// past half the *requested* one. Uncapped, a gateway granting 3600s
/// moved renewal from every 30s to every 30min, and a gateway reboot
/// (its epoch reset) or a lapsed mapping went unnoticed that long.
#[test]
fn a_longer_lease_than_requested_does_not_slow_the_renewal() {
    assert_eq!(renew_after(3600, 60), Duration::from_secs(30));
    assert_eq!(renew_after(7200, 60), Duration::from_secs(30));
}

#[test]
fn a_rebind_the_session_fails_to_listen_on_is_reverted_and_not_announced() {
    let fwd = MockForwarder::with_ports([40001]);
    let eng = Arc::new(MockEngine::new());
    let (p, listen) = (ProfileId::new("p"), attached());
    let session = answer_rebind_with(
        &eng,
        &listen,
        vec![
            // Another profile's success on the same endpoint, and this
            // profile's on another port, say nothing about this rebind.
            (ProfileId::new("other"), "10.2.0.2:40001", None),
            (p.clone(), "10.2.0.2:40002", None),
            (p.clone(), "10.2.0.2:40001", Some("address already in use")),
            (p.clone(), "10.2.0.2:40001", None),
        ],
    );
    let revert = answer_revert(&eng, &listen, &p, "10.2.0.2:6881");
    let out = renew_and_rebind(
        &fwd,
        &*eng,
        &req(),
        6881,
        None,
        target(&p, &listen),
        port_free,
    );
    session.join().unwrap();
    revert.join().unwrap();
    assert!(
        !listen.rebind_in_progress(&p, "10.2.0.2:40001"),
        "the rebind is over once its revert is confirmed",
    );
    assert!(
        matches!(
            &out,
            RenewOutcome::RebindFailed {
                previous: 6881,
                new: 40001,
                reason: RebindFailure::ListenFailed(msg),
                ..
            } if msg == "address already in use"
        ),
        "got {out:?}",
    );
    // Put back on the old port, so the retry is a change libtorrent acts on.
    assert_eq!(
        applied_binds(&eng),
        vec!["wg0:40001".to_string(), "wg0:6881".to_string()],
    );
    assert!(reannounced(&eng).is_empty());
}

#[test]
fn a_rebind_is_in_progress_only_for_its_profile_and_port_while_held() {
    let (p, listen) = (ProfileId::new("p"), ListenEvents::new());
    assert!(!listen.rebind_in_progress(&p, "10.2.0.2:40001"));
    let first = listen.begin_rebind(&p, 40001);
    let second = listen.begin_rebind(&p, 40001);
    assert!(listen.rebind_in_progress(&p, "10.2.0.2:40001"));
    // The session listens on each of the device's addresses, IPv6 too.
    assert!(listen.rebind_in_progress(&p, "fd00::2:40001"));
    assert!(listen.rebind_in_progress(&p, "fe80::1%3:40001"));
    assert!(!listen.rebind_in_progress(&ProfileId::new("other"), "10.2.0.2:40001"));
    assert!(!listen.rebind_in_progress(&p, "10.2.0.2:6881"));
    assert!(!listen.rebind_in_progress(&p, "not an endpoint"));
    drop(first);
    assert!(
        listen.rebind_in_progress(&p, "10.2.0.2:40001"),
        "each guard holds its own mark",
    );
    drop(second);
    assert!(!listen.rebind_in_progress(&p, "10.2.0.2:40001"));
}

#[test]
fn a_rebind_with_no_listen_outcome_times_out_and_is_reverted() {
    let fwd = MockForwarder::with_ports([40001]);
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), attached());
    // An outcome from before the rebind was asked for does not confirm it.
    listen.publish(&p, "10.2.0.2:40001", None);
    let out = renew_and_rebind(
        &fwd,
        &eng,
        &req(),
        6881,
        None,
        RebindTarget {
            timeout: Duration::from_millis(50),
            ..target(&p, &listen)
        },
        port_free,
    );
    assert!(matches!(
        out,
        RenewOutcome::RebindFailed {
            reason: RebindFailure::TimedOut,
            revert_skipped: false,
            ..
        }
    ));
    assert_eq!(
        applied_binds(&eng),
        vec!["wg0:40001".to_string(), "wg0:6881".to_string()],
    );
}

#[test]
fn no_rebind_is_attempted_before_listen_outcomes_are_published() {
    let fwd = MockForwarder::with_ports([40001]);
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), unattached());
    let out = renew_and_rebind(
        &fwd,
        &eng,
        &req(),
        6881,
        None,
        target(&p, &listen),
        port_free,
    );
    assert!(matches!(
        out,
        RenewOutcome::RebindFailed {
            reason: RebindFailure::Unobserved,
            ..
        }
    ));
    assert!(applied_binds(&eng).is_empty(), "the session is left alone");
}

/// A fence that lands while the gateway is answering is seen before the
/// session is touched. The fence was read only before the exchange, so a
/// new port could be bound on a profile fenced during it.
#[test]
fn no_rebind_is_attempted_once_the_profile_is_fenced() {
    let fwd = MockForwarder::with_ports([40001]);
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), attached());
    let fenced = || true;
    let out = renew_and_rebind(
        &fwd,
        &eng,
        &req(),
        6881,
        None,
        RebindTarget {
            fenced: &fenced,
            ..target(&p, &listen)
        },
        port_free,
    );
    assert!(matches!(
        out,
        RenewOutcome::RebindFailed {
            previous: 6881,
            new: 40001,
            reason: RebindFailure::Fenced,
            ..
        }
    ));
    assert!(applied_binds(&eng).is_empty(), "the session is left alone");
}

#[test]
fn listen_endpoints_parse_as_the_shim_formats_them() {
    assert_eq!(
        parse_listen_endpoint("10.2.0.2:40001"),
        Some(SocketAddr::new(TUNNEL, 40001)),
    );
    // boost prints a v6 address unbracketed.
    assert_eq!(
        parse_listen_endpoint("fd00::2:40001"),
        Some("[fd00::2]:40001".parse().unwrap()),
    );
    // A link-local one with its scope, which a device-named listen
    // opens wherever the tunnel device has one.
    assert_eq!(
        parse_listen_endpoint("fe80::1%3:40001"),
        Some("[fe80::1]:40001".parse().unwrap()),
    );
    assert_eq!(parse_listen_endpoint(":0"), None);
}

#[test]
fn a_tcp_only_mapping_is_reported() {
    let fwd = MockForwarder::new();
    fwd.push_ok_tcp_only(6881);
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), attached());
    let out = renew_and_rebind(
        &fwd,
        &eng,
        &req(),
        6881,
        None,
        target(&p, &listen),
        port_free,
    );
    assert!(matches!(
        out,
        RenewOutcome::Unchanged {
            udp_mapped: false,
            ..
        }
    ));
}

#[test]
fn renew_failure_keeps_previous_and_never_pauses() {
    let fwd = MockForwarder::new();
    fwd.push_err(PortForwardError::Gateway(3));
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), attached());
    let out = renew_and_rebind(
        &fwd,
        &eng,
        &req(),
        6881,
        None,
        target(&p, &listen),
        port_free,
    );
    assert!(matches!(out, RenewOutcome::RenewFailed(_)));
    // Renewal failure must not rebind and must never pause torrents.
    assert!(eng.calls().iter().all(|c| !matches!(
        c,
        RecordedCall::ApplySettings(_) | RecordedCall::PauseTorrent(_)
    )));
}

/// An epoch `secs` received `ago` seconds ago.
fn seen_ago(secs: u32, ago: u64) -> Option<GatewayEpoch> {
    let at = Instant::now() - Duration::from_secs(ago);
    Some(GatewayEpoch {
        secs,
        asked: at,
        at,
    })
}

/// A response is as old as its request at most. One asked for 10 s after the
/// baseline arrived and 20 s on the way may carry the epoch of either end; a
/// baseline's own delay is counted the other way.
#[test]
fn gateway_rebooted_allows_for_a_late_response() {
    let start = Instant::now();
    let epoch = |secs, asked, at| GatewayEpoch {
        secs,
        asked: start + Duration::from_secs(asked),
        at: start + Duration::from_secs(at),
    };
    let baseline = Some(epoch(1000, 0, 0));
    assert!(!gateway_rebooted(baseline, epoch(1010, 10, 30)));
    assert!(!gateway_rebooted(baseline, epoch(1030, 10, 30)));
    assert!(gateway_rebooted(baseline, epoch(1006, 10, 30)), "behind it");
    let late = Some(epoch(1000, 0, 20));
    assert!(!gateway_rebooted(late, epoch(1010, 30, 30)));
    assert!(gateway_rebooted(late, epoch(1006, 30, 30)));
}

/// RFC 6886 §3.6 at its edges, for a baseline of 1000: after 80 seconds the
/// conservative estimate is 1070, and 1068 is still within the two seconds it
/// allows. Read as "went backwards", a gateway that restarted and counted
/// past the old epoch was missed, and one whose epoch slipped a second counted.
#[test]
fn gateway_rebooted_follows_the_seven_eighths_rule() {
    let at = Instant::now();
    let seen = |secs, after| GatewayEpoch {
        secs,
        asked: at + Duration::from_secs(after),
        at: at + Duration::from_secs(after),
    };
    let rebooted = |before, now, after| gateway_rebooted(Some(seen(before, 0)), seen(now, after));

    assert!(!gateway_rebooted(None, seen(5, 0)), "no baseline yet");
    assert!(!rebooted(1000, 1080, 80), "kept pace");
    assert!(
        !rebooted(1000, 1068, 80),
        "an eighth slow, less two seconds"
    );
    assert!(rebooted(1000, 1067, 80), "one second slower");
    assert!(rebooted(100, 50, 30), "went backwards");
    assert!(
        !rebooted(1000, 998, 0),
        "a two-second step back is tolerated"
    );
    assert!(rebooted(1000, 997, 0), "three seconds back");
    // Restarted five seconds into a 30s interval, and past the old epoch.
    assert!(rebooted(10, 25, 30));
    // A baseline of 0 is a gateway that has just booted, and is a baseline.
    assert!(rebooted(0, 10, 30));
    assert!(!rebooted(u32::MAX - 10, u32::MAX, 10));
}

/// Every rebind that does not take still carries the epoch the gateway
/// answered with: the fenced, the unobserved and the refused one alike.
#[test]
fn a_failed_rebind_carries_the_gateways_epoch() {
    let p = ProfileId::new("p");
    let (observed, unobserved) = (attached(), Arc::new(unattached()));
    let fenced = || true;
    let cases = [
        RebindTarget {
            fenced: &fenced,
            ..target(&p, &observed)
        },
        target(&p, &unobserved),
        target(&p, &observed),
    ];
    for t in cases {
        let fwd = MockForwarder::new();
        fwd.push_ok_epoch(40001, 7);
        let eng = MockEngine::new();
        eng.inject_error("apply_settings", EngineError::Shutdown);
        let out = renew_and_rebind(&fwd, &eng, &req(), 6881, seen_ago(500, 30), t, port_free);
        assert!(
            matches!(
                out,
                RenewOutcome::RebindFailed {
                    epoch: GatewayEpoch { secs: 7, .. },
                    rebooted: true,
                    ..
                }
            ),
            "got {out:?}"
        );
        assert!(matches!(
            out.epoch(),
            Some((GatewayEpoch { secs: 7, .. }, true))
        ));
    }
}

#[test]
fn renew_surfaces_gateway_reboot_without_extra_work() {
    // Gateway rebooted: same port, but epoch regressed vs the baseline.
    let fwd = MockForwarder::new();
    fwd.push_ok_epoch(6881, 40);
    let eng = MockEngine::new();
    let (p, listen) = (ProfileId::new("p"), attached());
    let out = renew_and_rebind(
        &fwd,
        &eng,
        &req(),
        6881,
        seen_ago(500, 30),
        target(&p, &listen),
        port_free,
    );
    assert!(matches!(
        out,
        RenewOutcome::Unchanged {
            port: 6881,
            epoch: GatewayEpoch { secs: 40, .. },
            rebooted: true,
            ..
        }
    ));
    // The map() call already re-established the mapping — no rebind needed.
    assert!(!eng
        .calls()
        .iter()
        .any(|c| matches!(c, RecordedCall::ApplySettings(_))));
}

/// The target goes into log lines, so what it prints names the bind and the
/// profile.
#[test]
fn a_rebind_target_prints_what_it_binds() {
    let profile = ProfileId::new("acct_a");
    let listen = unattached();
    let shown = format!("{:?}", target(&profile, &listen));
    for part in ["RebindTarget", &TUNNEL.to_string(), "wg0", "acct_a", "5s"] {
        assert!(shown.contains(part), "{part} is not in {shown}");
    }
}
