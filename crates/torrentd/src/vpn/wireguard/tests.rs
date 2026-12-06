use std::process::Command;

use super::*;

#[test]
fn native_teardown_removes_the_link_before_its_rules() {
    // Rules first left the tunnel's source address routed by the main
    // table for as long as the link teardown took: a leak out of the
    // host's own interface.
    let mut seen: Vec<String> = Vec::new();
    let mut rules_left = 2;
    native::down_with("wg-a", Some(51_820), |args| {
        seen.push(args.join(" "));
        if args.get(2) == Some(&"rule") {
            if rules_left == 0 {
                return Err("no such rule".into());
            }
            rules_left -= 1;
        }
        Ok(())
    });
    assert_eq!(
        seen[0], "ip link delete dev wg-a",
        "the link goes first: {seen:?}"
    );
    assert!(
        seen[1..]
            .iter()
            .all(|c| c.contains(" rule del table 51820")),
        "then only the rules: {seen:?}",
    );
    assert_eq!(
        seen.iter().filter(|c| c.contains(" rule del ")).count(),
        4,
        "rules are deleted until none is left, in each family: {seen:?}",
    );
}

/// Teardown's rule deletions end each family on a non-zero exit, which is
/// not counted in `external_command_failures_total`; its other commands'
/// non-zero exits are. `sh` stands in for `ip` (label `other`): `sh -c
/// rule` has `rule` third, as `ip -4 rule del …` does, and exits 127. The
/// series are per test thread, so the counts are exact.
#[test]
fn a_rule_deletions_non_zero_exit_is_not_counted_as_a_failure() {
    let (failures, duration) = crate::metrics_sink::tests::external_command_series();
    let runs = || duration.with_label_values(&["other"]).get_sample_count();
    let failed = || failures.with_label_values(&["other"]).get();
    assert_eq!((runs(), failed()), (0, 0.0));

    super::super::route::del_rule(&["sh", "-c", "exit 2"]).unwrap_err();
    assert_eq!(
        (runs(), failed()),
        (1, 0.0),
        "del_rule's non-zero exit is recorded and not counted"
    );

    native::teardown_command(&["sh", "-c", "rule"]).unwrap_err();
    assert_eq!(
        (runs(), failed()),
        (2, 0.0),
        "teardown sends a rule command through del_rule"
    );

    native::teardown_command(&["sh", "-c", "exit 1"]).unwrap_err();
    assert_eq!(
        (runs(), failed()),
        (3, 1.0),
        "teardown's other commands' non-zero exits are failures"
    );
}

#[test]
fn a_missing_interface_is_a_probe_failure_not_a_missing_handshake() {
    // The distinction this enum exists for: an operator reading
    // "no handshake yet" would wait, where the truth is that half the
    // liveness check is not running.
    let r = latest_handshake_age("torrentd-nonexistent-iface");
    assert!(
        matches!(r, Err(ProbeUnavailable::Refused | ProbeUnavailable::NoTool)),
        "got {r:?}",
    );
    let r = transfer("torrentd-nonexistent-iface");
    assert!(
        matches!(r, Err(ProbeUnavailable::Refused | ProbeUnavailable::NoTool)),
        "got {r:?}",
    );
}

/// The counters are summed across peers; a link with no peers reads
/// zero, and a line that cannot be read fails the probe rather than
/// dropping that peer's traffic from the sum.
#[test]
fn transfer_sums_every_peer_and_refuses_a_line_it_cannot_read() {
    assert_eq!(parse_transfer(""), Ok(Transfer::default()));
    assert_eq!(
        parse_transfer("pkA=\t100\t2000\npkB=\t5\t7\n"),
        Ok(Transfer { rx: 105, tx: 2007 }),
    );
    for bad in ["pkA=\t100\n", "pkA=\tlots\t7\n", "pkA=\t1\t2\npkB=\n"] {
        assert_eq!(
            parse_transfer(bad),
            Err(ProbeUnavailable::Unparseable),
            "{bad:?}"
        );
    }
}

/// The freshest peer's handshake is the link's; a line whose time does
/// not read is passed over while another line reads; a handshake stamped
/// in the future is reported as such, with its skew, not as an age.
#[test]
fn the_latest_handshake_is_the_freshest_peers() {
    const NOW: u64 = 1_700_000_000;
    let read = |text: &str| parse_latest_handshake(text, Some(NOW));
    assert_eq!(
        read("pkA=\t1699999000\npkB=\t1699999900\npkC=\t0\n"),
        Ok(Handshake::Age(Duration::from_secs(100))),
        "the max across peers, a never-handshaked peer among them",
    );
    assert_eq!(
        read("pkA=\tsoon\npkB=\t1699999990\npkC=\n"),
        Ok(Handshake::Age(Duration::from_secs(10))),
        "unreadable lines beside a readable one",
    );
    assert_eq!(
        read("pkA=\tsoon\npkC=\n"),
        Err(ProbeUnavailable::Unparseable)
    );
    assert_eq!(
        read("pkA=\t1700000042\npkB=\t1699999990\n"),
        Ok(Handshake::Ahead { skew_secs: 42 }),
    );
    assert_eq!(read(""), Ok(Handshake::Never));
    assert_eq!(read(" \n\t\n"), Ok(Handshake::Never));
    assert_eq!(read("pkA=\t0\npkB=\t0\n"), Ok(Handshake::Never));
    assert_eq!(
        read(&format!("pkA=\t{NOW}\n")),
        Ok(Handshake::Age(Duration::ZERO))
    );
    assert_eq!(
        parse_latest_handshake("pkA=\t1699999000\n", None),
        Err(ProbeUnavailable::Unparseable),
        "an age with no clock to measure it by",
    );
    assert_eq!(
        parse_latest_handshake("pkA=\t0\n", None),
        Ok(Handshake::Never)
    );
}

mod props {
    use proptest::prelude::*;

    use super::*;

    /// `wg show <iface> transfer` output for peers with these counters.
    fn transfer_text(peers: &[(u64, u64)]) -> String {
        peers
            .iter()
            .enumerate()
            .map(|(i, (rx, tx))| format!("pk{i}=\t{rx}\t{tx}\n"))
            .collect()
    }

    fn sum(peers: &[(u64, u64)]) -> Transfer {
        peers
            .iter()
            .fold(Transfer::default(), |s, (rx, tx)| Transfer {
                rx: s.rx.saturating_add(*rx),
                tx: s.tx.saturating_add(*tx),
            })
    }

    proptest! {
        /// Whatever `wg` prints, each reader answers.
        #[test]
        fn the_wg_readers_never_panic(text in ".*", now in any::<Option<u64>>()) {
            let _ = parse_transfer(&text);
            let _ = parse_latest_handshake(&text, now);
            let _ = endpoint_hosts(&text);
            let _ = native::parse(&text);
        }

        /// The config reader answers on text shaped like a config too,
        /// where it reads deeper than on noise.
        #[test]
        fn the_config_reader_never_panics_on_config_shaped_text(
            lines in prop::collection::vec(
                prop_oneof![
                    Just("[Interface]".to_owned()),
                    Just("[Peer]".to_owned()),
                    "[A-Za-z ]{0,12} ?= ?[ -~]{0,48}",
                    "#.{0,12}",
                    ".{0,24}",
                ],
                0..16,
            )
        ) {
            let text = lines.join("\n");
            let _ = native::parse(&text);
            let _ = endpoint_hosts(&text);
        }

        /// The link's counters are the sum of its peers', split however
        /// the output is: reading two halves and adding them is reading
        /// the whole.
        #[test]
        fn transfer_is_additive(
            a in prop::collection::vec((any::<u64>(), any::<u64>()), 0..6),
            b in prop::collection::vec((any::<u64>(), any::<u64>()), 0..6),
        ) {
            let whole = [a.clone(), b.clone()].concat();
            prop_assert_eq!(parse_transfer(&transfer_text(&whole)), Ok(sum(&whole)));
            let (ta, tb) = (
                parse_transfer(&transfer_text(&a)).unwrap(),
                parse_transfer(&transfer_text(&b)).unwrap(),
            );
            prop_assert_eq!(
                parse_transfer(&format!("{}{}", transfer_text(&a), transfer_text(&b))),
                Ok(Transfer {
                    rx: ta.rx.saturating_add(tb.rx),
                    tx: ta.tx.saturating_add(tb.tx),
                }),
            );
        }

        /// One unreadable line fails the whole reading, wherever it is.
        #[test]
        fn one_unreadable_transfer_line_fails_the_reading(
            peers in prop::collection::vec((any::<u64>(), any::<u64>()), 0..6),
            at in any::<prop::sample::Index>(),
            bad in prop_oneof![Just("pkX=\t1\n"), Just("pkX=\tlots\t7\n"), Just("pkX=\n")],
        ) {
            let mut lines: Vec<String> =
                transfer_text(&peers).lines().map(|l| format!("{l}\n")).collect();
            lines.insert(at.index(lines.len() + 1), bad.to_owned());
            prop_assert_eq!(parse_transfer(&lines.concat()), Err(ProbeUnavailable::Unparseable));
        }

        /// The age is measured from the freshest peer, and no peer's
        /// order, nor a never-handshaked peer, moves it.
        #[test]
        fn the_handshake_age_is_the_freshest_peers(
            times in prop::collection::vec(0u64..=1_000_000, 1..8),
            now in 1_000_000u64..2_000_000,
            never in 0usize..3,
        ) {
            let mut lines: Vec<String> =
                times.iter().enumerate().map(|(i, t)| format!("pk{i}=\t{t}\n")).collect();
            lines.extend((0..never).map(|i| format!("pkN{i}=\t0\n")));
            lines.reverse();
            let latest = *times.iter().max().unwrap();
            let want = if latest == 0 {
                Handshake::Never
            } else {
                Handshake::Age(Duration::from_secs(now - latest))
            };
            prop_assert_eq!(parse_latest_handshake(&lines.concat(), Some(now)), Ok(want));
        }

        /// A handshake past the clock is never read as an age, however
        /// far past.
        #[test]
        fn a_future_handshake_is_never_an_age(
            now in 1u64..u64::MAX / 2,
            ahead in 1u64..u64::MAX / 2,
        ) {
            prop_assert_eq!(
                parse_latest_handshake(&format!("pk=\t{}\n", now + ahead), Some(now)),
                Ok(Handshake::Ahead { skew_secs: ahead }),
            );
        }
    }
}

/// [`ownership`]'s truth table, and what each answer means to the
/// teardown path: only `Foreign` is exempt from it.
#[test]
fn ownership_is_decided_by_the_keys_then_the_record() {
    use Adoption::Foreign;
    use Adoption::No;
    use Ownership::Absent;
    use Ownership::Ours;
    use Ownership::Unestablished;
    #[rustfmt::skip]
        let cases = [
            // exists, raised_here, live key, profile key
            ((false, false, None, None), Absent, No),
            // A record for a link that is gone establishes nothing.
            ((false, true, None, None), Absent, No),
            ((true, false, Some("same"), Some("same")), Ours, No),
            ((true, true, Some("same"), Some("same")), Ours, No),
            ((true, false, Some("theirs"), Some("ours")), Unestablished, Foreign),
            // A record does not outrank two keys that disagree.
            ((true, true, Some("live"), Some("rotated")), Unestablished, Foreign),
            // A keyless profile: the record decides.
            ((true, false, Some("live"), None), Unestablished, Foreign),
            ((true, true, Some("live"), None), Ours, No),
            // A link whose own key will not read: not a WireGuard device this
            // boot can identify, record or no record.
            ((true, false, None, None), Unestablished, Foreign),
            ((true, false, None, Some("expected")), Unestablished, Foreign),
            ((true, true, None, None), Unestablished, Foreign),
            ((true, true, None, Some("expected")), Unestablished, Foreign),
        ];
    for ((exists, raised, live, profile), owner, adoption) in cases {
        let case = (exists, raised, live, profile);
        assert_eq!(ownership(exists, raised, live, profile), owner, "{case:?}");
        assert_eq!(
            Adoption::from(ownership(exists, raised, live, profile)),
            adoption,
            "{case:?}",
        );
    }
}

/// The probe the exemption needs and `interface_public_key` cannot give
/// it: "no such link" told apart from "a link I cannot identify".
#[test]
fn the_existence_probe_answers_from_the_kernels_own_link_list() {
    assert!(
        !link_standing("torrentd-nonexistent-iface"),
        "a name no link carries does not exist",
    );
    assert!(
        link_standing("lo"),
        "loopback always does, and it is not a WireGuard device — which \
             is the pair of answers the keys alone conflate",
    );
}

fn raised_in(dir: &std::path::Path, boot_id: &str) -> RaisedInterfaces {
    RaisedInterfaces::with_boot_id(dir.to_path_buf(), Some(boot_id.to_string()))
}

/// The public key the live link carries when a record is written — the
/// second of the record's two witnesses. Base64 like a real one, because
/// nothing here parses it and everything here compares it.
const LIVE_KEY: &str = "SQpwDMoEnJn6CQNH0LX0dCMvuwLQFYpIXNBs1rD3BEQ=";

/// What something *else* is carrying after it takes the freed name.
const STRANGER_KEY: &str = "9i3m82SNQxVlVX9kdCS0bDhGkWJQMi1YxDvNPuUFVXQ=";

/// The two-boot recovery, at the seam that carries it.
///
/// Boot 1 raises `wg-a` and is SIGKILLed, so nothing tears it down. Boot 2
/// is a *different process* — everything boot 1 held in memory is gone —
/// and `wg-quick up` fails because the link exists. The record under
/// `Config::state_dir()` is what survives that, and it is what turns
/// `Unestablished` into `Ours` so `Adoption::Adopt` becomes reachable for
/// the one configuration for which it never was.
#[test]
fn a_boot_that_died_leaves_the_next_one_able_to_establish_ownership() {
    let dir = tempfile::tempdir().unwrap();
    let boot_one = raised_in(dir.path(), "boot-id-of-this-host");
    boot_one
        .record("wg-a", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    drop(boot_one); // SIGKILL: no teardown, no `forget`.

    let boot_two = raised_in(dir.path(), "boot-id-of-this-host");
    assert!(
        boot_two.recorded("wg-a", Some(LIVE_KEY)),
        "the record outlives the process that wrote it, which is the \
             point of putting it in the state directory — and the link it \
             named is still carrying the key it was written from",
    );
    assert_eq!(
        ownership(
            true,
            boot_two.recorded("wg-a", Some(LIVE_KEY)),
            Some(LIVE_KEY),
            None
        ),
        Ownership::Ours,
    );
}

/// And the bound on that trust: a WireGuard link cannot outlive a reboot
/// of the host, but a file under `/var/lib` can.
///
/// Without the boot-id scope, a record left by a daemon that died before a
/// reboot would vouch for any interface that took the same name
/// afterwards — the daemon tearing down a stranger's tunnel over a name
/// collision, which is exactly what the key-based exemption exists to
/// stop. Write the record without its boot id and this fails.
#[test]
fn a_record_from_an_earlier_boot_of_the_host_is_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    raised_in(dir.path(), "the-boot-that-raised-it")
        .record("wg-a", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");

    let after_reboot = raised_in(dir.path(), "a-different-boot-entirely");
    assert!(
        !after_reboot.recorded("wg-a", Some(LIVE_KEY)),
        "a link this kernel never saw raised is not this daemon's to \
             claim, even if the name and the key both happen to match",
    );
    assert_eq!(
        ownership(
            true,
            after_reboot.recorded("wg-a", Some(LIVE_KEY)),
            Some(LIVE_KEY),
            None
        ),
        Ownership::Unestablished,
        "so it falls back to the keys, and is left standing",
    );
}

/// **The retaken name.** A record whose link was removed and whose name
/// something else then took, inside one host boot, establishes nothing.
#[test]
fn a_record_whose_name_was_retaken_inside_one_boot_establishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot-throughout");
    raised
        .record("wg-a", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");

    // The operator deletes the link; something else takes the name. Same
    // kernel, same boot id, same interface name — a different link.
    assert!(
        !raised.recorded("wg-a", Some(STRANGER_KEY)),
        "the record names a link by the key it carried, not a name; a \
             link carrying someone else's key is not the one this boot raised",
    );
    assert_eq!(
        ownership(
            true,
            raised.recorded("wg-a", Some(STRANGER_KEY)),
            Some(STRANGER_KEY),
            None,
        ),
        Ownership::Unestablished,
        "so the keyless profile meets a link it cannot identify, and \
             `Unestablished` is what stops it being adopted",
    );
    assert_eq!(
        Adoption::from(ownership(
            true,
            raised.recorded("wg-a", Some(STRANGER_KEY)),
            Some(STRANGER_KEY),
            None,
        )),
        Adoption::Foreign,
        "the profile fences and the stranger's tunnel is left exactly as it \
             was found — never adopted, never torn down",
    );
    assert!(
        raised.recorded("wg-a", Some(LIVE_KEY)),
        "and the record still answers for the link it was written from, \
             or this would close the hole by disabling the recovery",
    );
}

/// A link whose key will not read is claimed by nobody, and neither is one
/// recorded by a boot that could not read a key to record.
///
/// Both are the absent-witness case, and both must answer "no": a record
/// that matches when there is nothing to compare it against is the
/// name-only claim the key witness exists to remove. A record written
/// before this change carries an empty key line and reads the same way.
#[test]
fn a_record_with_no_key_to_compare_establishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot");

    raised
        .record("wg-blind", None)
        .expect("a temporary directory accepts a write");
    assert!(
        raised.path("wg-blind").exists(),
        "the record is written — the boot id is readable",
    );
    assert!(
        !raised.recorded("wg-blind", Some(LIVE_KEY)),
        "but a record with no key in it names no link",
    );

    raised
        .record("wg-a", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    assert!(
        !raised.recorded("wg-a", None),
        "and a link whose own key will not read cannot be matched against \
             one",
    );

    // The on-disk shape a boot before this change left behind.
    std::fs::write(raised.path("wg-old"), "one-boot\n").unwrap();
    assert!(
        !raised.recorded("wg-old", Some(LIVE_KEY)),
        "a record in the old boot-id-only shape claims nothing, which is \
             the safe direction across an upgrade",
    );
}

/// A host that cannot answer what boot it is on never claims anything —
/// the conservative direction, and the behaviour before the record
/// existed.
#[test]
fn an_unreadable_boot_id_writes_no_claim_and_believes_none() {
    let dir = tempfile::tempdir().unwrap();
    let blind = RaisedInterfaces::with_boot_id(dir.path().to_path_buf(), None);
    blind
        .record("wg-a", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    assert!(
        !blind.path("wg-a").exists(),
        "a claim with nothing to scope it is not written",
    );
    assert!(!blind.recorded("wg-a", Some(LIVE_KEY)));
}

/// Teardown drops the claim with the interface, or the next boot vouches
/// for a link this one removed.
#[test]
fn tearing_the_interface_down_drops_the_claim() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot");
    raised
        .record("wg-a", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    assert!(raised.recorded("wg-a", Some(LIVE_KEY)));
    raised.forget("wg-a");
    assert!(!raised.recorded("wg-a", Some(LIVE_KEY)));
    assert!(!raised.path("wg-a").exists());
}

/// **A teardown that left the link standing keeps the record.**
#[test]
fn a_teardown_that_left_the_link_standing_keeps_the_record() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot");
    raised
        .record("wg-a", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    let mgr = WireguardManager::with_raised(raised.clone());

    // The teardown ran and the link is still there.
    mgr.drop_record_if_gone("wg-a", |_| true);
    assert!(
        raised.recorded("wg-a", Some(LIVE_KEY)),
        "the link is still standing and still ours, so the one thing that \
             can still adopt it stays on disk",
    );

    // And the ordinary teardown, where the link really did go.
    mgr.drop_record_if_gone("wg-a", |_| false);
    assert!(
        !raised.recorded("wg-a", Some(LIVE_KEY)),
        "a claim over a link that is gone would vouch for whatever takes \
             the name next",
    );
    assert!(!raised.path("wg-a").exists());
}

/// A record whose interface is not standing is swept before any bring-up
/// can consult it, and the file is gone.
#[test]
fn a_record_whose_interface_is_gone_is_swept_before_anything_reads_it() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot");
    raised
        .record("wg-gone", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    raised
        .record("wg-still-here", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    // A file that is not a record of ours shares the directory — the
    // OpenVPN pid file is the neighbour this must not touch.
    std::fs::write(dir.path().join("openvpn-tun0.pid"), "123\n").unwrap();

    let dropped = raised
        .sweep_with(|iface| iface == "wg-still-here")
        .expect("a readable state directory");

    assert_eq!(dropped, vec!["wg-gone".to_string()]);
    assert!(
        !raised.path("wg-gone").exists(),
        "a record for a link that is not standing is spent, and the file \
             is what a later boot would believe",
    );
    assert!(
        raised.path("wg-still-here").exists(),
        "and a record for a link that is standing is left alone",
    );
    assert!(
        dir.path().join("openvpn-tun0.pid").exists(),
        "the sweep owns `wireguard-<iface>.raised` and nothing else in \
             the directory it shares",
    );

    // And the entry point `boot` calls, against the kernel's own link
    // list rather than a predicate.
    let at_boot = tempfile::tempdir().unwrap();
    let gone = at_boot
        .path()
        .join("wireguard-torrentd-nonexistent-iface.raised");
    let standing = at_boot.path().join("wireguard-lo.raised");
    std::fs::write(&gone, "any-boot\n").unwrap();
    std::fs::write(&standing, "any-boot\n").unwrap();

    sweep_raised_records(at_boot.path());

    assert!(!gone.exists(), "swept before any `bring_up` can consult it");
    assert!(
        standing.exists(),
        "loopback is standing, so its record stays"
    );

    // A state directory that does not exist yet is not an error to sweep.
    sweep_raised_records(&at_boot.path().join("not-created-yet"));
}

/// The scenario in #105: an earlier run raised `wg-old` and died, and the
/// profile was then removed from the config. The record still names the
/// link by this boot and its key, so the link and its rules go, and the
/// record with them.
#[test]
fn a_link_the_record_vouches_for_is_released_and_its_record_spent() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot");
    raised.record("wg-old", Some(LIVE_KEY)).unwrap();
    let mgr = WireguardManager::with_raised(raised.clone());

    let standing = std::cell::Cell::new(true);
    let downed = std::cell::RefCell::new(Vec::<String>::new());
    let outcome = mgr.release_with(
        "wg-old",
        |_| standing.get(),
        |_| Some(LIVE_KEY.to_string()),
        |iface| {
            downed.borrow_mut().push(iface.to_string());
            standing.set(false);
        },
    );
    assert_eq!(outcome, Released::Removed);
    assert_eq!(*downed.borrow(), ["wg-old"], "the native teardown ran");
    assert!(
        !raised.path("wg-old").exists(),
        "and the record went with it"
    );
}

/// A record that does not name the link standing now (a stranger took
/// the name, or the key will not read) never tears it down. The record is
/// spent either way, as adoption spends it.
#[test]
fn a_link_the_record_does_not_vouch_for_is_left_alone() {
    for live in [Some(STRANGER_KEY.to_string()), None] {
        let dir = tempfile::tempdir().unwrap();
        let raised = raised_in(dir.path(), "one-boot");
        raised.record("wg-old", Some(LIVE_KEY)).unwrap();
        let mgr = WireguardManager::with_raised(raised.clone());

        let outcome = mgr.release_with(
            "wg-old",
            |_| true,
            |_| live.clone(),
            |_| panic!("a link the record does not vouch for is not torn down ({live:?})"),
        );
        assert_eq!(outcome, Released::NotOurs, "{live:?}");
        assert!(!raised.path("wg-old").exists(), "{live:?}");
    }

    // A record from an earlier boot of the host vouches for nothing.
    let dir = tempfile::tempdir().unwrap();
    raised_in(dir.path(), "an-earlier-boot")
        .record("wg-old", Some(LIVE_KEY))
        .unwrap();
    let mgr = WireguardManager::with_raised(raised_in(dir.path(), "this-boot"));
    let outcome = mgr.release_with(
        "wg-old",
        |_| true,
        |_| Some(LIVE_KEY.to_string()),
        |_| panic!("not this boot's link"),
    );
    assert_eq!(outcome, Released::NotOurs);
}

/// A teardown that left the link standing keeps the record, as
/// `bring_down` does, and a record whose link is gone is dropped without
/// a teardown.
#[test]
fn a_release_that_leaves_the_link_keeps_the_record_and_a_gone_link_drops_it() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot");
    raised.record("wg-stuck", Some(LIVE_KEY)).unwrap();
    raised.record("wg-gone", Some(LIVE_KEY)).unwrap();
    let mgr = WireguardManager::with_raised(raised.clone());

    let outcome = mgr.release_with("wg-stuck", |_| true, |_| Some(LIVE_KEY.to_string()), |_| {});
    assert_eq!(outcome, Released::LeftStanding);
    assert!(raised.recorded("wg-stuck", Some(LIVE_KEY)));

    let outcome = mgr.release_with(
        "wg-gone",
        |_| false,
        |_| panic!("no link, so no key to read"),
        |_| panic!("no link, so nothing to tear down"),
    );
    assert_eq!(outcome, Released::Gone);
    assert!(!raised.path("wg-gone").exists());
}

/// `release_recorded` looks only at interfaces `keep` does not name, and
/// only at this module's records in the directory it shares.
#[test]
fn release_recorded_skips_what_keep_names_and_files_that_are_not_records() {
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "wireguard-torrentd-nx-a.raised",
        "wireguard-torrentd-nx-b.raised",
        "wireguard-.raised",
        "openvpn-tun0.pid",
    ] {
        std::fs::write(dir.path().join(name), "any-boot\n").unwrap();
    }
    let released =
        release_recorded(dir.path(), |iface| iface == "torrentd-nx-b").expect("readable");
    assert_eq!(
        released,
        [("torrentd-nx-a".to_string(), Released::Gone)],
        "the kept interface is not looked at, and neither is a file that is not a record",
    );
    assert!(dir.path().join("wireguard-torrentd-nx-b.raised").exists());
    assert!(dir.path().join("openvpn-tun0.pid").exists());

    assert!(
        release_recorded(&dir.path().join("never-created"), |_| false)
            .unwrap()
            .is_empty(),
        "no state directory is no records",
    );
}

/// An unreadable state directory is **reported**, not read as "no
/// records"; a missing one is no records.
#[test]
fn a_state_directory_that_cannot_be_read_is_reported_rather_than_read_as_empty() {
    let dir = tempfile::tempdir().unwrap();

    let missing = dir.path().join("never-created");
    assert!(raised_in(&missing, "one-boot")
        .sweep_with(|_| false)
        .expect("a directory that is not there is no records to sweep")
        .is_empty(),);

    // A *file* where the state directory should be cannot be read as one,
    // and that is a failure rather than an emptiness.
    let blocked = dir.path().join("a-file");
    std::fs::write(&blocked, "").unwrap();
    let err = raised_in(&blocked, "one-boot")
        .sweep_with(|_| false)
        .expect_err("a state directory that cannot be read is reported");
    assert_ne!(
        err.kind(),
        std::io::ErrorKind::NotFound,
        "and it is told apart from the tolerated-missing case, or the \
             report is back to being a swallow with extra steps",
    );
}

/// `record` creates the state directory it writes into, and says so when
/// it cannot.
#[test]
fn a_record_creates_the_state_directory_it_writes_into() {
    let dir = tempfile::tempdir().unwrap();
    let absent = dir.path().join("relocated").join("state");
    assert!(!absent.exists(), "the directory does not exist yet");

    let raised = raised_in(&absent, "one-boot");
    raised
        .record("wg-a", Some(LIVE_KEY))
        .expect("a missing state directory is created, not reported");

    assert!(
        raised.recorded("wg-a", Some(LIVE_KEY)),
        "and the record is readable back",
    );

    // And a failure is returned rather than swallowed: a *file* where the
    // directory should be cannot be created into.
    let blocked = dir.path().join("a-file");
    std::fs::write(&blocked, "").unwrap();
    let err = raised_in(&blocked.join("state"), "one-boot")
        .record("wg-a", Some(LIVE_KEY))
        .expect_err("a state directory that cannot exist is reported");
    assert!(
        !err.to_string().is_empty(),
        "the caller has something to log against the path",
    );
}

/// Any outcome that is not an adoption spends the record — and the probes
/// run even when there is one.
///
/// `lo` always exists, is never a WireGuard device, and has an address: a
/// record for it must not get it adopted.
#[test]
fn a_link_this_boot_cannot_identify_is_refused_and_its_record_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot");
    raised
        .record("lo", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    assert!(
        raised.path("lo").exists(),
        "the record is in place to be believed",
    );

    let mgr = WireguardManager::with_raised(raised.clone());
    let profile = VpnTunnel {
        r#type: torrentd_engine::VpnType::Wireguard,
        interface: "lo".to_string(),
        // No such file, so `profile_public_key` reads `None` — the keyless
        // profile the record exists for.
        config_path: dir.path().join("no-such-profile.conf"),
    };

    assert_eq!(
        mgr.adoptable(&profile),
        Adoption::Foreign,
        "`wg show lo public-key` answers nothing, so no key identifies \
             this link as ours and no record may stand in for one",
    );
    assert!(
        !raised.path("lo").exists(),
        "and the record that pointed at it is spent, or the next boot \
             makes the same claim again",
    );
}

/// The destructive branch, shut.
///
/// A non-adoption over a link that was **already standing** when the
/// bring-up started is `ForeignInterface`, never `Spawn`, which the caller
/// tears down; one over a name that was free is `Spawn`.
#[test]
fn a_link_that_was_standing_before_the_attempt_is_never_torn_down() {
    let spawn_text = "wg-quick up exited with exit status: 1";

    assert!(
        matches!(
            refusal("wg-a", true, Adoption::No, spawn_text),
            Err(VpnError::ForeignInterface { .. })
        ),
        "a refusal over a link this attempt did not create fences the \
             profile; `Spawn` here is what reached the teardown arm",
    );
    assert!(
        matches!(
            refusal("wg-a", true, Adoption::Foreign, spawn_text),
            Err(VpnError::ForeignInterface { .. })
        ),
        "and the key-based refusal is unchanged",
    );
    assert!(
        matches!(
            refusal("wg-a", false, Adoption::No, spawn_text),
            Err(VpnError::Spawn(_))
        ),
        "while a bring-up that found the name free owns whatever \
             `wg-quick up` half-created, and that is the one failure the \
             teardown arm exists for",
    );
    assert!(
        matches!(
            refusal("wg-a", false, Adoption::Foreign, spawn_text),
            Err(VpnError::ForeignInterface { .. })
        ),
        "a link that appeared mid-attempt and is not ours is still not \
             ours to remove",
    );
    assert_eq!(
        refusal(
            "wg-a",
            true,
            Adoption::Adopt(
                IpAddr::V4(std::net::Ipv4Addr::new(10, 2, 0, 2)),
                Ground::RaisedThisBoot,
            ),
            spawn_text,
        )
        .expect("an adoption is a bring-up that succeeded"),
        IpAddr::V4(std::net::Ipv4Addr::new(10, 2, 0, 2)),
        "and the recovery path decision 44 exists to reach is untouched",
    );
}

/// The adoption log line names the ground it was granted on, as a token an
/// operator can filter a log on.
///
/// Two things, and the first is why this test exists at all. The warn used
/// to assert "the existing tunnel of the same public key" on **every**
/// adoption, including the ones granted on the record with no key read on
/// either side — the operator told the opposite of what happened. So the
/// ground has to reach the field, and the two grounds have to be
/// distinguishable in it.
///
/// The second is the representation. This is a structured tracing field
/// value, where `ProbeUnavailable::as_str` one screen up emits `no_tool`
/// and `refused` and `DownReason::as_str` emits a Prometheus label, and it
/// emitted an English clause with spaces and an apostrophe in it. A field
/// nobody can write a filter against is not a field. Put a sentence back
/// and the token assertions fail.
#[test]
fn the_two_grounds_for_adoption_are_told_apart() {
    assert_eq!(Ground::MatchingKey.as_str(), "matching_key");
    assert_eq!(Ground::RaisedThisBoot.as_str(), "raised_this_boot");
    for ground in [Ground::MatchingKey, Ground::RaisedThisBoot] {
        let token = ground.as_str();
        assert!(
            !token.is_empty()
                && token
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "a structured field value is a token an operator filters on, \
                 as `ProbeUnavailable::as_str` and `DownReason::as_str` emit \
                 one screen away; got {token:?}",
        );
    }
}

/// Why a `wg` probe gave no answer reaches the VPN monitor's log as the
/// `reason` field, which an operator filters on: each cause has its own
/// token, in the shape `Ground::as_str` above is held to.
#[test]
fn each_reason_a_probe_gave_no_answer_is_its_own_token() {
    let tokens = [
        (ProbeUnavailable::NoTool, "no_tool"),
        (ProbeUnavailable::Refused, "refused"),
        (ProbeUnavailable::Unparseable, "unparseable"),
        (ProbeUnavailable::TimedOut, "timed_out"),
        (ProbeUnavailable::TaskFailed, "task_failed"),
    ];
    for (why, token) in tokens {
        assert_eq!(why.as_str(), token, "{why:?}");
    }
}

/// The boot id scopes every record of a raised interface, so it is the
/// kernel's own, read whole: a constant would carry a claim across a reboot,
/// and `None` would make every raised link one the next boot fences.
#[test]
fn the_boot_id_is_the_kernels_for_this_boot() {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .expect("Linux exposes the boot id");
    let boot_id = current_boot_id().expect("a readable boot id is returned");
    assert_eq!(boot_id, kernel.trim(), "the boot id, without its newline");
    assert_eq!(
        boot_id.len(),
        36,
        "a boot id is a UUID in its text form: {boot_id:?}"
    );
}

/// The record is per interface, beside the OpenVPN pid file and named so
/// the two cannot collide in the one directory they share.
#[test]
fn each_interfaces_claim_is_its_own_file_in_the_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot");
    raised
        .record("wg-a", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    assert!(raised.recorded("wg-a", Some(LIVE_KEY)));
    assert!(
        !raised.recorded("wg-b", Some(LIVE_KEY)),
        "raising one interface claims one interface, whatever key another \
             link of another name happens to carry",
    );
    assert_eq!(
        raised.path("wg-a"),
        dir.path().join("wireguard-wg-a.raised"),
        "openvpn-<iface>.pid is the neighbour this must not collide with",
    );
}

/// The manager refuses a hooked config, which only `wg-quick` would run,
/// before anything reaches the host.
#[test]
fn a_hooked_config_is_refused_before_bring_up() {
    let dir = tempfile::tempdir().unwrap();
    let hooked = dir.path().join("tdnx-hook.conf");
    std::fs::write(
        &hooked,
        PROVIDER_CONF.replace("DNS = 10.2.0.1", "PostUp = wg set %i private-key /k"),
    )
    .unwrap();
    let mgr = WireguardManager::new(dir.path().join("state"));
    let refused = mgr
        .raise(&VpnTunnel {
            r#type: torrentd_engine::VpnType::Wireguard,
            interface: "tdnx-hook".to_string(),
            config_path: hooked,
        })
        .expect("a refusal is not an I/O error")
        .expect_err("the native parser refuses the hook");
    assert!(refused.to_string().contains("PostUp"), "got {refused}");
}

#[test]
fn the_dns_servers_are_the_addresses_on_the_interface_s_dns_lines() {
    assert_eq!(
        dns_servers(PROVIDER_CONF).unwrap(),
        vec!["10.2.0.1".parse::<std::net::IpAddr>().unwrap()]
    );
    // Search domains are skipped, a repeat is named once, and a second line
    // adds to the first.
    let two = PROVIDER_CONF.replace(
        "DNS = 10.2.0.1",
        "DNS = 10.2.0.1, vpn.example, fd00::1\nDNS = 10.2.0.1, 10.2.0.3",
    );
    assert_eq!(
        dns_servers(&two).unwrap(),
        ["10.2.0.1", "fd00::1", "10.2.0.3"]
            .map(|s| s.parse::<std::net::IpAddr>().unwrap())
            .to_vec()
    );
    let none = PROVIDER_CONF.replace("DNS = 10.2.0.1", "");
    assert!(dns_servers(&none).unwrap().is_empty());
    assert!(dns_servers("not a config").is_err());
}

const PROVIDER_CONF: &str = "\
# a provider's config
[Interface]
PrivateKey = SQpwDMoEnJn6CQNH0LX0dCMvuwLQFYpIXNBs1rD3BEQ=
Address = 10.2.0.2/32, fd00::2/128
DNS = 10.2.0.1
mtu = 1380

[Peer]
PublicKey = 9i3m82SNQxVlVX9kdCS0bDhGkWJQMi1YxDvNPuUFVXQ=
AllowedIPs = 0.0.0.0/0,::/0
Endpoint = 203.0.113.7:51820 # the exit
";

/// The `wg-quick` keys come out, everything `wg setconf` reads stays in,
/// and `DNS` is reported as ignored rather than dropped silently.
#[test]
fn a_provider_config_is_split_into_what_wg_takes_and_what_ip_does() {
    let p = native::parse(PROVIDER_CONF).expect("a plain provider config parses");
    assert_eq!(p.addresses, ["10.2.0.2/32", "fd00::2/128"]);
    assert_eq!(p.allowed_ips, ["0.0.0.0/0", "::/0"]);
    assert_eq!(p.mtu, Some(1380), "keys match case-insensitively");
    assert!(p.route);
    assert_eq!(p.ignored, ["DNS"]);
    for gone in ["Address", "DNS", "mtu"] {
        assert!(
            !p.wg_conf.contains(gone),
            "{gone} is a wg-quick key and `wg setconf` rejects it:\n{}",
            p.wg_conf,
        );
    }
    for kept in [
        "[Interface]",
        "PrivateKey = ",
        "[Peer]",
        "PublicKey = ",
        "AllowedIPs = ",
        "Endpoint = ",
    ] {
        assert!(p.wg_conf.contains(kept), "{kept} is for wg:\n{}", p.wg_conf);
    }
}

/// The exit a tracker sees is the `[Peer]`'s `Endpoint` host: the port
/// and an IPv6 literal's brackets come off, a comment is not part of it,
/// case does not tell two hosts apart, and nothing outside `[Peer]`
/// counts.
#[test]
fn the_endpoint_host_is_read_from_each_peer_without_its_port() {
    assert_eq!(super::endpoint_hosts(PROVIDER_CONF), ["203.0.113.7"]);
    let two_peers = "\
[Interface]
Endpoint = 198.51.100.1:1
[peer]
endpoint = NL-FREE-7.Example.net:51820
[Peer]
Endpoint = [2001:DB8::1]:51820
[Peer]
Endpoint = nl-free-7.example.net:443
[Peer]
PublicKey = x
";
    assert_eq!(
        super::endpoint_hosts(two_peers),
        ["nl-free-7.example.net", "2001:db8::1"],
    );
    assert!(super::endpoint_hosts("[Interface]\nAddress = 10.0.0.2/32\n").is_empty());
}

/// Hooks are refused by name rather than skipped: the documented
/// `PostUp = wg set %i private-key …` would otherwise leave a link with
/// no key, which comes up and never handshakes.
#[test]
fn hooks_and_a_named_table_are_refused_and_table_off_is_honoured() {
    let with = |line: &str| PROVIDER_CONF.replace("DNS = 10.2.0.1", line);
    let e = native::parse(&with("PostUp = wg set %i private-key /etc/wireguard/k"))
        .expect_err("a hook is not run under the daemon's uid");
    assert!(e.contains("PostUp"), "got {e}");
    let e = native::parse(&with("Table = 1234")).expect_err("a numeric table");
    assert!(e.contains("Table"), "got {e}");
    let p = native::parse(&with("Table = off")).unwrap();
    assert!(!p.route, "Table = off adds no routes and no rules");
    let e = native::parse(&PROVIDER_CONF.replace("Address = 10.2.0.2/32, fd00::2/128", ""))
        .expect_err("no Address, nothing to bind a profile to");
    assert!(e.contains("Address"), "got {e}");
}

/// The private key in [`PROVIDER_CONF`], whose every malformed spelling
/// below must be refused without the refusal carrying it.
const KEY: &str = "SQpwDMoEnJn6CQNH0LX0dCMvuwLQFYpIXNBs1rD3BEQ=";

/// A secret key `wg` cannot read is refused at parse, by name and line,
/// never by value: handed on, `wg setconf` echoes it on stderr into the
/// profile's failure reason. A misspelt key, a line outside a section
/// and a line with no `=` are refused the same way, since `wg` echoes the
/// whole line for those.
#[test]
fn a_key_wg_cannot_read_is_refused_without_its_value() {
    let private = |line: &str| PROVIDER_CONF.replace(&format!("PrivateKey = {KEY}"), line);
    for (line, names) in [
        (format!("PrivateKey = \"{KEY}\""), "line 3: PrivateKey"),
        (format!("privatekey = {KEY}x"), "line 3: privatekey"),
        (format!("PrivateKey = {KEY};"), "line 3: PrivateKey"),
        (format!("PrivateKey = {}", &KEY[..43]), "line 3: PrivateKey"),
        // `wg` refuses a key whose last character leaves bits set past
        // the 32 bytes: `...rD3BEQ=` reads, `...rD3BER=` does not.
        (
            format!("PrivateKey = {}R=", &KEY[..42]),
            "line 3: PrivateKey",
        ),
        // `wg` reads `Private Key` as `PrivateKey`, so its value is held
        // to the same check.
        (format!("Private Key = \"{KEY}\""), "line 3: PrivateKey"),
        ("PrivateKey =".to_string(), "line 3: PrivateKey"),
        (format!("PrivteKey = {KEY}"), "line 3: PrivteKey"),
        (format!("PrivateKey: {KEY}"), "line 3"),
        (format!("PrivateKey {KEY}"), "line 3"),
        (format!("PrivateKey\t{}", &KEY[..43]), "line 3 is neither"),
        // `wg` strips only ASCII whitespace, so it reads
        // `Private<U+00A0>Key` as a key it does not know and would echo
        // the line; the name is not letters only, so it is not shown.
        (format!("Private\u{a0}Key = {KEY}"), "line 3 is not a key"),
        (
            format!("Private\u{2003}Key = \"{KEY}\""),
            "line 3 is not a key",
        ),
        // `wg` keeps a Unicode space around a value, so the key fails
        // its base64 read and the line is echoed.
        (format!("PrivateKey = \u{a0}{KEY}"), "line 3: PrivateKey"),
        (format!("PrivateKey = {KEY}\u{2003}"), "line 3: PrivateKey"),
        // A line of nothing but a Unicode space is not blank to `wg`.
        (format!("PrivateKey = {KEY}\n\u{a0}"), "line 4 is neither"),
    ] {
        let e = native::parse(&private(&line)).expect_err(&line);
        assert!(!e.contains(&KEY[..43]), "{line:?} leaked the key: {e}");
        assert!(e.contains(names), "{line:?} should name {names:?}: {e}");
    }
    let e = native::parse(&format!("PrivateKey = \"{KEY}\"\n{PROVIDER_CONF}"))
        .expect_err("a key before any section");
    assert!(
        e.contains("line 1: PrivateKey") && !e.contains(&KEY[..43]),
        "got {e}"
    );

    let psk = PROVIDER_CONF.replace(
        "AllowedIPs = 0.0.0.0/0,::/0",
        &format!("AllowedIPs = 0.0.0.0/0,::/0\nPresharedKey = '{KEY}'"),
    );
    let e = native::parse(&psk).expect_err("a quoted preshared key");
    assert!(
        e.contains("PresharedKey") && !e.contains(&KEY[..43]),
        "got {e}"
    );

    // What `wg` does accept still parses: a preshared key, the other keys
    // it reads, whitespace inside the value, the key name and the
    // section header, and sections in any case.
    let full = PROVIDER_CONF
        .replace("[Interface]", "[ interface ]")
        .replace("[Peer]", "[ Pe er ]")
        .replace(
            &format!("PrivateKey = {KEY}"),
            // `\v` is whitespace to `wg`'s `isspace`, though not to
            // Rust's `is_ascii_whitespace`.
            &format!(
                "Private\x0bKey = {}\x0b {}\nListen Port = 51820\nFwMark = 0x1\n\x0b",
                &KEY[..20],
                &KEY[20..]
            ),
        )
        .replace(
            "AllowedIPs = 0.0.0.0/0,::/0",
            &format!("AllowedIPs = 0.0.0.0/0,::/0\nPresharedKey = {KEY}\nPersistentKeepalive = 25"),
        );
    native::parse(&full).unwrap_or_else(|e| panic!("{e}\n{full}"));
}

/// The second guard: whatever `wg setconf` echoes of its input is cut
/// out of the refusal. This is `wg`'s own stderr for a quoted key, as
/// `exec::run_ok` reports it.
#[test]
fn what_wg_setconf_echoes_never_reaches_the_refusal() {
    let echoed = format!(
        "`wg setconf wg-a /dev/stdin` exited exit status: 1: Key is not the correct length \
             or format: `\"{KEY}\"'\nConfiguration parsing error"
    );
    let refused = native::configure_with(
        "wg-a",
        &parsed(false),
        |p: &str, _: &[&str], _: Option<&str>| {
            if p == "wg" {
                Err(echoed.clone())
            } else {
                Ok(())
            }
        },
        |_, _, _| Ok(()),
        |_, _| Ok(super::super::route::RouteProbe::ViaTunnel),
    );
    let Err(native::UpFailure::Refused(why)) = refused else {
        panic!("a wg setconf failure is a refusal: {refused:?}");
    };
    assert!(!why.contains(&KEY[..43]), "leaked the key: {why}");
    assert_eq!(
        why,
        "`wg setconf wg-a /dev/stdin` exited exit status: 1: Key is not the correct length \
             or format: `<redacted>'\nConfiguration parsing error",
    );

    for (stderr, want) in [
        (
            format!("Line unrecognized: `PrivateKey={KEY}'"),
            "Line unrecognized: `<redacted>'",
        ),
        // A key holding an apostrophe or a backtick is cut through the
        // last apostrophe on its line, so no part of it is left behind.
        (format!("bad: `ab'c{KEY}' tail"), "bad: `<redacted>' tail"),
        (format!("bad: `a`b{KEY}"), "bad: `<redacted>'"),
        ("no quotes here".to_string(), "no quotes here"),
    ] {
        assert_eq!(native::redact_echo(&stderr), want);
    }
}

/// A split `AllowedIPs` is refused before anything is created: the
/// daemon routes only `AllowedIPs` through the tunnel, so the health
/// monitor's probe to 1.1.1.1 would fall through to the main table and
/// fence the profile on its first poll. Drop the check from `parse` and
/// the first assertion fails.
#[test]
fn allowed_ips_the_route_probe_cannot_validate_are_refused_at_parse() {
    let with = |allowed: &str| {
        PROVIDER_CONF.replace(
            "AllowedIPs = 0.0.0.0/0,::/0",
            &format!("AllowedIPs = {allowed}"),
        )
    };
    let e = native::parse(&with("10.0.0.0/8, 192.168.0.0/16"))
        .expect_err("a split tunnel that does not hold 1.1.1.1");
    assert!(
        e.contains("does not cover 1.1.1.1") && e.contains("route_mismatch"),
        "got {e}"
    );
    native::parse(&with("::/0")).expect_err("no IPv4 route at all, but an IPv4 address");
    for covering in [
        "0.0.0.0/0",
        "1.0.0.0/8, 10.0.0.0/8",
        "1.1.1.1/32",
        "1.1.1.1",
    ] {
        let allowed = format!("{covering}, ::/0");
        native::parse(&with(&allowed)).unwrap_or_else(|e| panic!("{allowed}: {e}"));
    }
    let off = with("10.0.0.0/8").replace("DNS = 10.2.0.1", "Table = off");
    native::parse(&off).expect("Table = off routes nothing; the bring-up probe judges it");
}

/// #534: the same rule for the IPv6 probe. An IPv6 `Address` beside
/// `AllowedIPs` that route no IPv6 to `2606:4700:4700::1111` would come
/// up and be fenced `route_mismatch` on the monitor's first poll, which
/// asks from each global IPv6 address too. Drop the IPv6 check from
/// `parse` and the first assertion fails.
#[test]
fn an_ipv6_address_the_route_probe_cannot_validate_is_refused_at_parse() {
    let with = |address: &str, allowed: &str| {
        PROVIDER_CONF
            .replace(
                "Address = 10.2.0.2/32, fd00::2/128",
                &format!("Address = {address}"),
            )
            .replace(
                "AllowedIPs = 0.0.0.0/0,::/0",
                &format!("AllowedIPs = {allowed}"),
            )
    };
    let e = native::parse(&with("10.2.0.2/32, fd00::2/128", "0.0.0.0/0"))
        .expect_err("an IPv6 address with no IPv6 route");
    assert!(
        e.contains("does not cover 2606:4700:4700::1111")
            && e.contains("fd00::2")
            && e.contains("route_mismatch"),
        "got {e}"
    );
    native::parse(&with("10.2.0.2/32, 2001:db8::2/128", "0.0.0.0/0, fd00::/8"))
        .expect_err("a split IPv6 AllowedIPs that misses the probe's destination");
    for covering in ["::/0", "2606:4700::/32", "2606:4700:4700::1111/128"] {
        let allowed = format!("0.0.0.0/0, {covering}");
        native::parse(&with("10.2.0.2/32, fd00::2/128", &allowed))
            .unwrap_or_else(|e| panic!("{allowed}: {e}"));
    }
    // Addresses the monitor never probes from: none, or only a
    // link-local one, which the kernel does not give global scope.
    for address in ["10.2.0.2/32", "10.2.0.2/32, fe80::2/64"] {
        native::parse(&with(address, "0.0.0.0/0")).unwrap_or_else(|e| panic!("{address}: {e}"));
    }
    let off =
        with("10.2.0.2/32, fd00::2/128", "0.0.0.0/0").replace("DNS = 10.2.0.1", "Table = off");
    native::parse(&off).expect("Table = off routes nothing; the bring-up probe judges it");
}

/// #534: the bring-up asks the monitor's IPv6 question too. With the
/// IPv4 route by the tunnel and the IPv6 one leaving by eth0, the link
/// is lowered as `Unrouted`, naming the IPv6 source and destination;
/// each source is asked once, the IPv4 one first. Ask only the IPv4
/// address and the first assertion fails.
#[test]
fn the_bring_up_probe_asks_from_each_ipv6_address_too() {
    use super::super::route::RouteProbe;
    use super::super::route::RouteProbeUnavailable;
    let ok_run = |_: &str, _: &[&str], _: Option<&str>| Ok(());
    let v4: IpAddr = "10.2.0.2".parse().unwrap();
    let v6: IpAddr = "fd00::2".parse().unwrap();
    for table_off in [false, true] {
        let mut asked = Vec::new();
        let refused = native::configure_with(
            "wg-a",
            &parsed(table_off),
            ok_run,
            |_, _, _| Ok(()),
            |_, src| {
                asked.push(src);
                Ok(if src == v6 {
                    RouteProbe::Elsewhere(format!(
                        "leaves by eth0: 2606:4700:4700::1111 from {src} via fe80::1 dev eth0"
                    ))
                } else {
                    RouteProbe::ViaTunnel
                })
            },
        );
        assert!(
            matches!(&refused, Err(native::UpFailure::Unrouted(why))
                    if why.contains("from fd00::2 to 2606:4700:4700::1111")),
            "table_off={table_off}: {refused:?}"
        );
        assert_eq!(asked, [v4, v6], "table_off={table_off}");
    }

    // Every source by the tunnel is up; an IPv4 route that already
    // leaves is the answer, with IPv6 not asked; and a probe that
    // cannot run stops the questions without failing the bring-up.
    let mut asked = Vec::new();
    assert_eq!(
        native::configure_with(
            "wg-a",
            &parsed(false),
            ok_run,
            |_, _, _| Ok(()),
            |_, src| {
                asked.push(src);
                Ok(RouteProbe::ViaTunnel)
            }
        ),
        Ok(())
    );
    assert_eq!(asked, [v4, v6]);
    let mut asked = Vec::new();
    let refused = native::configure_with(
        "wg-a",
        &parsed(false),
        ok_run,
        |_, _, _| Ok(()),
        |_, src| {
            asked.push(src);
            elsewhere()
        },
    );
    assert!(
        matches!(&refused, Err(native::UpFailure::Unrouted(why))
                if why.contains("from 10.2.0.2 to 1.1.1.1")),
        "{refused:?}"
    );
    assert_eq!(asked, [v4]);
    let mut asked = Vec::new();
    assert_eq!(
        native::configure_with(
            "wg-a",
            &parsed(false),
            ok_run,
            |_, _, _| Ok(()),
            |_, src| {
                asked.push(src);
                Err(RouteProbeUnavailable::NoTool)
            }
        ),
        Ok(())
    );
    assert_eq!(asked, [v4]);
}

fn parsed(table_off: bool) -> native::Parsed {
    let text = if table_off {
        PROVIDER_CONF.replace("DNS = 10.2.0.1", "Table = off")
    } else {
        PROVIDER_CONF.to_string()
    };
    native::parse(&text).unwrap()
}

fn elsewhere() -> Result<super::super::route::RouteProbe, super::super::route::RouteProbeUnavailable>
{
    Ok(super::super::route::RouteProbe::Elsewhere(
        "leaves by eth0: 1.1.1.1 from 10.2.0.2 via 192.168.1.1 dev eth0".into(),
    ))
}

/// Which failure of the configure step is which: the route install
/// failing, the kernel still routing elsewhere after it, and a
/// `Table = off` link that nothing routes through the tunnel are all
/// `Unrouted` — reported as `RoutingFailed`, since the link did come up —
/// and a failure before routing is a refusal. A probe that could not run
/// is not a failure, as it is not for the health monitor.
#[test]
fn the_configure_step_tells_a_routing_failure_from_a_refusal() {
    let ok_run = |_: &str, _: &[&str], _: Option<&str>| Ok(());
    let via = |_: &str, _: IpAddr| Ok(super::super::route::RouteProbe::ViaTunnel);

    assert_eq!(
        native::configure_with("wg-a", &parsed(false), ok_run, |_, _, _| Ok(()), via),
        Ok(())
    );
    assert!(matches!(
        native::configure_with(
            "wg-a",
            &parsed(false),
            ok_run,
            |_, _, _| Err("ip rule add: Operation not permitted".to_string()),
            via,
        ),
        Err(native::UpFailure::Unrouted(cause)) if cause.contains("Operation not permitted")
    ));
    assert!(matches!(
        native::configure_with(
            "wg-a",
            &parsed(false),
            ok_run,
            |_, _, _| Ok(()),
            |_, _| { elsewhere() }
        ),
        Err(native::UpFailure::Unrouted(_))
    ));

    let mut installed = false;
    let refused = native::configure_with(
        "wg-a",
        &parsed(true),
        ok_run,
        |_, _, _| {
            installed = true;
            Ok(())
        },
        |_, src| {
            assert_eq!(src, IpAddr::V4(std::net::Ipv4Addr::new(10, 2, 0, 2)));
            elsewhere()
        },
    );
    assert!(!installed, "Table = off installs nothing");
    assert!(
        matches!(&refused, Err(native::UpFailure::Unrouted(why))
                if why.contains("Table = off") && why.contains("route_mismatch")),
        "the link came up, so it is reported as lowered for want of routing: {refused:?}"
    );
    assert_eq!(
        native::configure_with("wg-a", &parsed(true), ok_run, |_, _, _| Ok(()), via),
        Ok(()),
        "Table = off with the operator's own routing through the tunnel"
    );
    assert_eq!(
        native::configure_with(
            "wg-a",
            &parsed(true),
            ok_run,
            |_, _, _| Ok(()),
            |_, _| { Err(super::super::route::RouteProbeUnavailable::NoTool) }
        ),
        Ok(())
    );
    assert!(matches!(
        native::configure_with(
            "wg-a",
            &parsed(false),
            |p: &str, _: &[&str], _: Option<&str>| if p == "wg" {
                Err("wg setconf: Invalid argument".to_string())
            } else {
                Ok(())
            },
            |_, _, _| Ok(()),
            via,
        ),
        Err(native::UpFailure::Refused(_))
    ));
}

/// A link that came up and was lowered for want of routing is
/// `RoutingFailed`, as OpenVPN reports it, so `vpn check --bring-up`
/// says it came up. It was reported as `Spawn` through the adoption
/// path, which read as a link that never appeared.
#[test]
fn a_link_lowered_for_want_of_routing_is_reported_as_routing_failed() {
    let dir = tempfile::tempdir().unwrap();
    let mgr = WireguardManager::with_raised(raised_in(dir.path(), "one-boot"));
    let profile = VpnTunnel {
        r#type: torrentd_engine::VpnType::Wireguard,
        interface: "tdnx-absent".to_string(),
        config_path: dir.path().join("tdnx-absent.conf"),
    };
    let r = mgr.raise_failed(
        &profile,
        false,
        native::UpFailure::Unrouted("ip rule add: Operation not permitted".to_string()),
    );
    assert!(
        matches!(&r, Err(VpnError::RoutingFailed { iface, cause })
                if iface == "tdnx-absent" && cause.contains("Operation not permitted")),
        "{r:?}"
    );
    assert!(matches!(
        mgr.raise_failed(&profile, false, native::UpFailure::Refused("no".into())),
        Err(VpnError::Spawn(_))
    ));
}

fn native_manager(raised: RaisedInterfaces) -> WireguardManager {
    WireguardManager::with_raised(raised)
}

/// A native bring-up that is refused — a config it will not apply, or
/// `ip link add` on a name that is taken — is a refusal and not an I/O
/// error, so it reaches `adoptable` and `refusal` exactly as a failed
/// `wg-quick up` does. Return the refusal as `Err` from `raise` and the
/// first assertion fails; the link is then never considered for adoption.
#[test]
fn a_refused_native_bring_up_goes_through_adoption_like_wg_quick() {
    let dir = tempfile::tempdir().unwrap();
    let mgr = native_manager(raised_in(dir.path(), "one-boot"));
    let hooked = dir.path().join("tdnx-absent.conf");
    std::fs::write(
        &hooked,
        PROVIDER_CONF.replace("DNS = 10.2.0.1", "PostUp = wg set %i private-key /k"),
    )
    .unwrap();

    // A parse refusal, over a name that is free: nothing was created, so
    // this is the ordinary bring-up failure.
    let profile = VpnTunnel {
        r#type: torrentd_engine::VpnType::Wireguard,
        interface: "tdnx-absent".to_string(),
        config_path: hooked.clone(),
    };
    let native::UpFailure::Refused(refused) = mgr
        .raise(&profile)
        .expect("a refusal is not an I/O error")
        .expect_err("a hook is refused before anything is run")
    else {
        panic!("a parse refusal is a refusal");
    };
    assert!(refused.contains("PostUp"), "got {refused}");
    assert_eq!(mgr.adoptable(&profile), Adoption::No);
    assert!(matches!(
        refusal(&profile.interface, false, mgr.adoptable(&profile), &refused),
        Err(VpnError::Spawn(_))
    ));

    // `ip link add` on a taken name (`lo`, which is no WireGuard link):
    // refused, then declined by `adoptable` and fenced, never torn down.
    let plain = dir.path().join("lo.conf");
    std::fs::write(&plain, PROVIDER_CONF).unwrap();
    let profile = VpnTunnel {
        r#type: torrentd_engine::VpnType::Wireguard,
        interface: "lo".to_string(),
        config_path: plain,
    };
    let native::UpFailure::Refused(refused) = mgr
        .raise(&profile)
        .expect("a refusal is not an I/O error")
        .expect_err("`lo` exists, so `ip link add` fails")
    else {
        panic!("`ip link add` failing is a refusal");
    };
    assert!(matches!(
        refusal(&profile.interface, true, mgr.adoptable(&profile), &refused),
        Err(VpnError::ForeignInterface { .. })
    ));
}

/// The native teardown removes only a link this boot's record names by
/// the key it carries. A link root raised and the daemon adopted has no
/// record, and `ip link delete` on it would leave a hooked config with
/// nothing to raise or adopt at the next start. Make the check always
/// true and the first assertion fails.
#[test]
fn the_native_teardown_spares_a_link_this_boot_did_not_raise() {
    let dir = tempfile::tempdir().unwrap();
    let raised = raised_in(dir.path(), "one-boot");
    let mgr = native_manager(raised.clone());
    assert!(
        !mgr.native_teardown_permitted("wg-a", Some(LIVE_KEY)),
        "no record: root raised it, or it was adopted",
    );
    raised
        .record("wg-a", Some(LIVE_KEY))
        .expect("a temporary directory accepts a write");
    assert!(
        mgr.native_teardown_permitted("wg-a", Some(LIVE_KEY)),
        "the daemon's own link",
    );
    assert!(
        !mgr.native_teardown_permitted("wg-a", Some(STRANGER_KEY)),
        "a name retaken by another link",
    );
    assert!(!mgr.native_teardown_permitted("wg-a", None));
}

/// The kill switch against a live WireGuard link the daemon raised itself,
/// as a non-root uid: the shape #42 was about. Asserts, in order, that
///
/// 1. the link comes up through `WireguardManager::bring_up` on the
///    `ip`/`wg` path, because the uid is not 0;
/// 2. under the ruleset **without** the transport exemption, traffic sent
///    into the tunnel never completes a handshake (the negative control);
/// 3. under the ruleset `killswitch::enable` installs, it does;
/// 4. the same uid's traffic on the bare interface is still dropped;
/// 5. `bring_down` removes the link and every rule it added.
///
/// It needs a non-root uid holding `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` in
/// a private network namespace, `ip`, `wg`, `nft`, `unshare` and
/// `nsenter`, so it is ignored by default. `mise run test-netns` runs it
/// this way, beside every other real-kernel test (the `vpn-netns` CI job
/// does, on every pull request). Unprivileged:
///
/// ```text
/// cargo test -p torrentd --bin torrentd --no-run
/// unshare --user --map-user=998 --map-group=998 --net --keep-caps \
///     target/debug/deps/torrentd-<hash> live_link -- --ignored
/// ```
#[test]
#[ignore = "needs a non-root uid with CAP_NET_ADMIN in a private network namespace"]
fn live_link_the_kill_switch_carries_a_link_the_daemon_raised_and_drops_the_bare_interface() {
    use std::net::UdpSocket;

    use super::super::killswitch;

    let uid = killswitch::current_uid().expect("uid");
    assert_ne!(uid, 0, "run as a non-root uid; uid 0 is refused outright");
    let sh = |cmd: &str| {
        let out = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
        assert!(
            out.status.success(),
            "`{cmd}`: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).display().to_string();
    let ours_key = sh("wg genkey");
    let peer_key = sh("wg genkey");
    std::fs::write(path("peer.key"), &peer_key).unwrap();
    let ours_pub = sh(&format!("echo {ours_key} | wg pubkey"));
    let peer_pub = sh(&format!("echo {peer_key} | wg pubkey"));

    // The peer lives in a network namespace of its own, one veth away, so
    // the tunnel's transport has to leave by a non-loopback interface.
    let mut peer = Command::new("unshare")
        .args(["-n", "sleep", "60"])
        .spawn()
        .unwrap();
    let pid = peer.id();
    let ours_ns = std::fs::read_link("/proc/self/ns/net").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::fs::read_link(format!("/proc/{pid}/ns/net"))
        .ok()
        .as_ref()
        == Some(&ours_ns)
    {
        assert!(
            Instant::now() < deadline,
            "the peer namespace never appeared"
        );
        thread::sleep(Duration::from_millis(20));
    }
    sh("ip link set lo up");
    sh(&format!(
        "ip link add veth-ks type veth peer name veth-peer netns {pid}"
    ));
    sh("ip addr add 10.9.0.1/24 dev veth-ks && ip link set veth-ks up");
    sh(&format!(
        "nsenter -t {pid} -n sh -ec 'ip link set lo up; \
             ip addr add 10.9.0.2/24 dev veth-peer; ip link set veth-peer up; \
             ip link add wg-peer type wireguard; \
             wg set wg-peer private-key {} listen-port 51820 \
                 peer {ours_pub} allowed-ips 10.200.0.1/32; \
             ip addr add 10.200.0.2/24 dev wg-peer; ip link set wg-peer up'",
        path("peer.key"),
    ));

    // A provider-shaped config: full-tunnel AllowedIPs and a DNS line.
    let iface = "wg-ks";
    std::fs::write(
        path("wg-ks.conf"),
        format!(
            "[Interface]\nPrivateKey = {ours_key}\nAddress = 10.200.0.1/32\n\
                 DNS = 10.200.0.2\n\n[Peer]\nPublicKey = {peer_pub}\n\
                 Endpoint = 10.9.0.2:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        ),
    )
    .unwrap();
    let manager = WireguardManager::new(dir.path().join("state"));
    let ip = manager
        .bring_up(&VpnTunnel {
            r#type: torrentd_engine::VpnType::Wireguard,
            config_path: dir.path().join("wg-ks.conf"),
            interface: iface.to_string(),
        })
        .expect("the daemon raises its own link without wg-quick");
    assert_eq!(ip.to_string(), "10.200.0.1");
    let table = super::super::route::table_for(iface).unwrap();

    // What arrives is counted on the peer's side of the tunnel: packets
    // the peer's link decrypted and delivered. Handshakes are not among
    // them, and they have to be excluded: they are built by the kernel
    // with no socket attached, so no `meta skuid` rule ever matches them
    // and they complete with or without the exemption. It is the
    // encrypted *data* that carries the sending socket — the daemon's —
    // out of the physical interface, and that the drop takes.
    let delivered = || -> u64 {
        let json = sh(&format!(
            "nsenter -t {pid} -n ip -j -s link show dev wg-peer"
        ));
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v[0]["stats64"]["rx"]["packets"].as_u64().unwrap()
    };
    let delivered_within = |before: u64, bound: Duration| {
        let deadline = Instant::now() + bound;
        loop {
            if delivered() > before {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(100));
        }
    };
    // Kept open for the whole test: a packet whose socket has closed no
    // longer has a uid to match.
    let tunnel = UdpSocket::bind("10.200.0.1:0").unwrap();
    let send_into_tunnel = || {
        tunnel
            .send_to(b"x", "10.200.0.2:9")
            .expect("the tunnel interface is accepted");
    };

    // A session first, with no ruleset at all. A packet sent while the
    // handshake is still pending is queued and leaves once it completes,
    // and that one was observed to pass even an unexempted ruleset; a
    // packet sent over an established session is the steady state, and
    // the one the drop takes.
    send_into_tunnel();
    assert!(
        delivered_within(0, Duration::from_secs(10)),
        "the tunnel carries before any ruleset",
    );

    // Negative control: the ruleset as it was before the exemption.
    let paired = killswitch::Tunnel::new(iface, std::net::Ipv4Addr::new(10, 200, 0, 1));
    killswitch::apply(&killswitch::render_ruleset(uid, &[paired]).unwrap())
        .expect("install the unexempted ruleset");
    let before = delivered();
    send_into_tunnel();
    assert!(
        !delivered_within(before, Duration::from_secs(2)),
        "without the exemption the tunnel's encrypted traffic is dropped",
    );

    let installed = killswitch::enable(&killswitch::Carveouts::default(), &[iface.to_string()])
        .expect("enable");
    assert_eq!(installed.uid, uid);
    let before = delivered();
    send_into_tunnel();
    assert!(
        delivered_within(before, Duration::from_secs(10)),
        "with the listen port exempted the tunnel carries",
    );

    let bare = UdpSocket::bind("10.9.0.1:0").unwrap();
    let e = bare
        .send_to(b"x", "10.9.0.2:9")
        .expect_err("the daemon's own traffic on the bare interface is dropped");
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "got {e}");

    manager.bring_down(iface);
    assert!(
        super::super::route::table_for(iface).is_err(),
        "the link is gone (asked of `ip`: /sys/class/net is the host's here)",
    );
    assert!(
        !sh("ip -4 rule show; ip -6 rule show").contains(&format!("lookup {table}")),
        "and so is every rule it added",
    );
    killswitch::disable().expect("disable");
    let _ = peer.kill();
    let _ = peer.wait();
}

/// Against live links, in a private network namespace:
///
/// 1. `native::up` whose configuration fails after `ip link add` created
///    the link (an `Address` `ip` rejects) removes the link again;
/// 2. the native `bring_down` leaves standing a link no record names — one
///    raised by hand, as root would before the daemon starts;
/// 3. and removes it once this boot's record names it by its key.
///
/// Needs `CAP_NET_ADMIN` in a private network namespace, `ip` and `wg`;
/// ignored by default. `unshare -rn target/debug/deps/torrentd-<hash>
/// live_link --ignored`, or the uid-998 command above.
#[test]
#[ignore = "needs CAP_NET_ADMIN in a private network namespace"]
fn live_link_a_native_failure_rolls_back_and_teardown_spares_links_it_did_not_raise() {
    let dir = tempfile::tempdir().unwrap();
    let gone = |iface: &str| super::super::route::table_for(iface).is_err();

    // 1. `ip address add` fails after the link exists.
    let conf = dir.path().join("wg-rb.conf");
    std::fs::write(
        &conf,
        PROVIDER_CONF.replace(
            "Address = 10.2.0.2/32, fd00::2/128",
            "Address = 300.1.1.1/32",
        ),
    )
    .unwrap();
    let e = native::up("wg-rb", &conf).expect_err("ip rejects the address");
    assert!(
        e.to_string().contains("address add"),
        "failed at configure: {e}"
    );
    assert!(gone("wg-rb"), "the half-configured link is removed");

    // 2. A link raised outside the daemon, carrying a key.
    let key = dir.path().join("k");
    std::fs::write(&key, LIVE_KEY).unwrap();
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "ip link add wg-root type wireguard && wg set wg-root private-key {}",
            key.display()
        ))
        .status()
        .unwrap();
    assert!(out.success());
    let raised = raised_in(dir.path(), "one-boot");
    let mgr = native_manager(raised.clone());
    mgr.bring_down("wg-root");
    assert!(!gone("wg-root"), "no record names it, so it stays");

    // 3. Once recorded, it is the daemon's to remove.
    raised
        .record("wg-root", interface_public_key("wg-root").as_deref())
        .unwrap();
    mgr.bring_down("wg-root");
    assert!(gone("wg-root"), "a recorded link is removed");
}
