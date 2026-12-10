//! Per-source routing for a tunnel, and the probe that checks it still holds.
//!
//! Every profile's sockets are bound to its tunnel address, and its outgoing
//! TCP connections — since the device is also named in `outgoing_interfaces`
//! — to the tunnel device where the kernel allows `SO_BINDTODEVICE`. Its
//! listen sockets, which also send its uTP and UDP tracker traffic, are
//! device-bound only as far as libtorrent's own best effort goes (see
//! `startup::profiles`), so for them, and for TCP where the device binding
//! is refused, these rules are what keeps the traffic in the tunnel. What a
//! tunnel needs from the routing table is narrow: traffic *from* its address
//! goes to a table of its own, whose routes all point at the tunnel.
//! Nothing else on the host is rerouted, and no tunnel's routes are visible to
//! another tunnel's traffic.
//!
//! Both tunnel types use this, as root or not:
//!
//! * WireGuard, raised by `vpn::wireguard`'s native path — `wg-quick`'s
//!   host-wide default route and fwmark rule are never installed;
//! * OpenVPN, run with `--route-noexec --pull-filter ignore redirect-gateway`
//!   so the server's pushed routes and default-gateway redirect are never
//!   applied, and the same table and rule are installed here instead.
//!
//! The table is `TABLE_BASE + ifindex`: unique per live link, derivable again
//! at teardown from the link alone, and clear of `wg-quick`'s 51820 and the
//! kernel's reserved 253-255.
//!
//! [`probe`] is the health monitor's half: each poll asks the kernel where a
//! packet from the tunnel address would go, and a route that no longer leaves
//! by the tunnel device fences the profile. A flushed `ip rule` list — a
//! firewall reload, another VPN client, an operator's `ip rule flush` — leaves
//! the address on the device and the handshake fresh, so neither of the other
//! two checks can see it, while every packet the profile sends falls through
//! to the main table's default route.
//!
//! The probe asks from every address a session sends from: the link's IPv4
//! address, and each global IPv6 address it holds, to the probe destination
//! of that address's family ([`probe_dest`]). A session listens on the tunnel
//! device and so sends from each of them, and an `ip -6 rule` lost on its own
//! leaves the IPv4 route intact while the IPv6 traffic falls through to the
//! main table. So a tunnel needs a route in each family it holds an address
//! in: an IPv6 address on a link whose `AllowedIPs` route no IPv6 to the
//! internet (no `::/0`) is routed by the main table and fences the profile,
//! as an IPv4 address without `0.0.0.0/0` does.

use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use super::exec;

/// Base of the per-link routing table numbers. See the module docs.
pub(crate) const TABLE_BASE: u32 = 0x7464_0000;

/// Upper bound on `ip rule del` per family at teardown. One rule is added per
/// address, so this is far above any real config; it only stops a loop on an
/// `ip` that reports success without deleting.
const MAX_RULES: usize = 64;

/// The destination the route probe asks about.
///
/// Any public address works: `ip route get` sends nothing, and the question
/// is "where would a packet to the internet from this source go", which is
/// the question every peer and tracker connection asks. A documentation or
/// private range would be the wrong choice — a host may blackhole or route
/// those specially, and the probe would fence a healthy profile.
pub(crate) const PROBE_DEST: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// [`PROBE_DEST`]'s IPv6 counterpart, asked from a tunnel's IPv6 addresses,
/// on the same terms: a public address (not the `2001:db8::/32`
/// documentation range), and nothing is sent to it.
pub(crate) const PROBE_DEST_V6: Ipv6Addr =
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

/// The destination the route probe asks about from `src`: [`PROBE_DEST`] or
/// [`PROBE_DEST_V6`], whichever is in `src`'s family. `ip route get` refuses
/// a destination and a source in different families.
pub(crate) fn probe_dest(src: IpAddr) -> IpAddr {
    match src {
        IpAddr::V4(_) => IpAddr::V4(PROBE_DEST),
        IpAddr::V6(_) => IpAddr::V6(PROBE_DEST_V6),
    }
}

/// The global IPv6 addresses on `iface` the probe asks from besides its IPv4
/// one: each is an address a session listening on the device sends from.
pub(crate) fn v6_sources(iface: &str) -> io::Result<Vec<Ipv6Addr>> {
    super::ip_lookup::global_ipv6(iface)
}

/// The `-4`/`-6` family flag for an address or prefix.
pub(crate) fn family(addr: &str) -> &'static str {
    if addr.contains(':') {
        "-6"
    } else {
        "-4"
    }
}

/// The routing table this subsystem uses for the live link `iface`.
///
/// The ifindex is asked of `ip`, so the table is derived from the same view
/// of the links every other decision here is made from.
pub(crate) fn table_for(iface: &str) -> io::Result<u32> {
    Ok(TABLE_BASE.wrapping_add(super::ip_lookup::ifindex(iface)?))
}

/// Route each of `prefixes` via `iface` in the link's own table, and send
/// traffic from each of `addresses` to that table.
///
/// `addresses` may carry a prefix length (`10.2.0.2/32`); only the host part
/// is used for the rule. A prefix in a family none of `addresses` is in is
/// skipped: it could never be chosen — the rules are keyed on those
/// addresses — and on a host with IPv6 disabled it fails the whole bring-up.
///
/// Stops at the first failure and returns it; the caller removes what was
/// installed with [`remove`], which finds it by the table alone.
pub(crate) fn install(iface: &str, addresses: &[String], prefixes: &[String]) -> io::Result<()> {
    let dev = exec::iface(iface)?;
    let table = table_for(dev)?.to_string();
    for prefix in prefixes {
        if !addresses.iter().any(|a| family(a) == family(prefix)) {
            continue;
        }
        exec::run_ok(
            "ip",
            &[
                family(prefix),
                "route",
                "replace",
                prefix,
                "dev",
                dev,
                "table",
                &table,
            ],
            None,
            exec::CHANGE,
        )?;
    }
    for addr in addresses {
        let host = addr.split('/').next().unwrap_or(addr);
        exec::run_ok(
            "ip",
            &[family(addr), "rule", "add", "from", host, "table", &table],
            None,
            exec::CHANGE,
        )?;
    }
    Ok(())
}

/// Remove every rule pointing at `table`. Routes in the table go with the
/// link. Best effort: a rule that will not delete is left for the operator,
/// and the caller decides what a link still standing afterwards means.
///
/// Takes the table rather than the interface because the table has to be
/// read while the link is still up — for OpenVPN, before the process that
/// owns the link is signalled.
pub(crate) fn remove(table: u32) {
    remove_with(table, del_rule);
}

/// Run one of [`remove_with`]'s `ip rule del` command lines (`ip` first).
///
/// `Err` ends the loop. A non-zero exit is how `ip` says no rule is left for
/// the table, which every teardown reaches once per family, so the command
/// goes through [`exec::run`]: the exit is recorded on its span and is not
/// counted in `external_command_failures_total` or logged at WARN. An `ip`
/// that cannot start or does not finish is still counted there.
pub(crate) fn del_rule(args: &[&str]) -> Result<(), String> {
    let Some((program, rest)) = args.split_first() else {
        return Ok(());
    };
    let out = exec::run(program, rest, None, exec::CHANGE).map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "`{}` exited {}: {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// [`remove`] over a command runner, which is handed the whole command line
/// (`ip` first), so a caller can order it against its other commands and a
/// test can observe it. A runner that runs it for real uses [`del_rule`], so
/// the `Err` that ends each family's loop is not counted as a failure.
pub(crate) fn remove_with(table: u32, mut run: impl FnMut(&[&str]) -> Result<(), String>) {
    let table = table.to_string();
    for fam in ["-4", "-6"] {
        for _ in 0..MAX_RULES {
            if run(&["ip", fam, "rule", "del", "table", &table]).is_err() {
                break;
            }
        }
    }
}

/// What the kernel says about a packet from the tunnel address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteProbe {
    /// It leaves by the tunnel device.
    ViaTunnel,
    /// It leaves by another device (named), or by none at all — an
    /// `unreachable`, `prohibit` or `blackhole` route, or a source address the
    /// kernel no longer holds.
    Elsewhere(String),
}

/// Why a route probe could not be answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteProbeUnavailable {
    /// `ip` could not be run, or did not finish.
    NoTool,
}

impl RouteProbeUnavailable {
    pub fn as_str(self) -> &'static str {
        match self {
            RouteProbeUnavailable::NoTool => "no_tool",
        }
    }
}

/// Ask the kernel where a packet from `src` to `dest` would go, and whether
/// that is `iface`.
///
/// `ip route get <dest> from <src>` performs the kernel's own output lookup —
/// rules, tables and all — and sends nothing. A lookup the kernel refuses (the
/// source address is not local any more) is [`RouteProbe::Elsewhere`], not
/// an unavailable probe: `ip` ran and answered, and the answer is that the
/// profile's traffic has nowhere tunnelled to go.
pub fn probe(iface: &str, src: IpAddr, dest: IpAddr) -> Result<RouteProbe, RouteProbeUnavailable> {
    let src = src.to_string();
    let dest = dest.to_string();
    let out = exec::run(
        "ip",
        &["route", "get", &dest, "from", &src],
        None,
        exec::QUICK,
    )
    .map_err(|_| RouteProbeUnavailable::NoTool)?;
    if !out.status.success() {
        return Ok(RouteProbe::Elsewhere(format!(
            "no route from {src}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(judge(iface, &String::from_utf8_lossy(&out.stdout)))
}

/// Read `ip route get`'s answer. Pure, so the rule is testable without a
/// tunnel.
///
/// The route is the tunnel's only when its first line names `dev <iface>` and
/// is not an `unreachable`/`prohibit`/`blackhole`/`throw` route. Matched on
/// whole tokens: an interface named `wg-a` is not `wg-ab`.
pub(crate) fn judge(iface: &str, answer: &str) -> RouteProbe {
    let first = answer.lines().next().unwrap_or_default();
    let tokens: Vec<&str> = first.split_whitespace().collect();
    if let Some(kind) = tokens
        .first()
        .filter(|t| ["unreachable", "prohibit", "blackhole", "throw"].contains(t))
    {
        return RouteProbe::Elsewhere(format!("{kind} route: {}", first.trim()));
    }
    let dev = tokens.windows(2).find(|w| w[0] == "dev").map(|w| w[1]);
    match dev {
        Some(d) if d == iface => RouteProbe::ViaTunnel,
        Some(d) => RouteProbe::Elsewhere(format!("leaves by {d}: {}", first.trim())),
        None => RouteProbe::Elsewhere(format!("names no device: {}", first.trim())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The label the probe's metrics and logs carry.
    #[test]
    fn an_unavailable_probe_is_named() {
        assert_eq!(RouteProbeUnavailable::NoTool.as_str(), "no_tool");
    }

    #[test]
    fn a_route_by_the_tunnel_device_is_the_tunnels() {
        assert_eq!(
            judge(
                "wg-a",
                "1.1.1.1 from 10.2.0.2 dev wg-a table 1952710658 uid 998 \n    cache \n"
            ),
            RouteProbe::ViaTunnel,
        );
    }

    /// The drill: `ip rule flush` leaves the address and the handshake as
    /// they were, and the lookup falls through to the main table.
    #[test]
    fn a_route_by_the_physical_device_is_not() {
        let r = judge(
            "wg-a",
            "1.1.1.1 from 10.2.0.2 via 192.168.1.1 dev eth0 uid 998 \n    cache \n",
        );
        assert!(
            matches!(r, RouteProbe::Elsewhere(ref why) if why.contains("eth0")),
            "{r:?}"
        );
    }

    #[test]
    fn a_device_is_matched_as_a_whole_token_and_a_reject_route_is_not_a_route() {
        assert!(matches!(
            judge("wg-a", "1.1.1.1 from 10.2.0.2 dev wg-ab table 5"),
            RouteProbe::Elsewhere(_)
        ));
        assert!(matches!(
            judge("wg-a", "unreachable 1.1.1.1 from 10.2.0.2 dev wg-a table 5"),
            RouteProbe::Elsewhere(_)
        ));
        assert!(matches!(judge("wg-a", ""), RouteProbe::Elsewhere(_)));
    }

    #[test]
    fn a_source_the_host_does_not_hold_is_answered_not_unavailable() {
        // TEST-NET-3 is on no interface of any test host.
        let r = probe(
            "lo",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
            IpAddr::V4(PROBE_DEST),
        );
        assert!(matches!(r, Ok(RouteProbe::Elsewhere(_))), "{r:?}");
    }

    #[test]
    fn the_family_follows_the_address() {
        assert_eq!(family("10.2.0.2/32"), "-4");
        assert_eq!(family("fd00::2/128"), "-6");
        assert_eq!(
            probe_dest(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2))),
            IpAddr::V4(PROBE_DEST)
        );
        assert_eq!(
            probe_dest("fd00::2".parse().unwrap()),
            IpAddr::V6(PROBE_DEST_V6)
        );
    }

    /// Set in the re-run that is inside the namespace.
    const IN_NAMESPACE: &str = "TORRENTD_TEST_ROUTE_NETNS";
    /// Set to `1` where skipping for want of a namespace is a failure.
    const REQUIRE_NETNS: &str = "TORRENTD_REQUIRE_NETNS";

    /// `ip rule list` of `fam` for `table`, as `ip` prints it.
    fn rules(fam: &str, table: u32) -> String {
        let out = std::process::Command::new("ip")
            .args([fam, "rule", "list", "table", &table.to_string()])
            .output()
            .expect("run ip");
        assert!(out.status.success(), "ip {fam} rule list: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Run `ip` with `args` in this namespace, failing the test if it fails.
    fn ip(args: &[&str]) {
        let out = std::process::Command::new("ip")
            .args(args)
            .output()
            .expect("run ip");
        assert!(out.status.success(), "ip {args:?}: {out:?}");
    }

    /// The teardown's [`remove`] deletes every rule a link's table has, in
    /// both families and however many there are, and no other table's:
    /// left behind, a rule sends a source address the next link of that
    /// address holds into a table nothing routes from, or a stale tunnel's.
    ///
    /// Against the kernel, in a user and network namespace this test makes
    /// by re-running itself under `unshare`. Where the host cannot make one
    /// it is skipped, saying so, and with `TORRENTD_REQUIRE_NETNS=1` (the
    /// tunnel mutants suite sets it) it fails instead.
    #[test]
    fn remove_deletes_every_rule_of_its_table_and_no_other() {
        const TEST: &str = "vpn::route::tests::remove_deletes_every_rule_of_its_table_and_no_other";
        let (table, other) = (TABLE_BASE + 4242, TABLE_BASE + 4243);
        if std::env::var_os(IN_NAMESPACE).is_none() {
            let out = std::process::Command::new("unshare")
                .args(["--user", "--map-root-user", "--net", "--"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(IN_NAMESPACE, "1")
                .output();
            let said = match out {
                Ok(out) if out.status.success() => {
                    let said = String::from_utf8_lossy(&out.stdout).into_owned();
                    assert!(said.contains("1 passed"), "{TEST} ran nothing:\n{said}");
                    return;
                }
                Ok(out) => format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                Err(e) => format!("cannot run unshare: {e}"),
            };
            // A failure of the test itself, as opposed to of the namespace,
            // fails here wherever it ran.
            assert!(
                !said.contains("panicked"),
                "{TEST} failed in its namespace:\n{said}"
            );
            assert!(
                std::env::var(REQUIRE_NETNS).as_deref() != Ok("1"),
                "{REQUIRE_NETNS}=1 and no network namespace: {said}"
            );
            eprintln!("{TEST}: SKIPPED, no network namespace: {said}");
            return;
        }

        for from in ["10.9.9.1", "10.9.9.2", "10.9.9.3"] {
            ip(&[
                "-4",
                "rule",
                "add",
                "from",
                from,
                "table",
                &table.to_string(),
            ]);
        }
        ip(&[
            "-4",
            "rule",
            "add",
            "from",
            "10.9.9.4",
            "table",
            &other.to_string(),
        ]);
        // IPv6 only where the namespace has it.
        let v6 = std::process::Command::new("ip")
            .args(["-6", "rule", "add", "from", "fd00::9", "table"])
            .arg(table.to_string())
            .status()
            .is_ok_and(|s| s.success());
        assert!(rules("-4", table).contains("10.9.9.3"), "the rules are in");

        remove(table);

        assert_eq!(rules("-4", table).trim(), "", "an IPv4 rule outlived it");
        if v6 {
            assert_eq!(rules("-6", table).trim(), "", "an IPv6 rule outlived it");
        }
        assert!(
            rules("-4", other).contains("10.9.9.4"),
            "another table's rule went with it"
        );
    }

    /// `ip -6 route get`'s answer once the tunnel's `ip -6 rule` is gone:
    /// the lookup falls through to the main table's router-advertised route.
    #[test]
    fn an_ipv6_answer_is_judged_as_an_ipv4_one_is() {
        assert_eq!(
            judge(
                "wg-a",
                "2606:4700:4700::1111 from fd00::2 dev wg-a table 1952710658 metric 1024 pref medium"
            ),
            RouteProbe::ViaTunnel,
        );
        let r = judge(
            "wg-a",
            "2606:4700:4700::1111 from fd00::2 via fe80::1 dev eth0 proto ra metric 1024 pref medium",
        );
        assert!(
            matches!(r, RouteProbe::Elsewhere(ref why) if why.contains("eth0")),
            "{r:?}"
        );
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        /// An interface name as config validation admits one.
        const IFACE: &str = "[A-Za-z0-9_=+.-]{1,15}";

        /// Words an `ip route get` answer is made of, around its `dev`.
        fn words() -> impl Strategy<Value = Vec<String>> {
            prop::collection::vec("[a-z0-9.:/]{1,12}", 0..6)
        }

        proptest! {
            /// Whatever `ip` prints, judging it answers.
            #[test]
            fn judging_never_panics(iface in ".*", answer in ".*") {
                let _ = judge(&iface, &answer);
            }

            /// A route by a longer interface that starts with the tunnel's
            /// name is not the tunnel's.
            #[test]
            fn a_longer_interface_sharing_the_prefix_is_never_the_tunnel(
                iface in IFACE,
                suffix in "[A-Za-z0-9_=+.-]{1,4}",
                before in words(),
                after in words(),
            ) {
                let answer = format!(
                    "1.1.1.1 {} dev {iface}{suffix} {}",
                    before.join(" "),
                    after.join(" "),
                );
                prop_assume!(!answer.split_whitespace().collect::<Vec<_>>()
                    .windows(2).any(|w| w[0] == "dev" && w[1] == iface));
                prop_assert!(
                    matches!(judge(&iface, &answer), RouteProbe::Elsewhere(_)),
                    "{}", answer
                );
            }

            /// The first `dev` of the first line names the tunnel, and only
            /// a reject route stands in the way; later lines never count.
            #[test]
            fn the_first_lines_device_decides(
                iface in IFACE,
                reject in prop::option::of(prop_oneof![
                    Just("unreachable"), Just("prohibit"), Just("blackhole"), Just("throw"),
                ]),
                before in words(),
                after in words(),
            ) {
                prop_assume!(!before.iter().any(|w| w == "dev") && iface != "eth0");
                let first = format!(
                    "{} 1.1.1.1 {} dev {iface} {}",
                    reject.unwrap_or(""),
                    before.join(" "),
                    after.join(" "),
                );
                let via = judge(&iface, &format!("{first}\n    cache dev eth0\n"));
                prop_assert_eq!(via == RouteProbe::ViaTunnel, reject.is_none(), "{}", first);
                let later = judge(&iface, &format!("1.1.1.1 dev eth0\n{first}\n"));
                prop_assert!(matches!(later, RouteProbe::Elsewhere(_)), "{}", first);
            }
        }
    }
}
