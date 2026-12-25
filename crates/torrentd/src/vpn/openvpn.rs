//! OpenVPN tunnel control.
//!
//! Less deterministic than WireGuard. `openvpn --daemon` forks immediately, so
//! the child this process reaps is not the tunnel, and the tunnel has to be
//! found again by a *later* process to be torn down — the graceful-shutdown
//! path builds a fresh manager.
//!
//! Two things make that possible, and both are passed on the command line
//! rather than left to the profile:
//!
//! * `--dev <iface>` pins the interface to the one the profile config declares,
//!   instead of trusting the profile's own `dev` line to agree with it;
//! * `--writepid <file>` records the daemonised pid where `bring_down` can
//!   read it.
//!
//! # Routing
//!
//! `openvpn` runs with `--route-noexec --pull-filter ignore redirect-gateway`:
//! it installs **no** routes, and a server's pushed `redirect-gateway` — which
//! would take over the host's default route and move every other process
//! (and every other profile) into this tunnel — is dropped before it is
//! applied. Once the tunnel has its address, the daemon installs the same
//! per-source routing the native WireGuard path uses (`vpn::route`): a default
//! route via the tunnel in a table of its own, and a rule sending traffic from
//! the tunnel address to that table. The profile's sockets are bound to that
//! address and device, so that is all they need, and nothing else on the host
//! is rerouted. Name lookups are not rerouted either: openvpn also runs with
//! `--setenv opt dns-updown disable` after `--config`, so OpenVPN 2.7's
//! built-in DNS script, which `--script-security 1` would otherwise let run
//! whenever the server pushes DNS, never points the host's resolver
//! (systemd-resolved, `resolvconf` or `/etc/resolv.conf`) at the tunnel.
//! OpenVPN 2.6 has no such script and no such option, and only warns about
//! the `setenv opt` line, so both 2.6 and 2.7 are supported. A global IPv6 address on the device — a pushed
//! `ifconfig-ipv6` — gets a rule and an IPv6 default route of its own too:
//! the session listens on the device and so sends from it, and without one
//! its traffic and the kernel's replies from it follow the main table out of
//! the physical interface. The addresses are read once the IPv4 one appears.
//! openvpn assigns the IPv6 one straight after it, so a poll landing between
//! the two misses it; the startup read of the device's IPv6 addresses — the
//! one the kill-switch fence and the address checks are built from — then
//! adds a rule for each address it finds without one, and a rule that will
//! not add takes the profile down. An address assigned after that read is
//! known to neither the fence nor the routing.
//!
//! The table is `TABLE_BASE + ifindex`, and the routes in it go with the link,
//! so the routing holds only as long as the tun device openvpn created at
//! bring-up does. `--persist-tun` is passed for that reason: a `ping-restart`
//! or `SIGUSR1` reconnect then keeps the device — its ifindex, its table and
//! its routes — instead of recreating it bare, which the health monitor would
//! read as a route mismatch and fence on every reconnect. A reconnect that
//! recreates the device anyway (the server pushed different options) is
//! fenced, deliberately: nothing re-installs routing behind the monitor's
//! back.
//!
//! The table a bring-up routed through is recorded next to the pid file, as
//! `openvpn-<iface>.table`, before any rule is added, together with the host's
//! boot id: a table number is an ifindex, ifindexes restart with the kernel,
//! and a record from an earlier boot is not believed, since its number may
//! name a live link's table now (`recorded_table`). Teardown removes the
//! rules pointing at that recorded table whether or not an openvpn is still
//! running, and — when one is — those pointing at the live link's table too,
//! before the process is signalled. So a device recreated with a new ifindex,
//! or an openvpn that died on its own, does not leave rules behind.
//!
//! This assumes a routed (`tun`) device: a default route with no gateway is
//! what a point-to-point link takes. A bridged `tap` profile would need the
//! pushed gateway, which `--route-noexec` withholds, and is not supported.
//!
//! The pid is verified against `/proc/<pid>/cmdline` before it is signalled, so
//! a stale pid file whose number has been recycled cannot make the daemon kill
//! an unrelated process. A manager also remembers the pid its own bring-up
//! started, so that where another process (a daemon beside a `vpn check
//! --bring-up`) has since overwritten the file, each stops its own.
//!
//! # Where the pid file lives
//!
//! `Config::state_dir()` — `resume_dir`'s parent, `/var/lib/torrentd` under
//! the packaged unit — as `openvpn-<iface>.pid`.
//!
//! `/run/torrentd` would be the conventional home for a pid file, and it is
//! tmpfs so nothing survives a reboot. It is not used because only the
//! packaged `deploy/torrentd.service` provides it (`RuntimeDirectory=`): a
//! daemon run any other way, a container or a unit of the operator's own, has
//! no `/run/torrentd` unless something creates it, while the state dir is one
//! the daemon already needs and writes.
//!
//! What that alternative would buy — a file that cannot outlive the process
//! it names — `live_pid` already provides by other means: it verifies the pid
//! against `/proc/<pid>/cmdline` before signalling, so a pid file surviving a
//! reboot is *detected*, not trusted. A dedicated config key was also
//! rejected: a new operator-facing key for a file no operator reads.
//!
//! # What a profile's `.ovpn` may not do
//!
//! An `.ovpn` is executable configuration: `script-security 2` and an `up`
//! line run a program, `plugin` loads a shared library into openvpn (as do
//! `pkcs11-providers`, `show-pkcs11-ids`, `engine`, and `providers` naming a
//! path, none of which `--script-security` gates), and
//! `management` opens a socket that drives it, all as the daemon's uid and
//! with whatever `CAP_NET_ADMIN` it holds. The WireGuard path refuses the
//! equivalent `wg-quick` hooks, and this one does too, twice:
//!
//! * `openvpn` runs with `--script-security 1` *after* `--config`. Options
//!   apply in order, so it overrides whatever level the file sets, and no
//!   hook the file names can run.
//! * The file is read before `openvpn` is spawned, and by `--check-config`
//!   ([`config_refusal`]), and a file naming a hook (`dns-updown` included,
//!   unless it is `disable`), a plugin or other directive that loads a
//!   shared library, a management interface or any `management-*` setting
//!   of the daemon's own, a nested `config`, a directive
//!   that changes how openvpn runs its own process, or one that has openvpn
//!   write a path the file chooses (`log`, `status` and the like) is refused
//!   with the directive named ([`refused_directive`]). The flag alone would
//!   let a `plugin`, `pkcs11-providers`, `providers` or `management` line
//!   through, and would leave a hook to fail at runtime with a warning
//!   rather than at load with the line that names it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use parking_lot::Mutex;
use torrentd_engine::VpnError;
use torrentd_engine::VpnManager;
use torrentd_engine::VpnTunnel;
use tracing::error;
use tracing::info;
use tracing::warn;

use super::exec;
use super::route;

/// The arguments `bring_up` hands to `openvpn`, in order. Split out so the
/// routing flags are asserted without an `openvpn` binary.
fn openvpn_args<'a>(
    config: &'a str,
    iface: &'a str,
    pid_file: &'a str,
    management: &'a str,
) -> Vec<&'a str> {
    vec![
        "--daemon",
        "--config",
        config,
        // After `--config`, so it overrides any level the file sets: no
        // `up`, `route-up` or other hook the file names may run a program
        // as the daemon's uid (see the module docs). Level 1 still lets
        // openvpn run its own built-in tools, and on 2.7 one of those is
        // the default `dns-updown` script, which is disabled next.
        "--script-security",
        "1",
        // OpenVPN 2.7 runs its built-in `dns-updown` script on every
        // bring-up whose server pushes DNS, and level 1 allows it: it
        // points the host's resolver at this tunnel. After `--config`, so a
        // file cannot re-enable it. The `setenv opt` form is applied as
        // `--dns-updown disable` on 2.7 and only warned about on 2.6, which
        // has no such option and no DNS script to disable.
        "--setenv",
        "opt",
        "dns-updown",
        "disable",
        // Authoritative, so the OpenVPN profile file cannot disagree with the
        // profile config.
        "--dev",
        iface,
        "--writepid",
        pid_file,
        // No routes from openvpn at all, and never the server's
        // default-gateway redirect: routing is the daemon's, per source
        // address (see the module docs).
        "--route-noexec",
        "--pull-filter",
        "ignore",
        "redirect-gateway",
        // Keep the device across a reconnect: the routing below lives in a
        // table keyed on its ifindex (see the module docs).
        "--persist-tun",
        // The daemon's own window on whether openvpn is connected to its
        // server, which the health monitor reads ([`session`]). A unix
        // socket beside the pid file, so only the daemon's uid reaches it; a
        // profile's file may not name one of its own (`refusal_reason`).
        "--management",
        management,
        "unix",
    ]
}

/// The longest path a unix socket can have: `sun_path` is 108 bytes, the
/// last of them the terminating NUL. openvpn truncates a longer one without
/// saying so, and the monitor would then never find the socket it named.
const SOCKET_PATH_MAX: usize = 107;

/// What openvpn's management interface says of its connection to the
/// server ([`session`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Session {
    /// `CONNECTED`: the session with the server is up and carrying the
    /// tunnel.
    Connected,
    /// Any other state, named as openvpn names it: `RECONNECTING` after a
    /// `ping-restart`, `WAIT` or `AUTH` while it negotiates again, and so on.
    /// The tun device, its address and its routes stay through all of them
    /// (`--persist-tun`), and nothing sent into it reaches the server.
    Down(String),
}

/// Why [`session`] could not say.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionProbeUnavailable {
    /// The management socket could not be connected to: no openvpn is
    /// listening on it.
    Unreachable,
    /// The socket was connected to, and the exchange then failed or did not
    /// finish within its timeout.
    Io,
    /// openvpn answered with nothing the probe recognises as a state.
    Unparseable,
    /// The probe did not return within the monitor's deadline.
    TimedOut,
    /// The task running the probe failed.
    TaskFailed,
}

impl SessionProbeUnavailable {
    /// The `reason` a log line names it by.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Io => "io",
            Self::Unparseable => "unparseable",
            Self::TimedOut => "timed_out",
            Self::TaskFailed => "task_failed",
        }
    }
}

/// Where the openvpn running `iface` listens for management commands, under
/// the state directory `run_dir` beside its pid file.
fn management_socket(run_dir: &Path, iface: &str) -> PathBuf {
    run_dir.join(format!("openvpn-{iface}.mgmt"))
}

/// Whether the openvpn the daemon raised on `iface`, with its records under
/// `run_dir`, is connected to its server, as its management interface's
/// `state` command reports it. Blocking: one exchange over a unix socket,
/// each read and write bounded by `exec::QUICK`.
///
/// What tells a live OpenVPN tunnel from a dead one that keeps its address.
/// A server that stops answering leaves openvpn's tun device standing, with
/// its address and the daemon's routes, through every reconnect
/// (`--persist-tun`); once its `ping-restart` timer fires openvpn reports
/// `RECONNECTING`, and it reports `CONNECTED` again only once a server has
/// taken it back. The device's own byte counters cannot tell the two apart
/// as well: they count only the tunnel's inner traffic, and a seed whose
/// peers have all gone sends with nothing answering through a healthy
/// tunnel too.
pub fn session(run_dir: &Path, iface: &str) -> Result<Session, SessionProbeUnavailable> {
    use std::io::BufRead as _;
    use std::io::Write as _;
    let mut stream = std::os::unix::net::UnixStream::connect(management_socket(run_dir, iface))
        .map_err(|_| SessionProbeUnavailable::Unreachable)?;
    stream
        .set_read_timeout(Some(exec::QUICK))
        .and_then(|()| stream.set_write_timeout(Some(exec::QUICK)))
        .map_err(|_| SessionProbeUnavailable::Io)?;
    stream
        .write_all(b"state\n")
        .map_err(|_| SessionProbeUnavailable::Io)?;
    // Read to the answer's `END` before saying `quit`: openvpn drops what it
    // has not yet written when a client quits, so a `quit` sent with the
    // question cut the answer off after the banner.
    let mut answer = String::new();
    let mut lines = std::io::BufReader::new(&stream).lines();
    loop {
        match lines.next() {
            Some(Ok(line)) => {
                let end = line.trim() == "END";
                answer.push_str(&line);
                answer.push('\n');
                if end {
                    break;
                }
            }
            // A stream that ends before `END` is parsed as far as it got.
            None => break,
            Some(Err(_)) => return Err(SessionProbeUnavailable::Io),
        }
    }
    // ignore-result: the answer is in hand; a `quit` that does not arrive
    // only leaves openvpn to notice the closed socket itself.
    let _ = (&stream).write_all(b"quit\n");
    parse_state(&answer)
}

/// [`session`]'s reading of openvpn's answer to `state`: a banner and any
/// real-time notifications, each a line opening with `>`, then
/// `<unix time>,<STATE>,<detail>,…` and `END`.
fn parse_state(text: &str) -> Result<Session, SessionProbeUnavailable> {
    let state = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('>'))
        .take_while(|l| *l != "END")
        .filter_map(|l| {
            let mut fields = l.split(',');
            fields.next()?.parse::<u64>().ok()?;
            fields.next().filter(|s| !s.is_empty())
        })
        .last()
        .ok_or(SessionProbeUnavailable::Unparseable)?;
    Ok(if state == "CONNECTED" {
        Session::Connected
    } else {
        Session::Down(state.to_string())
    })
}

/// Why `name`, the directive an `.ovpn` line gives, is refused, or `None`
/// for one the daemon lets openvpn read. `args` are the line's tokens after
/// the directive.
///
/// The `*-verify` directives refused are the three that name a program;
/// `crl-verify` names a revocation list, which provider bundles carry, and
/// `verify-x509-name` a certificate name, so neither is refused.
fn refusal_reason(name: &str, args: &[String]) -> Option<&'static str> {
    match name {
        "up"
        | "down"
        | "route-up"
        | "route-pre-down"
        | "ipchange"
        | "tls-verify"
        | "auth-user-pass-verify"
        | "tls-crypt-v2-verify"
        | "client-connect"
        | "client-disconnect"
        | "learn-address" => Some("runs an external program as the daemon's user"),
        // A command other than `disable` names a program. `--script-security
        // 1` already keeps it from running, but refusing it here fails the
        // file at load with its line rather than at runtime with a warning.
        "dns-updown" => match args.first().map(String::as_str) {
            Some("disable") => None,
            _ => Some("runs an external program as the daemon's user"),
        },
        "iproute" => Some("replaces the `ip` program openvpn runs as the daemon's user"),
        // `--script-security` gates none of these: pkcs11-helper loads each
        // `pkcs11-providers` library at option post-processing, a config
        // file's `show-pkcs11-ids` loads its provider before listing, and
        // `engine` falls back to loading its name as an OpenSSL `dynamic`
        // engine's `SO_PATH`. A headless daemon has no smartcard PIN flow,
        // so none has a use here.
        "plugin" | "pkcs11-providers" | "show-pkcs11-ids" | "engine" => {
            Some("loads a shared library into openvpn")
        }
        // OpenSSL loads a provider name holding a `/` as a module file, and
        // the library's constructors run before it looks for
        // `OSSL_provider_init`. A bare name (`providers legacy default`, which
        // bundles with old ciphers carry) loads only from OpenSSL's installed
        // module directory, so it stays allowed.
        "providers" if args.iter().any(|a| a.contains('/')) => {
            Some("loads a shared library into openvpn from a path the file chooses")
        }
        "management" => Some("opens a control interface that can drive openvpn"),
        // openvpn rejects every `management-*` directive unless `management`
        // is set, and the daemon always sets it, so here each one would take
        // effect on the daemon's own socket: `management-hold` and
        // `management-query-passwords` stall the bring-up waiting on a client
        // that never answers, `management-client` turns the socket into an
        // outbound connection, and `management-external-key` hands signing to
        // that socket.
        n if n.starts_with("management-") => {
            Some("changes the daemon's management interface, which the file may not configure")
        }
        "script-security" => match args.first().map(String::as_str) {
            Some("0" | "1") => None,
            _ => Some("above 1 lets the file run external programs"),
        },
        "daemon" | "chroot" | "cd" => {
            Some("changes how openvpn runs its own process, which is the daemon's to decide")
        }
        "config" => Some("includes another file, which this check does not read"),
        "log"
        | "log-append"
        | "status"
        | "replay-persist"
        | "ifconfig-pool-persist"
        | "tls-export-cert"
        | "genkey" => {
            Some("makes openvpn create or overwrite a path the file chooses, as the daemon's user")
        }
        _ => None,
    }
}

/// The tokens of one `.ovpn` line, split the way openvpn's `parse_line`
/// splits them. A word that starts with `"` or `'` is quoted, and it ends
/// at its closing quote: `"plugin"/x.so` is the two words `plugin` and
/// `/x.so`. A quote anywhere else in a word is an ordinary character.
/// Whitespace (C's `isspace`) ends an unquoted word, a `\` outside single
/// quotes makes the next character literal, and a `#` or `;` where a word
/// would start ends the line.
///
/// Where openvpn rejects a line instead (an unclosed quote, a `\` before a
/// character it may not escape), the words read so far are returned all
/// the same, so such a line is scanned rather than skipped.
fn tokens(line: &str) -> Vec<String> {
    #[derive(PartialEq)]
    enum State {
        Initial,
        Unquoted,
        Quoted,
        SingleQuoted,
    }
    let space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r');
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut state = State::Initial;
    let mut backslash = false;
    for c in line.chars() {
        if !backslash && c == '\\' && state != State::SingleQuoted {
            backslash = true;
            continue;
        }
        let mut done = false;
        let mut keep = None;
        match state {
            State::Initial if c == '#' || c == ';' => return out,
            State::Initial if space(c) => {}
            State::Initial if !backslash && c == '"' => state = State::Quoted,
            State::Initial if !backslash && c == '\'' => state = State::SingleQuoted,
            State::Initial => {
                keep = Some(c);
                state = State::Unquoted;
            }
            State::Unquoted if !backslash && space(c) => done = true,
            State::Quoted if !backslash && c == '"' => done = true,
            State::SingleQuoted if c == '\'' => done = true,
            State::Unquoted | State::Quoted | State::SingleQuoted => keep = Some(c),
        }
        if let Some(c) = keep {
            cur.push(c);
        }
        if done {
            out.push(std::mem::take(&mut cur));
            state = State::Initial;
        }
        backslash = false;
    }
    if state != State::Initial {
        out.push(cur);
    }
    out
}

/// The first directive in `text`, an `.ovpn`'s contents, that the daemon
/// refuses, as an error naming its line and the directive. `Ok` when it
/// names none.
///
/// Read the way openvpn reads it: a leading `--` on a directive is dropped,
/// `setenv opt <directive> …` is that directive, and the body of an inline
/// `<ca>`, `<key>` or other file block is data, not directives — except a
/// `<connection>` block, which holds directives and is read like the rest.
/// A block's end is matched with leading whitespace ignored, so a block
/// never hides a line openvpn would read as a directive.
fn refused_directive(text: &str) -> Result<(), String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut inline: Option<String> = None;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if let Some(close) = &inline {
            if line.trim_start().starts_with(close.as_str()) {
                inline = None;
            }
            continue;
        }
        let toks = tokens(line);
        let Some(first) = toks.first() else {
            continue;
        };
        // openvpn opens a block only on a line that is the tag alone; a tag
        // with anything after it is read as a directive, and is here too.
        if let Some(tag) = first
            .strip_prefix('<')
            .and_then(|t| t.strip_suffix('>'))
            .filter(|_| toks.len() == 1)
        {
            if tag != "connection" && !tag.starts_with('/') {
                inline = Some(format!("</{tag}>"));
            }
            continue;
        }
        let mut words = toks.as_slice();
        while words.len() >= 2 && words[0].trim_start_matches("--") == "setenv" && words[1] == "opt"
        {
            words = &words[2..];
        }
        let Some((name, args)) = words.split_first() else {
            continue;
        };
        let name = name.strip_prefix("--").unwrap_or(name);
        if let Some(reason) = refusal_reason(name, args) {
            return Err(format!(
                "line {n}: `{name}` is refused: it {reason}. An .ovpn is executable \
                 configuration, and the daemon runs openvpn with --script-security 1 and \
                 none of the hooks, shared libraries or management interface a profile's file \
                 names; remove the line"
            ));
        }
    }
    Ok(())
}

/// The refusal of an OpenVPN profile's config file that names a directive
/// the daemon does not let it run ([`refused_directive`]), naming the file;
/// `None` when it names none. An error is a file that could not be read.
///
/// `bring_up` refuses the profile on either. The pre-flight `--check-config`
/// and the daemon make refuses the configuration on a refusal only: a file
/// it cannot read fails that one profile's bring-up, as it did before the
/// scan, rather than the whole daemon, and a pre-flight run as another user
/// may not be able to read a file the daemon can.
///
/// The file is read as bytes and decoded lossily: every directive is ASCII,
/// and a comment in another encoding is no reason to refuse it.
pub fn config_refusal(path: &Path) -> std::io::Result<Option<String>> {
    let bytes = std::fs::read(path)?;
    Ok(refused_directive(&String::from_utf8_lossy(&bytes))
        .err()
        .map(|e| format!("OpenVPN config {}: {e}", path.display())))
}

/// [`config_refusal`] as `bring_up` reads it: a file it cannot read is
/// refused too, with the path named.
fn check_config_file(path: &Path) -> Result<(), String> {
    match config_refusal(path) {
        Ok(None) => Ok(()),
        Ok(Some(refusal)) => Err(refusal),
        Err(e) => Err(format!("read OpenVPN config {}: {e}", path.display())),
    }
}

/// What [`route::install`] is handed for a tunnel holding `addrs`: a source
/// rule for each address, and a default route via the tunnel in each family
/// one of them is in.
///
/// Every address, not only the IPv4 one the tunnel is routed by. A pushed
/// `ifconfig-ipv6` address with no rule of its own follows the main IPv6
/// table, so what is sent from it — a session's announce, or a reset or
/// ICMP error the kernel builds — leaves by the physical interface and ties
/// the tunnel's address to the host.
fn source_routing(addrs: &[IpAddr]) -> (Vec<String>, Vec<String>) {
    let addresses = addrs.iter().map(IpAddr::to_string).collect();
    let mut prefixes = Vec::new();
    if addrs.iter().any(IpAddr::is_ipv4) {
        prefixes.push("0.0.0.0/0".to_string());
    }
    if addrs.iter().any(IpAddr::is_ipv6) {
        prefixes.push("::/0".to_string());
    }
    (addresses, prefixes)
}

/// The source addresses of the rules `ip -6 rule show` printed: the token
/// after each `from`, without a `/128` host length. `from all` is no
/// address and is skipped.
fn rule_sources(text: &str) -> Vec<std::net::Ipv6Addr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            words.find(|w| *w == "from")?;
            let src = words.next()?;
            src.split('/').next()?.parse().ok()
        })
        .collect()
}

/// The addresses of `v6` that no rule in `routed` is keyed on, in order.
fn unrouted(v6: &[std::net::Ipv6Addr], routed: &[std::net::Ipv6Addr]) -> Vec<std::net::Ipv6Addr> {
    v6.iter().filter(|a| !routed.contains(a)).copied().collect()
}

/// The tables whose rules teardown removes: the one recorded at bring-up,
/// and the live link's, each once.
fn tables_to_clear(recorded: Option<u32>, live: Option<u32>) -> Vec<u32> {
    let mut tables: Vec<u32> = recorded.into_iter().collect();
    if let Some(t) = live.filter(|t| !tables.contains(t)) {
        tables.push(t);
    }
    tables
}

const BRING_UP_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// How long openvpn gets to unwind its routes and remove its interface after
/// SIGTERM. Comfortably inside the shutdown path's own budget, and well under
/// the packaged unit's `TimeoutStopSec`, so systemd never has to arbitrate.
const TERM_GRACE: Duration = Duration::from_secs(5);
/// How long a SIGKILLed process gets to be reaped before the pid file is left
/// standing for the next teardown.
const KILL_GRACE: Duration = Duration::from_secs(2);
/// How long an openvpn that has just daemonised gets to write its pid file,
/// and how often it is looked for.
const PID_FILE_GRACE: Duration = Duration::from_secs(1);
const PID_FILE_POLL: Duration = Duration::from_millis(5);

/// Whether `pid` is a running openvpn whose arguments name `iface`.
fn is_openvpn_on(pid: u32, iface: &str) -> bool {
    // /proc/<pid>/cmdline is NUL-separated; the interface is its own
    // argument, so compare against the arguments rather than a substring
    // of the whole line.
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
    let is_openvpn = args
        .first()
        .and_then(|a| std::str::from_utf8(a).ok())
        .is_some_and(|a| a.rsplit('/').next() == Some("openvpn"));
    let names_iface = args
        .iter()
        .filter_map(|a| std::str::from_utf8(a).ok())
        .any(|a| a == iface);
    is_openvpn && names_iface
}

#[derive(Debug)]
pub struct OpenvpnManager {
    run_dir: PathBuf,
    /// The host's boot id, read at construction: what scopes the
    /// `openvpn-<iface>.table` record to the boot that wrote it. `None` when
    /// it could not be read, and then no record is believed.
    boot_id: Option<String>,
    /// The pid of the openvpn this manager's last bring-up of each interface
    /// started. The pid file names the last one *any* process started, so
    /// where the two differ, what it names is another's ([`Self::stop`]).
    started: Mutex<HashMap<String, u32>>,
}

impl OpenvpnManager {
    pub fn new(run_dir: PathBuf) -> Self {
        Self {
            run_dir,
            boot_id: super::wireguard::current_boot_id(),
            started: Mutex::default(),
        }
    }

    #[cfg(test)]
    fn with_boot_id(run_dir: PathBuf, boot_id: Option<&str>) -> Self {
        Self {
            run_dir,
            boot_id: boot_id.map(str::to_string),
            started: Mutex::default(),
        }
    }

    fn pid_file(&self, iface: &str) -> PathBuf {
        self.run_dir.join(format!("openvpn-{iface}.pid"))
    }

    /// Where the routing table a bring-up used for `iface` is recorded.
    fn table_file(&self, iface: &str) -> PathBuf {
        self.run_dir.join(format!("openvpn-{iface}.table"))
    }

    /// The table recorded for `iface`, if a bring-up on *this* boot of the
    /// host recorded it.
    ///
    /// The record is `<boot id>\n<table>\n`. A table is `TABLE_BASE +
    /// ifindex`, and ifindexes restart with the kernel: after a reboot the
    /// number a dead openvpn's record names is as likely as not the table of
    /// a live WireGuard link that took the same ifindex, and removing its
    /// rules would have the monitor fence that healthy profile with
    /// `route_mismatch`. So a record from another boot — or one this process
    /// cannot scope, having no boot id — is *detected*, not trusted, as the
    /// WireGuard `.raised` record and the pid check are. Its rules went with
    /// the kernel that held them.
    fn recorded_table(&self, iface: &str) -> Option<u32> {
        let boot_id = self.boot_id.as_deref()?;
        let text = std::fs::read_to_string(self.table_file(iface)).ok()?;
        let mut lines = text.lines();
        if lines.next()?.trim() != boot_id {
            return None;
        }
        lines.next()?.trim().parse().ok()
    }

    /// The per-source routing an OpenVPN tunnel gets: everything, via the
    /// tunnel, for traffic from each of the tunnel's own addresses
    /// ([`source_routing`]).
    ///
    /// The table is recorded before the first rule goes in, so a partial
    /// install is still found by teardown. A table left recorded by an
    /// earlier run on this boot that never tore down has its rules removed
    /// first; one recorded on an earlier boot is not believed
    /// ([`Self::recorded_table`]) and is overwritten.
    fn route_tunnel(&self, iface: &str, addrs: &[IpAddr]) -> std::io::Result<()> {
        let table = route::table_for(iface)?;
        if let Some(old) = self.recorded_table(iface).filter(|t| *t != table) {
            route::remove(old);
        }
        std::fs::write(
            self.table_file(iface),
            format!("{}\n{table}\n", self.boot_id.as_deref().unwrap_or_default()),
        )?;
        let (addresses, prefixes) = source_routing(addrs);
        route::install(iface, &addresses, &prefixes)
    }

    /// Add a source rule, and the link's IPv6 default route, for each of
    /// `v6` that has no rule pointing at `iface`'s table yet
    /// ([`VpnManager::global_ipv6`]). The table is the one `bring_up`
    /// recorded, so teardown removes these rules with the rest.
    fn route_late_ipv6(&self, iface: &str, v6: &[std::net::Ipv6Addr]) -> std::io::Result<()> {
        if v6.is_empty() {
            return Ok(());
        }
        let table = route::table_for(iface)?.to_string();
        let out = exec::run_ok(
            "ip",
            &["-6", "rule", "show", "table", &table],
            None,
            exec::QUICK,
        )?;
        let routed = rule_sources(&String::from_utf8_lossy(&out.stdout));
        let missing = unrouted(v6, &routed);
        if missing.is_empty() {
            return Ok(());
        }
        warn!(
            target: "torrentd::vpn::openvpn",
            vpn_iface = %iface,
            unrouted = ?missing,
            "tunnel gained IPv6 addresses after bring-up routed it; adding their source rules",
        );
        let addresses: Vec<String> = missing.iter().map(ToString::to_string).collect();
        route::install(iface, &addresses, &["::/0".to_string()])
    }

    /// Remove the source-address rules this manager installed for `iface`:
    /// those pointing at the recorded table always, and — only while `pid`
    /// is a live openvpn on `iface`, whose link is ours — those pointing at
    /// the live link's table. Then forget the record.
    fn unroute(&self, iface: &str, pid: Option<u32>) {
        let live = pid.and_then(|_| route::table_for(iface).ok());
        for table in tables_to_clear(self.recorded_table(iface), live) {
            route::remove(table);
        }
        // ignore-result: a record left behind only makes the next teardown
        // clear an already-empty table again.
        let _ = std::fs::remove_file(self.table_file(iface));
    }

    /// The pid recorded for `iface`, if it is still an openvpn process running
    /// that interface. Returns `None` for a missing, unparseable or stale file
    /// rather than reporting a pid that must not be signalled.
    fn live_pid(&self, iface: &str) -> Option<u32> {
        self.recorded_pid(iface)
            .filter(|pid| is_openvpn_on(*pid, iface))
    }

    /// The pid the pid file holds, whatever became of the process.
    fn recorded_pid(&self, iface: &str) -> Option<u32> {
        let raw = std::fs::read_to_string(self.pid_file(iface)).ok()?;
        raw.trim().parse().ok()
    }

    /// Note which process the start that has just returned made, once the pid
    /// file holds something other than `before`. openvpn writes it as the
    /// first thing it does once it has daemonised, a moment after the parent
    /// reaped here exited. One that never does is not noted, and `stop` then
    /// goes by the file alone.
    fn note_started(&self, iface: &str, before: Option<u32>) {
        let deadline = Instant::now() + PID_FILE_GRACE;
        let pid = loop {
            let now = self.recorded_pid(iface).filter(|pid| Some(*pid) != before);
            if now.is_some() || Instant::now() >= deadline {
                break now;
            }
            thread::sleep(PID_FILE_POLL);
        };
        let mut started = self.started.lock();
        match pid {
            Some(pid) => started.insert(iface.to_string(), pid),
            None => started.remove(iface),
        };
    }

    /// Send one signal. `false` means it could not be delivered, and the
    /// caller must not treat the process as gone.
    ///
    /// `kill` rather than libc, matching the kill switch's reason for reading
    /// /proc directly: one fewer dependency for one syscall.
    fn signal(&self, iface: &str, pid: u32, sig: &str) -> bool {
        let pid_arg = pid.to_string();
        match exec::run("kill", &[sig, &pid_arg], None, exec::QUICK) {
            Ok(out) if out.status.success() => true,
            Ok(out) => {
                warn!(
                    target: "torrentd::vpn::openvpn",
                    vpn_iface = %iface,
                    pid,
                    signal = sig,
                    "kill exited with {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim(),
                );
                false
            }
            Err(e) => {
                warn!(
                    target: "torrentd::vpn::openvpn",
                    vpn_iface = %iface,
                    pid,
                    signal = sig,
                    error.cause = %e,
                    "could not signal openvpn",
                );
                false
            }
        }
    }

    /// Poll until `pid` is no openvpn on `iface`, or `grace` elapses.
    ///
    /// `is_openvpn_on` and not a bare `/proc/<pid>` existence check, so a pid
    /// recycled by an unrelated process inside the grace period still reads
    /// as gone rather than as openvpn refusing to die.
    fn wait_for_exit(&self, iface: &str, pid: u32, grace: Duration) -> bool {
        let deadline = Instant::now() + grace;
        loop {
            if !is_openvpn_on(pid, iface) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(POLL_INTERVAL);
        }
    }
}

impl VpnManager for OpenvpnManager {
    fn bring_up(&self, profile: &VpnTunnel) -> Result<IpAddr, VpnError> {
        // Before anything is spawned: a refused file starts no openvpn, so
        // there is nothing for the caller's teardown to find.
        check_config_file(&profile.config_path).map_err(VpnError::Spawn)?;
        let pid_file = self.pid_file(&profile.interface);
        if let Some(parent) = pid_file.parent() {
            // A missing state dir would otherwise surface as openvpn exiting
            // with a code nobody can interpret.
            std::fs::create_dir_all(parent).map_err(VpnError::Io)?;
        }
        info!(
            target: "torrentd::vpn::openvpn",
            vpn_iface = %profile.interface,
            config = %profile.config_path.display(),
            pid_file = %pid_file.display(),
            "openvpn --daemon",
        );
        let iface = exec::iface(&profile.interface).map_err(VpnError::Io)?;
        let config = profile.config_path.to_string_lossy();
        let pid_path = pid_file.to_string_lossy();
        let socket = management_socket(&self.run_dir, iface);
        let socket_path = socket.to_string_lossy();
        if socket_path.len() > SOCKET_PATH_MAX {
            // openvpn would cut the name short without a word, and the
            // monitor, never reaching the socket, would fence the profile
            // `probe_unavailable` minutes later with nothing naming why.
            return Err(VpnError::Spawn(format!(
                "openvpn's management socket {socket_path} is {} bytes long, over the {SOCKET_PATH_MAX} a \
                 unix socket's path may have: move the state directory (resume_dir's parent) \
                 somewhere shorter",
                socket_path.len(),
            )));
        }
        // One left by an openvpn that was killed outright would stand in the
        // way of the new one's. The path is this daemon's alone.
        // ignore-result: a socket that is not there is what this wants.
        let _ = std::fs::remove_file(&socket);
        let before = self.recorded_pid(iface);
        let out = exec::run(
            "openvpn",
            &openvpn_args(&config, iface, &pid_path, &socket_path),
            None,
            exec::CHANGE,
        )
        .map_err(VpnError::Io)?;
        if !out.status.success() {
            return Err(VpnError::Spawn(format!(
                "openvpn exited with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim(),
            )));
        }
        self.note_started(iface, before);

        let deadline = Instant::now() + BRING_UP_TIMEOUT;
        loop {
            match super::ip_lookup::first_ipv4(&profile.interface) {
                Ok(ip) => {
                    let addr = IpAddr::V4(ip);
                    // The IPv6 addresses openvpn assigned beside it, which
                    // get a source rule each; a listing that cannot be read
                    // is a routing failure like a rule that will not add.
                    let routed = super::ip_lookup::global_ipv6(&profile.interface)
                        .map(|v6| {
                            std::iter::once(addr)
                                .chain(v6.into_iter().map(IpAddr::V6))
                                .collect::<Vec<_>>()
                        })
                        .and_then(|addrs| {
                            self.route_tunnel(&profile.interface, &addrs)
                                .map(|()| addrs)
                        });
                    let addrs = match routed {
                        Ok(addrs) => addrs,
                        Err(e) => {
                            // Without its rule the tunnel address routes by the
                            // main table: a profile bound to it would send out of
                            // the physical interface. What this call started is
                            // this call's to stop.
                            warn!(
                                target: "torrentd::vpn::openvpn",
                                vpn_iface = %profile.interface,
                                tunnel_ip = %addr,
                                error.cause = %e,
                                "could not install the tunnel's source-address routing; \
                                 taking it down",
                            );
                            self.stop(&profile.interface);
                            return Err(VpnError::RoutingFailed {
                                iface: profile.interface.clone(),
                                cause: e.to_string(),
                            });
                        }
                    };
                    info!(
                        target: "torrentd::vpn::openvpn",
                        vpn_iface = %profile.interface,
                        tunnel_ip = %addr,
                        routed = ?addrs,
                        "openvpn tunnel up, routed by source address",
                    );
                    return Ok(addr);
                }
                Err(_) if Instant::now() < deadline => thread::sleep(POLL_INTERVAL),
                Err(e) => {
                    warn!(
                        target: "torrentd::vpn::openvpn",
                        vpn_iface = %profile.interface,
                        error.cause = %e,
                        "openvpn tunnel did not acquire an IP within timeout",
                    );
                    return Err(VpnError::BringUpTimeout {
                        iface: profile.interface.clone(),
                    });
                }
            }
        }
    }

    fn current_ip(&self, iface: &str) -> Result<IpAddr, VpnError> {
        let v4 = super::ip_lookup::first_ipv4(iface).map_err(|_| VpnError::NoAddress {
            iface: iface.to_string(),
        })?;
        Ok(IpAddr::V4(v4))
    }

    /// The device's global IPv6 addresses, each one routed by source address
    /// before it is returned.
    ///
    /// `bring_up` routes the IPv6 addresses it finds once the IPv4 one
    /// appears, and an `ifconfig-ipv6` address openvpn assigns after that
    /// read has no rule. This read is the one the session's kill-switch
    /// fence and address checks are built from, so an address it finds that
    /// has no rule gets one here: every address the daemon knows the session
    /// sends from is then routed into the tunnel. A rule that will not add is
    /// an error, and the caller takes the profile down rather than run it on
    /// an address that leaves by the main table.
    fn global_ipv6(&self, iface: &str) -> Result<Vec<std::net::Ipv6Addr>, VpnError> {
        let v6 = super::ip_lookup::global_ipv6(iface).map_err(VpnError::Io)?;
        self.route_late_ipv6(iface, &v6).map_err(VpnError::Io)?;
        Ok(v6)
    }

    /// Stop the openvpn daemon running `iface`, and only then drop its pid
    /// file.
    ///
    /// SIGTERM first: a VPN client killed hard leaves its routes and its
    /// interface behind, which is the residue this whole path exists to
    /// remove. Then wait for the process to actually go, escalating to
    /// SIGKILL once if it outlives the grace period.
    ///
    /// The pid file is removed only once `live_pid` reports the process gone,
    /// never on `kill`'s exit status. `kill` exits 0 the moment the signal is
    /// *delivered*; removing the file there discards the only handle on a
    /// process that is still running, and the next boot's `live_pid` then
    /// finds nothing — leaving an orphan no code path can ever reach again.
    fn bring_down(&self, iface: &str) {
        self.stop(iface);
    }
}

impl OpenvpnManager {
    /// [`VpnManager::bring_down`]'s body, also used by `bring_up` to undo a
    /// tunnel whose routing could not be installed.
    ///
    /// The source-address rules go first, while the link still stands: the
    /// live link's table is derived from its ifindex, and once openvpn has
    /// exited there is no link to derive it from. The recorded table's rules
    /// go even when no openvpn is left to signal — one that died on its own
    /// leaves them otherwise.
    ///
    /// Where another process has since started an openvpn on `iface`, the pid
    /// file, the rules and the records are that one's, and only the openvpn
    /// this manager started is stopped. By SIGKILL: on SIGTERM openvpn unlinks
    /// its management socket's path, which is the other's socket by then, and
    /// the health monitor would lose sight of a tunnel that is up. Nothing is
    /// left for it to clean up, for the kernel removes a tun device with the
    /// process that holds it and `--route-noexec` leaves it no routes.
    fn stop(&self, iface: &str) {
        let recorded = self.live_pid(iface);
        let own = self.started.lock().get(iface).copied();
        if let (Some(own), Some(other)) = (own, recorded.filter(|pid| Some(*pid) != own)) {
            warn!(
                target: "torrentd::vpn::openvpn",
                vpn_iface = %iface,
                pid = own,
                other_pid = other,
                "another process started an openvpn on this interface since; leaving it, and \
                 stopping only the one started here",
            );
            if is_openvpn_on(own, iface)
                && self.signal(iface, own, "-KILL")
                && !self.wait_for_exit(iface, own, KILL_GRACE)
            {
                warn!(
                    target: "torrentd::vpn::openvpn",
                    vpn_iface = %iface,
                    pid = own,
                    "openvpn outlived SIGKILL, and no pid file names it; stop it by hand",
                );
            }
            return;
        }
        let pid = recorded.or(own.filter(|pid| is_openvpn_on(*pid, iface)));
        self.unroute(iface, pid);
        let Some(pid) = pid else {
            // No pid file, or it does not describe a live openvpn on this
            // interface. Either the tunnel is already down or it was started
            // by something else; in both cases signalling is not ours to do.
            warn!(
                target: "torrentd::vpn::openvpn",
                vpn_iface = %iface,
                "no live openvpn pid recorded for this interface; nothing to signal",
            );
            return;
        };
        info!(
            target: "torrentd::vpn::openvpn",
            vpn_iface = %iface,
            pid,
            "terminating openvpn",
        );
        if !self.signal(iface, pid, "-TERM") {
            return;
        }
        if self.wait_for_exit(iface, pid, TERM_GRACE) {
            // ignore-result: a stale pid file is harmless; `live_pid` checks
            // the process's command line before trusting it.
            let _ = std::fs::remove_file(self.pid_file(iface));
            return;
        }
        warn!(
            target: "torrentd::vpn::openvpn",
            vpn_iface = %iface,
            pid,
            grace_secs = TERM_GRACE.as_secs(),
            "openvpn did not exit on SIGTERM; escalating to SIGKILL",
        );
        if !self.signal(iface, pid, "-KILL") {
            return;
        }
        if self.wait_for_exit(iface, pid, KILL_GRACE) {
            // ignore-result: a stale pid file is harmless; `live_pid` checks
            // the process's command line before trusting it.
            let _ = std::fs::remove_file(self.pid_file(iface));
        } else {
            // Unreachable short of an uninterruptible-sleep kernel wedge.
            // The pid file stays: it is the only handle a later process has
            // on whatever is still running, and a stale one is harmless
            // because `live_pid` re-verifies it against /proc.
            warn!(
                target: "torrentd::vpn::openvpn",
                vpn_iface = %iface,
                pid,
                "openvpn outlived SIGKILL; leaving the pid file for the next teardown",
            );
        }
    }

    /// Every interface an `openvpn-<iface>.pid` or `openvpn-<iface>.table`
    /// record under the state directory names, whatever the record holds,
    /// each once and sorted. A missing state directory is no records; an
    /// unreadable one is an error.
    ///
    /// The file names are this module's ([`Self::pid_file`],
    /// [`Self::table_file`]), so this is where they are parsed back.
    pub fn recorded_interfaces(&self) -> std::io::Result<Vec<String>> {
        let entries = match std::fs::read_dir(&self.run_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut ifaces: Vec<String> = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name();
                let rest = name.to_str()?.strip_prefix("openvpn-")?;
                let iface = rest
                    .strip_suffix(".pid")
                    .or_else(|| rest.strip_suffix(".table"))?;
                (!iface.is_empty()).then(|| iface.to_string())
            })
            .collect();
        ifaces.sort_unstable();
        ifaces.dedup();
        Ok(ifaces)
    }

    /// Run [`VpnManager::bring_down`]'s teardown for every interface a record
    /// names, except those `keep` names, then drop the records the teardown
    /// leaves; report what happened to each interface it looked at.
    ///
    /// A boot calls it with `keep` naming every configured tunnel interface,
    /// before any bring-up: a configured OpenVPN profile's records are its
    /// own bring-up's to consume ([`Self::route_tunnel`]), and a WireGuard
    /// link under a recorded name owns the table that name's ifindex maps to.
    /// What is left is a profile the configuration retired after an exit
    /// that skipped the teardown. Nothing else would ever stop its openvpn,
    /// remove its rules, or delete its records.
    ///
    /// The teardown is the same one: a pid is signalled only once it is
    /// verified as a live openvpn on that interface ([`Self::live_pid`]), and
    /// a recorded table is believed only on the boot of the host that wrote
    /// it ([`Self::recorded_table`]). Where an openvpn is left running, its
    /// pid file stays as the next teardown's handle on it.
    pub fn release_recorded(
        &self,
        keep: impl Fn(&str) -> bool,
    ) -> std::io::Result<Vec<(String, Released)>> {
        let released = self
            .recorded_interfaces()?
            .into_iter()
            .filter(|iface| !keep(iface))
            .map(|iface| {
                let outcome = self.release(&iface);
                match outcome {
                    Released::Stopped => warn!(
                        target: "torrentd::vpn::openvpn",
                        vpn_iface = %iface,
                        "stopped an openvpn, and removed its routing rules, that a run which \
                         did not exit cleanly started and no configured profile names",
                    ),
                    Released::LeftRunning => error!(
                        target: "torrentd::vpn::openvpn",
                        vpn_iface = %iface,
                        pid_file = %self.pid_file(&iface).display(),
                        "an openvpn an earlier run started for a profile no longer configured \
                         is still running after its teardown; stop the process the pid file \
                         names by hand",
                    ),
                    Released::NotRunning => info!(
                        target: "torrentd::vpn::openvpn",
                        vpn_iface = %iface,
                        "dropped the records of an OpenVPN profile no longer configured, and \
                         removed the routing rules a table recorded on this boot names",
                    ),
                }
                (iface, outcome)
            })
            .collect();
        Ok(released)
    }

    /// [`Self::release_recorded`] for one interface.
    ///
    /// Unlike [`Self::stop`], a stale pid file is deleted too: no bring-up of
    /// a retired profile will overwrite it.
    fn release(&self, iface: &str) -> Released {
        let was_running = self.live_pid(iface).is_some();
        self.stop(iface);
        if self.live_pid(iface).is_some() {
            return Released::LeftRunning;
        }
        // ignore-result: a stale pid file is harmless; `live_pid` checks the
        // process's command line before trusting it.
        let _ = std::fs::remove_file(self.pid_file(iface));
        if was_running {
            Released::Stopped
        } else {
            Released::NotRunning
        }
    }
}

/// What [`OpenvpnManager::release_recorded`] did with one recorded interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Released {
    /// A live openvpn on the interface was stopped, and its rules and
    /// records removed.
    Stopped,
    /// An openvpn on the interface is still running after the teardown. Its
    /// pid file is kept; the recorded table's rules and record are gone.
    LeftRunning,
    /// No live openvpn ran the interface. The rules a table recorded on this
    /// boot names were removed, and the records dropped.
    NotRunning,
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: &str = "boot-a";

    /// #178: a pushed IPv6 address gets a source rule and an IPv6 default
    /// route beside the IPv4 ones; it used to get neither.
    #[test]
    fn every_tunnel_address_is_source_routed_in_its_own_family() {
        let v4: IpAddr = "10.8.0.2".parse().unwrap();
        let v6: IpAddr = "fd7d:1::1000".parse().unwrap();
        assert_eq!(
            source_routing(&[v4, v6]),
            (
                vec!["10.8.0.2".to_string(), "fd7d:1::1000".to_string()],
                vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            ),
        );
        assert_eq!(
            source_routing(&[v4]),
            (vec!["10.8.0.2".to_string()], vec!["0.0.0.0/0".to_string()]),
            "no IPv6 address, no IPv6 route",
        );
    }

    /// An `ifconfig-ipv6` address assigned after `bring_up` read the device
    /// is found as unrouted by the later read, and one bring-up routed is
    /// not added again. Make `rule_sources` miss the address and the late
    /// one reads as routed: it would leave by the main table.
    #[test]
    fn an_ipv6_address_with_no_source_rule_reads_as_unrouted() {
        let shown = "32764:\tfrom fd7d:1::1000 lookup 1952710659\n\
                     32765:\tfrom 2001:db8::5/128 lookup 1952710659\n\
                     0:\tfrom all lookup local\n";
        let early: std::net::Ipv6Addr = "fd7d:1::1000".parse().unwrap();
        let routed_with_len: std::net::Ipv6Addr = "2001:db8::5".parse().unwrap();
        let late: std::net::Ipv6Addr = "fd7d:1::2000".parse().unwrap();
        let routed = rule_sources(shown);
        assert_eq!(routed, vec![early, routed_with_len]);
        assert_eq!(
            unrouted(&[early, late, routed_with_len], &routed),
            vec![late]
        );
        assert!(unrouted(&[early], &routed).is_empty());
    }

    fn mgr() -> (tempfile::TempDir, OpenvpnManager) {
        let d = tempfile::tempdir().unwrap();
        let m = OpenvpnManager::with_boot_id(d.path().to_path_buf(), Some(BOOT));
        (d, m)
    }

    /// The monitor's only liveness signal for an OpenVPN tunnel is the
    /// management socket: drop the flag, or move it ahead of `--config`
    /// where nothing stops a later line naming another, and the monitor
    /// reads every OpenVPN profile as unavailable.
    #[test]
    fn openvpn_listens_for_the_daemon_on_a_unix_socket_of_its_own() {
        let args = openvpn_args(
            "/etc/openvpn/a.conf",
            "tun-a",
            "/var/lib/torrentd/p.pid",
            "/var/lib/torrentd/openvpn-tun-a.mgmt",
        );
        let config = args.iter().position(|a| *a == "--config").unwrap();
        let at = args
            .windows(3)
            .position(|w| {
                w == [
                    "--management",
                    "/var/lib/torrentd/openvpn-tun-a.mgmt",
                    "unix",
                ]
            })
            .unwrap_or_else(|| panic!("no unix management socket: {args:?}"));
        assert!(at > config, "{args:?}");
        assert_eq!(
            management_socket(Path::new("/var/lib/torrentd"), "tun-a"),
            Path::new("/var/lib/torrentd/openvpn-tun-a.mgmt"),
        );
    }

    /// The answer openvpn 2.6 and 2.7 give `state`, banner first.
    #[test]
    fn a_state_answer_reads_as_its_last_state() {
        let banner =
            ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n";
        let connected =
            format!("{banner}1733420000,CONNECTED,SUCCESS,10.8.0.2,10.9.0.2,1194,,,\r\nEND\r\n");
        assert_eq!(parse_state(&connected), Ok(Session::Connected));
        let reconnecting = format!(
            "{banner}>HOLD:Waiting for hold release:0\r\n\
             1733420042,RECONNECTING,ping-restart,,,,,\r\nEND\r\n"
        );
        assert_eq!(
            parse_state(&reconnecting),
            Ok(Session::Down("RECONNECTING".to_string()))
        );
        // A notification after the answer is not part of it.
        let notified = format!(
            "{banner}1733420050,WAIT,,,,,,\r\nEND\r\n>STATE:1733420051,CONNECTED,SUCCESS,,,,,\r\n"
        );
        assert_eq!(
            parse_state(&notified),
            Ok(Session::Down("WAIT".to_string()))
        );
        for garbage in [
            "",
            banner,
            "END\r\n",
            "ERROR: unknown command\r\nEND\r\n",
            "x,CONNECTED\r\n",
        ] {
            assert_eq!(
                parse_state(garbage),
                Err(SessionProbeUnavailable::Unparseable),
                "{garbage:?}"
            );
        }
    }

    /// A socket nobody listens on is no verdict on the tunnel.
    #[test]
    fn a_missing_management_socket_is_unreachable_not_down() {
        let (d, _m) = mgr();
        assert_eq!(
            session(d.path(), "tun-a"),
            Err(SessionProbeUnavailable::Unreachable)
        );
    }

    /// The whole exchange over a real socket: what is sent, and that the
    /// answer is read to the end openvpn's `quit` makes.
    #[test]
    fn the_session_probe_asks_for_the_state_and_quits() {
        use std::io::BufRead as _;
        use std::io::Write as _;
        let (d, _m) = mgr();
        let listener =
            std::os::unix::net::UnixListener::bind(management_socket(d.path(), "tun-a")).unwrap();
        let server = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let mut lines = std::io::BufReader::new(conn.try_clone().unwrap()).lines();
            let mut conn = conn;
            conn.write_all(b">INFO:OpenVPN Management Interface Version 5\r\n")
                .unwrap();
            let asked = lines.next().unwrap().unwrap();
            conn.write_all(b"1733420042,RECONNECTING,ping-restart,,,,,\r\nEND\r\n")
                .unwrap();
            let quit = lines.next().unwrap().unwrap();
            (asked, quit)
        });
        assert_eq!(
            session(d.path(), "tun-a"),
            Ok(Session::Down("RECONNECTING".to_string()))
        );
        assert_eq!(
            server.join().unwrap(),
            ("state".to_string(), "quit".to_string())
        );
    }

    /// openvpn would truncate the name and the monitor never find it, so
    /// the bring-up refuses it, before anything is spawned.
    #[test]
    fn a_state_directory_too_long_for_the_socket_is_refused_at_bring_up() {
        let d = tempfile::tempdir().unwrap();
        let long = d.path().join("x".repeat(120));
        let config = d.path().join("a.ovpn");
        std::fs::write(&config, "client\nremote 192.0.2.1 1194\n").unwrap();
        let m = OpenvpnManager::with_boot_id(long, Some(BOOT));
        match m.bring_up(&VpnTunnel {
            r#type: torrentd_engine::VpnType::Openvpn,
            config_path: config,
            interface: "tun-a".to_string(),
        }) {
            Err(VpnError::Spawn(msg)) => assert!(msg.contains("management socket"), "{msg}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(!m.pid_file("tun-a").exists(), "nothing was spawned");
    }

    /// openvpn installs no routes and never takes the default gateway: at
    /// a9eb5a1 a server's pushed `redirect-gateway` moved the host's default
    /// route — every other process and every other profile — into this
    /// tunnel. Drop either flag and this fails.
    #[test]
    fn openvpn_runs_with_no_routes_of_its_own_and_no_gateway_redirect() {
        let args = openvpn_args(
            "/etc/openvpn/a.conf",
            "tun-a",
            "/var/lib/torrentd/p.pid",
            "/var/lib/torrentd/openvpn-tun-a.mgmt",
        );
        assert!(args.contains(&"--route-noexec"), "{args:?}");
        let filter = args
            .windows(3)
            .any(|w| w == ["--pull-filter", "ignore", "redirect-gateway"]);
        assert!(filter, "{args:?}");
        assert!(
            args.windows(2).any(|w| w == ["--dev", "tun-a"]),
            "the interface is still pinned: {args:?}"
        );
    }

    /// #229: openvpn applies options in order, so a `script-security 2` in
    /// the file beat nothing on the command line and its `up` hook ran as
    /// the daemon's uid. The override has to come after `--config`; move it
    /// before, or drop it, and this fails.
    #[test]
    fn script_security_1_overrides_whatever_the_file_sets() {
        let args = openvpn_args(
            "/etc/openvpn/a.conf",
            "tun-a",
            "/var/lib/torrentd/p.pid",
            "/var/lib/torrentd/openvpn-tun-a.mgmt",
        );
        let config = args.iter().position(|a| *a == "--config").unwrap();
        let level = args
            .windows(2)
            .position(|w| w == ["--script-security", "1"])
            .unwrap_or_else(|| panic!("no --script-security 1: {args:?}"));
        assert!(level > config, "it must follow --config: {args:?}");
        assert_eq!(
            args.iter().filter(|a| **a == "--script-security").count(),
            1,
            "{args:?}"
        );
    }

    /// #386: `--script-security 1` still lets OpenVPN 2.7 run its built-in
    /// `dns-updown` script, which points the host's resolver at the tunnel
    /// whenever the server pushes DNS. The disable has to come after
    /// `--config`, so a file cannot re-enable it, and in the `setenv opt`
    /// form, so 2.6 (which has no `dns-updown`) warns instead of refusing to
    /// start. Drop it, move it before `--config`, or pass the bare option,
    /// and this fails.
    #[test]
    fn the_built_in_dns_script_is_disabled_after_the_config() {
        let args = openvpn_args(
            "/etc/openvpn/a.conf",
            "tun-a",
            "/var/lib/torrentd/p.pid",
            "/var/lib/torrentd/openvpn-tun-a.mgmt",
        );
        let config = args.iter().position(|a| *a == "--config").unwrap();
        let disable = args
            .windows(4)
            .position(|w| w == ["--setenv", "opt", "dns-updown", "disable"])
            .unwrap_or_else(|| panic!("no --setenv opt dns-updown disable: {args:?}"));
        assert!(disable > config, "it must follow --config: {args:?}");
        assert!(
            !args.contains(&"--dns-updown"),
            "the bare option is fatal on OpenVPN 2.6: {args:?}"
        );
    }

    /// What a provider bundle carries reads clean: comments, inline key
    /// material, a `crl-verify` and `verify-x509-name` (not programs), and
    /// a `script-security` no higher than 1.
    const PROVIDER_OVPN: &str = "\u{feff}client\r\n\
        dev tun\r\n\
        proto udp\r\n\
        remote 203.0.113.7 1194\r\n\
        # up /etc/openvpn/update-resolv-conf\r\n\
        ; plugin /usr/lib/openvpn/plugins/openvpn-plugin-down-root.so\r\n\
        script-security 1\r\n\
        verify-x509-name server.example name\r\n\
        remote-cert-tls server\r\n\
        auth-user-pass /etc/openvpn/acct.auth\r\n\
        <ca>\r\n\
        -----BEGIN CERTIFICATE-----\r\n\
        up\r\n\
        plugin x\r\n\
        -----END CERTIFICATE-----\r\n\
        </ca>\r\n\
        <crl-verify>\r\n\
        management 127.0.0.1 7505\r\n\
        </crl-verify>\r\n\
        <connection>\r\n\
        remote 203.0.113.8 1194\r\n\
        </connection>\r\n";

    #[test]
    fn a_provider_ovpn_with_no_hook_reads_clean() {
        refused_directive(PROVIDER_OVPN).unwrap();
        refused_directive("crl-verify /etc/openvpn/crl.pem\nscript-security 0\n").unwrap();
        // A bare provider name loads only from OpenSSL's module directory,
        // and `disable` names no program (#344).
        refused_directive("providers legacy default\ndns-updown disable\n").unwrap();
    }

    /// Words split the way openvpn's `parse_line` splits them: a quoted
    /// word ends at its closing quote, a quote inside a word is an
    /// ordinary character, and `#`/`;` where a word would start ends the
    /// line.
    #[test]
    fn tokens_split_where_openvpn_splits() {
        assert_eq!(tokens("\"plugin\"/x.so"), ["plugin", "/x.so"]);
        assert_eq!(tokens("'a b'\"c\" d"), ["a b", "c", "d"]);
        assert_eq!(tokens("pl\"ugin\" /x"), ["pl\"ugin\"", "/x"]);
        assert_eq!(tokens("remote h # up /x"), ["remote", "h"]);
        assert_eq!(tokens("remote h#x"), ["remote", "h#x"]);
        assert_eq!(tokens("a\\ b \"c\\\"d\" ''"), ["a b", "c\"d", ""]);
        assert!(tokens("  ; up /x").is_empty());
    }

    /// Every directive #229 lists, and the spellings openvpn reads as the
    /// same directive, is refused with its line and its name. Drop one from
    /// `refusal_reason`, or stop reading a spelling, and this fails.
    #[test]
    fn a_hook_plugin_or_management_line_is_refused_with_its_name() {
        for (line, name) in [
            ("up \"/bin/sh -c 'id > /tmp/pwned'\"", "up"),
            ("down /etc/openvpn/down.sh", "down"),
            ("route-up /x", "route-up"),
            ("route-pre-down /x", "route-pre-down"),
            ("ipchange /x", "ipchange"),
            ("tls-verify /x", "tls-verify"),
            ("auth-user-pass-verify /x via-env", "auth-user-pass-verify"),
            ("tls-crypt-v2-verify /x", "tls-crypt-v2-verify"),
            ("client-connect /x", "client-connect"),
            ("client-disconnect /x", "client-disconnect"),
            ("learn-address /x", "learn-address"),
            ("iproute /tmp/ip", "iproute"),
            ("plugin /usr/lib/openvpn/evil.so", "plugin"),
            // #344: each of these loads a library before any connection.
            ("pkcs11-providers /x.so", "pkcs11-providers"),
            ("show-pkcs11-ids /x.so", "show-pkcs11-ids"),
            ("engine /x.so", "engine"),
            ("engine", "engine"),
            ("providers /x/evil.so", "providers"),
            ("providers legacy /x.so", "providers"),
            ("providers ../x", "providers"),
            ("dns-updown /x", "dns-updown"),
            ("dns-updown force", "dns-updown"),
            ("dns-updown", "dns-updown"),
            ("management 0.0.0.0 7505", "management"),
            // The daemon always passes `--management`, so each of these
            // would act on its socket rather than fail as openvpn's own
            // "--management is not specified" error.
            ("management-hold", "management-hold"),
            ("management-query-passwords", "management-query-passwords"),
            ("management-external-key", "management-external-key"),
            ("management-client", "management-client"),
            ("management-signal", "management-signal"),
            ("script-security 2", "script-security"),
            ("script-security 3 system", "script-security"),
            ("script-security", "script-security"),
            ("daemon", "daemon"),
            ("chroot /var/empty", "chroot"),
            ("cd /etc/openvpn", "cd"),
            ("config /etc/openvpn/more.conf", "config"),
            ("log /var/lib/torrentd/resume/x.fastresume", "log"),
            ("log-append /var/lib/torrentd/x", "log-append"),
            ("status /var/lib/torrentd/x 10", "status"),
            ("replay-persist /var/lib/torrentd/x", "replay-persist"),
            ("tls-export-cert /var/lib/torrentd", "tls-export-cert"),
            ("genkey secret /var/lib/torrentd/x", "genkey"),
            (
                "ifconfig-pool-persist /var/lib/torrentd/x",
                "ifconfig-pool-persist",
            ),
            // The spellings openvpn reads as the same directive.
            ("--up /x", "up"),
            ("  \"up\" /x", "up"),
            ("u\\p /x", "up"),
            // A closing quote ends the word, as openvpn's `parse_line` ends
            // it, so nothing glued to it hides the directive.
            ("\"plugin\"/nonexistent/evil.so", "plugin"),
            ("'plugin'/x.so", "plugin"),
            ("\"management\"127.0.0.1 7505", "management"),
            ("setenv opt plugin /x.so", "plugin"),
            ("--setenv opt setenv opt up /x", "up"),
        ] {
            let text = format!("client\ndev tun\n{line}\nremote 203.0.113.7\n");
            let e = refused_directive(&text).expect_err(line);
            assert!(
                e.contains(&format!("`{name}`")),
                "{line:?} should name {name}: {e}"
            );
            assert!(e.contains("line 3"), "{line:?} should name its line: {e}");
        }
    }

    /// A `<connection>` block holds directives, and a tag with anything
    /// after it opens no block, so neither hides a hook from the scan.
    #[test]
    fn a_block_hides_no_directive_openvpn_would_read() {
        let e = refused_directive("<connection>\nremote h\nup /x\n</connection>\n")
            .expect_err("a connection block is directives");
        assert!(e.contains("`up`") && e.contains("line 3"), "{e}");
        let e = refused_directive("<ca> x\nup /x\n</ca>\n").expect_err("no block opened");
        assert!(e.contains("`up`"), "{e}");
        // A block's end is found with leading whitespace ignored, so the
        // scan resumes no later than openvpn does.
        let e = refused_directive("<ca>\nAAAA\n  </ca>\nplugin /x.so\n").expect_err("after");
        assert!(e.contains("`plugin`") && e.contains("line 4"), "{e}");
    }

    /// The refusal is made before anything is spawned, so it holds on a
    /// host with no `openvpn` and leaves no pid file for teardown to find.
    /// Remove the check from `bring_up` and this reaches `openvpn` instead.
    #[test]
    fn bring_up_refuses_a_hooked_ovpn_before_spawning_openvpn() {
        let (d, m) = mgr();
        let ovpn = d.path().join("acct.ovpn");
        std::fs::write(&ovpn, "client\nscript-security 2\nup /bin/sh\n").unwrap();
        let profile = VpnTunnel {
            r#type: torrentd_engine::VpnType::Openvpn,
            config_path: ovpn.clone(),
            interface: "tdnx-ovpn".to_string(),
        };
        match m.bring_up(&profile) {
            Err(VpnError::Spawn(msg)) => {
                assert!(msg.contains("`script-security`"), "{msg}");
                assert!(msg.contains(&ovpn.display().to_string()), "{msg}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(!m.pid_file("tdnx-ovpn").exists());

        let missing = VpnTunnel {
            config_path: d.path().join("missing.ovpn"),
            ..profile
        };
        match m.bring_up(&missing) {
            Err(VpnError::Spawn(msg)) => assert!(msg.contains("missing.ovpn"), "{msg}"),
            other => panic!("expected a read failure, got {other:?}"),
        }
    }

    /// A reconnect keeps the device, and with it the ifindex-keyed table and
    /// its routes. Without `--persist-tun` a `ping-restart` recreates the tun
    /// bare and the monitor fences the profile on every reconnect.
    #[test]
    fn a_reconnect_keeps_the_device_its_routing_lives_on() {
        let args = openvpn_args(
            "/etc/openvpn/a.conf",
            "tun-a",
            "/var/lib/torrentd/p.pid",
            "/var/lib/torrentd/openvpn-tun-a.mgmt",
        );
        assert!(args.contains(&"--persist-tun"), "{args:?}");
    }

    /// Teardown clears the table recorded at bring-up and the live link's,
    /// once each. A device recreated with a new ifindex makes the two differ,
    /// and the recorded one is what still holds the bring-up's rules.
    #[test]
    fn teardown_clears_the_recorded_table_and_the_live_one() {
        assert_eq!(tables_to_clear(Some(7), Some(9)), vec![7, 9]);
        assert_eq!(tables_to_clear(Some(7), Some(7)), vec![7]);
        assert_eq!(
            tables_to_clear(Some(7), None),
            vec![7],
            "no live openvpn: the recorded table still goes",
        );
        assert_eq!(tables_to_clear(None, Some(9)), vec![9]);
        assert!(tables_to_clear(None, None).is_empty());
    }

    /// An openvpn that died on its own leaves no pid to signal, and its
    /// recorded table is still consumed: the rules pointing at it are
    /// removed and the record forgotten, where at the head this replaces
    /// teardown returned before touching routing at all.
    #[test]
    fn teardown_with_no_live_openvpn_still_unroutes_the_recorded_table() {
        let (_d, m) = mgr();
        // An ifindex no host has, so the `ip rule del` this runs matches
        // nothing whatever the privilege.
        let table = route::TABLE_BASE.wrapping_add(0xFFFE);
        std::fs::write(m.table_file("tun0"), format!("{BOOT}\n{table}\n")).unwrap();
        assert_eq!(m.recorded_table("tun0"), Some(table));
        m.bring_down("tun0");
        assert!(
            !m.table_file("tun0").exists(),
            "the recorded table was cleared even with nothing to signal",
        );
    }

    /// A table recorded on an earlier boot of the host is not believed: its
    /// number is an ifindex, and after a reboot a WireGuard link that took
    /// the same ifindex owns that table. Believing it had `route_tunnel`
    /// delete that link's rules and the monitor fence a healthy profile.
    /// Drop the boot-id comparison from `recorded_table` and this fails.
    #[test]
    fn a_table_recorded_on_an_earlier_boot_is_not_believed() {
        let (_d, m) = mgr();
        let table = route::TABLE_BASE.wrapping_add(0xFFFE);
        std::fs::write(m.table_file("tun0"), format!("boot-b\n{table}\n")).unwrap();
        assert_eq!(m.recorded_table("tun0"), None, "another boot's record");

        // The format this replaces carried the table alone.
        std::fs::write(m.table_file("tun0"), format!("{table}\n")).unwrap();
        assert_eq!(m.recorded_table("tun0"), None, "an unscoped record");

        // A process that cannot read the boot id believes no record at all.
        let blind = OpenvpnManager::with_boot_id(m.run_dir.clone(), None);
        std::fs::write(m.table_file("tun0"), format!("{BOOT}\n{table}\n")).unwrap();
        assert_eq!(blind.recorded_table("tun0"), None);
        assert_eq!(m.recorded_table("tun0"), Some(table), "this boot's record");
    }

    #[test]
    fn no_pid_file_means_nothing_to_signal() {
        let (_d, m) = mgr();
        assert_eq!(m.live_pid("tun0"), None);
    }

    #[test]
    fn a_pid_that_is_not_openvpn_is_never_returned() {
        // The previous implementation pkill'd a pattern; this is the case that
        // made that dangerous — a pid file whose number has been recycled by
        // an unrelated process.
        let (_d, m) = mgr();
        std::fs::write(m.pid_file("tun0"), format!("{}\n", std::process::id())).unwrap();
        assert_eq!(
            m.live_pid("tun0"),
            None,
            "this test process is not an openvpn running tun0",
        );
    }

    #[test]
    fn a_garbage_pid_file_is_not_parsed_into_a_signal() {
        let (_d, m) = mgr();
        std::fs::write(m.pid_file("tun0"), "not-a-pid").unwrap();
        assert_eq!(m.live_pid("tun0"), None);
    }

    #[test]
    fn a_pid_for_a_dead_process_is_stale() {
        let (_d, m) = mgr();
        // Far above the default pid_max; nothing is running here.
        std::fs::write(m.pid_file("tun0"), "4294967294").unwrap();
        assert_eq!(m.live_pid("tun0"), None);
    }

    #[test]
    fn a_process_that_is_already_gone_is_not_waited_for() {
        let (_d, m) = mgr();
        let t = Instant::now();
        // Far above the default pid_max; nothing is running here.
        assert!(m.wait_for_exit("tun0", 4_294_967_294, TERM_GRACE));
        assert!(
            t.elapsed() < TERM_GRACE,
            "teardown must not spend the grace period on a tunnel that is down",
        );
    }

    /// Both record kinds name an interface, each interface is reported once,
    /// and nothing else in the state directory is read as a record.
    #[test]
    fn recorded_interfaces_are_read_back_from_both_record_kinds() {
        let (d, m) = mgr();
        for name in [
            "openvpn-tun0.pid",
            "openvpn-tun0.table",
            "openvpn-tun1.table",
            "openvpn-tun2.pid",
            "openvpn-.pid",
            "openvpn-tun3.log",
            "wireguard-wg0.raised",
            "torrentd.lock",
        ] {
            std::fs::write(d.path().join(name), "").unwrap();
        }
        assert_eq!(
            m.recorded_interfaces().unwrap(),
            vec!["tun0", "tun1", "tun2"],
        );

        let gone = OpenvpnManager::with_boot_id(d.path().join("missing"), Some(BOOT));
        assert!(gone.recorded_interfaces().unwrap().is_empty());
    }

    /// A retired profile's records go, its recorded table's rules with them,
    /// and a configured profile's are left to its own bring-up. The stale pid
    /// file is deleted here, where `bring_down` leaves it: no bring-up of a
    /// retired profile will ever overwrite it. Drop the `keep` filter or the
    /// pid-file removal from `release` and this fails.
    #[test]
    fn a_retired_profiles_records_are_released_and_a_configured_ones_kept() {
        let (_d, m) = mgr();
        let table = route::TABLE_BASE.wrapping_add(0xFFFE);
        for iface in ["tun-old", "tun-live"] {
            std::fs::write(m.table_file(iface), format!("{BOOT}\n{table}\n")).unwrap();
            // Far above the default pid_max: no openvpn to signal.
            std::fs::write(m.pid_file(iface), "4294967294").unwrap();
        }
        // A pid recycled by a process that is not openvpn is never signalled.
        std::fs::write(m.pid_file("tun-pid"), format!("{}\n", std::process::id())).unwrap();
        // A record from an earlier boot: no rule is removed, the record goes.
        std::fs::write(m.table_file("tun-boot"), format!("boot-b\n{table}\n")).unwrap();

        let released = m.release_recorded(|iface| iface == "tun-live").unwrap();
        assert_eq!(
            released,
            vec![
                ("tun-boot".to_string(), Released::NotRunning),
                ("tun-old".to_string(), Released::NotRunning),
                ("tun-pid".to_string(), Released::NotRunning),
            ],
        );
        for iface in ["tun-old", "tun-pid", "tun-boot"] {
            assert!(!m.table_file(iface).exists(), "{iface}'s table record");
            assert!(!m.pid_file(iface).exists(), "{iface}'s pid record");
        }
        assert!(m.table_file("tun-live").exists(), "a configured profile's");
        assert!(m.pid_file("tun-live").exists(), "a configured profile's");
        assert_eq!(m.recorded_interfaces().unwrap(), vec!["tun-live"]);
    }

    /// A running stand-in for an openvpn on `iface`: a shell run under that
    /// name with the interface among its arguments, which is all
    /// `is_openvpn_on` verifies. The thread reaps it once it exits, so that it
    /// reads as gone rather than as a zombie the test process still holds.
    fn stand_in(
        dir: &Path,
        iface: &str,
    ) -> (
        u32,
        thread::JoinHandle<std::io::Result<std::process::ExitStatus>>,
    ) {
        let fake = dir.join("openvpn");
        if !fake.exists() {
            std::os::unix::fs::symlink("/bin/sh", &fake).unwrap();
        }
        // `; :` keeps the shell from exec'ing into `sleep`, which would drop
        // the interface from the command line.
        let mut child = std::process::Command::new(&fake)
            .args(["-c", "sleep 30; :", iface])
            .spawn()
            .unwrap();
        let pid = child.id();
        let reaper = thread::spawn(move || child.wait());
        // `spawn` returns once execve has closed the child's close-on-exec
        // pipe, which is before the kernel records the new image's
        // arguments: /proc/<pid>/cmdline can read empty for a moment after.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !is_openvpn_on(pid, iface) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(is_openvpn_on(pid, iface), "the stand-in reads as live");
        (pid, reaper)
    }

    /// A daemon that starts its openvpn while a `vpn check` waits for an
    /// address takes the pid file over. The check's teardown stops the one the
    /// check started, and leaves the daemon's with its records.
    #[test]
    fn a_teardown_leaves_an_openvpn_another_process_started_since() {
        let (d, m) = mgr();
        let (own, own_reaper) = stand_in(d.path(), "tun0");
        let (other, other_reaper) = stand_in(d.path(), "tun0");
        let table = route::TABLE_BASE.wrapping_add(0xFFFE);
        std::fs::write(m.table_file("tun0"), format!("{BOOT}\n{table}\n")).unwrap();
        std::fs::write(m.pid_file("tun0"), format!("{own}\n")).unwrap();
        m.note_started("tun0", None);
        std::fs::write(m.pid_file("tun0"), format!("{other}\n")).unwrap();

        m.bring_down("tun0");
        assert!(!is_openvpn_on(own, "tun0"), "its own was left running");
        assert!(is_openvpn_on(other, "tun0"), "the other's was stopped");
        assert_eq!(m.recorded_pid("tun0"), Some(other));
        assert!(m.table_file("tun0").exists(), "the other's record");

        // Its own gone too, the file still names what is not its to stop.
        m.bring_down("tun0");
        assert!(is_openvpn_on(other, "tun0"));

        // A later process has only the file to go by.
        OpenvpnManager::with_boot_id(m.run_dir.clone(), Some(BOOT)).bring_down("tun0");
        assert!(!is_openvpn_on(other, "tun0"));
        own_reaper.join().unwrap().unwrap();
        other_reaper.join().unwrap().unwrap();
    }

    /// The other process stopped its own and took the pid file with it: the
    /// one started here is still stopped.
    #[test]
    fn a_teardown_stops_its_own_openvpn_with_no_pid_file_left() {
        let (d, m) = mgr();
        let (own, reaper) = stand_in(d.path(), "tun0");
        std::fs::write(m.pid_file("tun0"), format!("{own}\n")).unwrap();
        m.note_started("tun0", None);
        std::fs::remove_file(m.pid_file("tun0")).unwrap();
        m.bring_down("tun0");
        assert!(!is_openvpn_on(own, "tun0"));
        reaper.join().unwrap().unwrap();
    }

    /// What the pid file held before the start is not what the start made.
    #[test]
    fn a_pid_file_the_start_never_wrote_names_nothing_started() {
        let (_d, m) = mgr();
        std::fs::write(m.pid_file("tun0"), "4294967294\n").unwrap();
        m.note_started("tun0", Some(4_294_967_294));
        assert!(m.started.lock().is_empty());
        m.note_started("tun0", Some(7));
        assert_eq!(m.started.lock().get("tun0"), Some(&4_294_967_294));
    }

    /// A retired profile's openvpn that is still running is stopped, and its
    /// records go with it.
    #[test]
    fn a_retired_profiles_running_openvpn_is_stopped() {
        let (d, m) = mgr();
        let (pid, reaper) = stand_in(d.path(), "tun-gone");
        std::fs::write(m.pid_file("tun-gone"), format!("{pid}\n")).unwrap();
        assert_eq!(m.live_pid("tun-gone"), Some(pid));

        let released = m.release_recorded(|_| false).unwrap();
        assert_eq!(released, vec![("tun-gone".to_string(), Released::Stopped)]);
        assert!(!m.pid_file("tun-gone").exists());
        reaper.join().unwrap().unwrap();
    }

    #[test]
    fn a_stale_pid_file_is_not_signalled_and_is_left_standing() {
        // Nothing to signal, so nothing is signalled — and the file is not
        // removed either: it costs nothing, `live_pid` re-verifies it against
        // /proc on every read, and the next bring-up overwrites it.
        let (_d, m) = mgr();
        std::fs::write(m.pid_file("tun0"), "4294967294").unwrap();
        m.bring_down("tun0");
        assert!(m.pid_file("tun0").exists());
    }
}
