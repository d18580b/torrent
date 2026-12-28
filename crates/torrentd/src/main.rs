//! `torrentd` — headless torrent seeding daemon for libraries already on
//! disk. The scale it is measured at is what `mise run bench` reports against
//! `crates/torrentd-bench/budgets.toml`: a million files and 5,000 torrents
//! under one root.
//!
//! This binary wires the torrentd-engine layer (`TorrentEngine`, the alert
//! loop, the state map and the resume and `.torrent` stores) together with
//! the assignment registry ([`registry`]), configuration, signals, a kynos
//! HTTP control plane ([`http`]), the managed pool ([`pool_service`]), and
//! the VPN and kill-switch integration ([`vpn`]); [`startup`] runs the
//! daemon. Run with `--config <path>` it is the daemon; the
//! subcommands in [`cli`] are operator tools that run to completion instead.

#![deny(unsafe_op_in_unsafe_fn)]
// Tests spawn bare: what they spawn is the test's own scaffolding, not work a
// request hands off. Outside tests, `clippy.toml` sends every spawn through
// `startup::tasks`.
#![cfg_attr(
    test,
    allow(clippy::disallowed_methods, reason = "test scaffolding spawns bare")
)]

// Linux-only, stated as a compile error rather than left to chance. The crate
// already fails to build elsewhere, because `sd_notify` uses
// `std::os::linux::net::SocketAddrExt` — but that surfaces as an opaque
// unresolved-import error deep in a dependency rather than as the answer to
// "does this run on my Mac?".
#[cfg(not(target_os = "linux"))]
compile_error!(
    "torrentd is Linux-only: it depends on sd_notify, netlink-style interface \
     lookups, and nftables. There is no macOS or Windows port."
);

mod api_socket;
mod app_state;
mod apply;
mod auth;
mod bulk_adopt;
mod check_queue;
mod cli;
mod config;
mod config_watch;
mod download_dir;
mod download_files;
mod fence;
mod http;
mod instance_lock;
mod live_torrent;
mod metrics_sink;
mod net_cmd;
mod pacing;
mod panic_hook;
mod pool_cmd;
mod pool_service;
mod pool_trash;
mod port_forward_monitor;
mod profile_registry;
mod profile_state;
mod redact;
mod registry;
mod reload;
mod sd_notify;
mod signals;
mod startup;
mod telemetry;
mod torrent_keys;
mod tracing_init;
mod vpn;
mod vpn_cmd;
mod vpn_monitor;

use anyhow::Context;
use clap::Parser;
use tracing::error;
use tracing::info;
use tracing::warn;

use crate::cli::Cli;
use crate::cli::Command;
use crate::cli::PoolCmd;
use crate::tracing_init::EarlyErrorKind;

/// Terminal echo, switched off for as long as this guard lives.
///
/// Through `stty` on the controlling terminal rather than a termios binding:
/// the daemon has no terminal dependency, and this is the one prompt that
/// needs one. Echo is restored on drop, so an error or a panic between the
/// prompts does not leave the operator's shell silent.
///
/// A signal is not an unwind: Ctrl-C (SIGINT) at a prompt kills the process
/// without running this drop, and the terminal is left with echo off. No
/// handler is installed for it; the operator runs `stty echo` (or `reset`) to
/// get it back, as the `hash-password` help and `docs/running.md` §6 say.
struct NoEcho {
    active: bool,
}

impl NoEcho {
    /// Switch echo off on stdin's terminal. Fails closed: a terminal whose
    /// echo cannot be switched off is refused, because typing the password
    /// would print it.
    fn on_stdin() -> anyhow::Result<Self> {
        let status = std::process::Command::new("stty")
            .arg("-echo")
            .stdin(std::process::Stdio::inherit())
            .status()
            .context("run `stty -echo` to hide the password as it is typed")?;
        if !status.success() {
            anyhow::bail!(
                "`stty -echo` failed ({status}); refusing to read a password that would be \
                 echoed. Pipe it on stdin instead"
            );
        }
        Ok(Self { active: true })
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        if std::mem::take(&mut self.active) {
            // ignore-result: a drop cannot report, and a terminal that
            // refuses `stty echo` is gone or no longer ours.
            let _ = std::process::Command::new("stty")
                .arg("echo")
                .stdin(std::process::Stdio::inherit())
                .status();
        }
    }
}

/// One line from stdin, without its line ending.
fn read_secret_line() -> anyhow::Result<String> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

/// Read a password twice from the terminal and print its Argon2id hash.
///
/// Read from stdin rather than taken as an argument so the password never
/// reaches the shell history or the process table, and with the terminal's
/// echo off so it never reaches the screen, a recording, or scrollback.
fn hash_password_cmd() -> anyhow::Result<()> {
    use std::io::Write;

    // Only prompt twice when a human is typing; a piped password has already
    // been decided elsewhere and there is nothing to confirm against.
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let no_echo = if interactive {
        Some(NoEcho::on_stdin()?)
    } else {
        None
    };

    eprint!("password: ");
    std::io::stderr().flush()?;
    let first = read_secret_line()?;
    if interactive {
        // The newline the operator typed was not echoed either.
        eprintln!();
    }
    if first.is_empty() {
        anyhow::bail!("empty password");
    }

    if interactive {
        eprint!("confirm : ");
        std::io::stderr().flush()?;
        let again = read_secret_line()?;
        eprintln!();
        if again != first {
            anyhow::bail!("passwords do not match");
        }
    }
    drop(no_echo);

    println!("{}", auth::hash_password(&first)?);
    eprintln!("\nAdd to your config:\n\n[auth]\npassword_hash = \"<the line above>\"");
    Ok(())
}

/// Print a fresh API token and the config stanza that accepts it.
fn new_token_cmd(name: &str, scopes: &[String]) -> anyhow::Result<()> {
    for s in scopes {
        if !matches!(s.as_str(), "read" | "write" | "metrics") {
            anyhow::bail!("unknown scope {s:?}; expected read, write, or metrics");
        }
    }
    let (token, digest) = auth::generate_token();
    // The token itself goes to stdout and is never stored: only its hash lands
    // in the config, so a leaked config cannot be replayed as a credential.
    println!("{token}");
    eprintln!(
        "\nAdd to your config (the token above is shown once and not stored):\n\n\
         [[auth.token]]\nname   = \"{name}\"\nsha256 = \"{digest}\"\nscopes = [{}]",
        scopes
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", "),
    );
    Ok(())
}

/// The subcommand's name as an operator typed it, for error messages.
fn subcommand_name(command: &Command) -> &'static str {
    match command {
        Command::Pool { cmd } => match cmd {
            PoolCmd::Scan => "pool scan",
            PoolCmd::Status => "pool status",
            PoolCmd::Check => "pool check",
            PoolCmd::Orphans { .. } => "pool orphans",
        },
        Command::Vpn { cmd } => match cmd {
            // `--bring-up` is part of the name here, because it is the flag
            // that decides whether the invocation is exempt from the posture
            // check. A message that drops it describes the wrong invocation.
            cli::VpnCmd::Check { bring_up, .. } => {
                if *bring_up {
                    "vpn check --bring-up"
                } else {
                    "vpn check"
                }
            }
        },
        Command::HashPassword => "hash-password",
        Command::NewToken { .. } => "new-token",
        Command::NetCleanup => "net-cleanup",
        Command::Openapi { .. } => "openapi",
    }
}

/// Refuse `--check-config` given together with a subcommand.
///
/// The two ask for different validations. `--check-config` answers "would the
/// daemon start from this file", so it takes the full check including the
/// authentication posture; an operator subcommand takes everything but that
/// posture, because it constructs no session and binds nothing. One invocation
/// cannot satisfy both, and `load_config` resolves the tie by keying the
/// exemption on `cli.command.is_some() && !cli.check_config` — so the flag won
/// and the subcommand was **silently discarded**. `--check-config
/// hash-password` validated as the daemon, printed `config OK`, exited 0 and
/// never hashed anything.
///
/// Running the subcommand after the check is not available: it would have to
/// satisfy both validations at once, and a `hash-password` refused by the very
/// config the refusal sends an operator to it to fix is the thing the
/// exemption exists to prevent.
///
/// The exemption clause is keyed on [`is_exempt_operator_tool`] rather than
/// asserted, because it is false for the one subcommand that does not have
/// it. Telling an operator that `vpn check --bring-up` "still runs against a
/// config the daemon refuses", and then refusing it for the posture when they
/// drop the flag as instructed, is the instruction and its contradiction in
/// two invocations.
///
/// `main` calls this **before the config file is opened**, so
/// `--check-config hash-password` against a path that does not exist reports
/// the usage error and not the missing file. That is the right order and is
/// recorded here rather than left incidental: a usage error is not a
/// statement about a file's contents, and an invocation that will not be
/// carried out either way should not be diagnosed by reading a file it was
/// never going to use.
fn check_config_with_subcommand(cli: &Cli) -> Option<String> {
    if !cli.check_config {
        return None;
    }
    let command = cli.command.as_ref()?;
    let name = subcommand_name(command);
    Some(if is_exempt_operator_tool(command) {
        format!(
            "--check-config was given together with the `{name}` subcommand, and they ask for \
             different things. --check-config answers \"would the daemon start from this \
             file\", which includes the authentication posture; `{name}` is an operator tool, \
             which is exempt from that check precisely so it still runs against a config the \
             daemon refuses. One invocation cannot be both, and this one used to validate as \
             the daemon and then discard `{name}` without running it. Run one or the other."
        )
    } else {
        format!(
            "--check-config was given together with the `{name}` subcommand, and one \
             invocation cannot do both. --check-config answers \"would the daemon start from \
             this file\" and exits; `{name}` changes host network state, so it is held to the \
             daemon's full validation — the authentication posture included — rather than \
             being exempt from it as the other operator tools are. The two ask for the same \
             validation here and still do not combine: the flag answers its question and then \
             discards `{name}` without running it. Run one or the other."
        )
    })
}

/// Whether this subcommand qualifies for the operator-tool exemption.
///
/// An **allow-list**, matched exhaustively over [`Command`] with no wildcard
/// arm. The exemption is from a *security* check, so a subcommand added later
/// must not inherit it by default: this does not compile until whoever adds
/// one classifies it. It was a negated `matches!` naming the single exception,
/// which is the opposite polarity and is not checked by anything.
///
/// The rule to classify by: **a subcommand is exempt unless it changes host
/// network state.** The exemption is justified on the ground that these
/// subcommands "construct no session and bind nothing", so a check about
/// serving is judging something they do not do. `pool scan` writes the pool
/// index, which is a file on this host and not a tunnel, so that ground still
/// holds for it. `vpn check --bring-up` raises a real WireGuard tunnel, so it
/// does not: a configuration the daemon refuses to start from should not be
/// usable to mutate the host, and `--bring-up` takes the daemon's full check.
/// Plain `vpn check` is observe-only and keeps the exemption — it is exactly
/// the pre-flight an operator runs against the config they are trying to fix.
fn is_exempt_operator_tool(command: &Command) -> bool {
    match command {
        // Reads the torrent library and writes the pool index: files under
        // paths this config already names, and no network state.
        Command::Pool { cmd } => match cmd {
            PoolCmd::Scan | PoolCmd::Status | PoolCmd::Check | PoolCmd::Orphans { .. } => true,
        },
        // Derive a hash, mint a token, print it. Neither reads nor writes
        // anything outside this process.
        Command::HashPassword | Command::NewToken { .. } | Command::Openapi { .. } => true,
        // Changes host network state, and is exempt anyway: the rule exists
        // so a config the daemon refuses cannot be used to *raise* anything,
        // and this only removes what the daemon itself recorded raising or
        // installed. It runs as the unit's `ExecStopPost=`, and a config edited
        // into a refused one while the daemon ran must not leave a dead
        // daemon's kill switch and tunnels standing. `load_config` goes
        // further for it and skips every validation, not only the posture.
        Command::NetCleanup => true,
        Command::Vpn { cmd } => match cmd {
            // The one arm that changes host network state. Everything else
            // `vpn check` does is reading interfaces, `wg` state and sysctls.
            cli::VpnCmd::Check { bring_up, .. } => !*bring_up,
        },
    }
}

/// `EX_CONFIG` (sysexits.h): the configuration is wrong, and starting again
/// will not change that.
const EX_CONFIG: i32 = 78;

/// Exit [`EX_CONFIG`] for a configuration the daemon refuses.
///
/// Exiting 1 put a refusal in the same class as a crash, and
/// `Restart=on-failure` restarted it every `RestartSec` forever, burying the
/// one line that said what to fix under the restarts. The unit sets
/// `RestartPreventExitStatus=78`, so a refused config stops the unit and
/// leaves the reason as the last thing in the journal.
///
/// The reason is a JSON line on stdout, in the shape every later log line
/// takes ([`tracing_init::early_error`]): it is written before the subscriber
/// exists, and a log pipeline that parses JSON dropped or mangled the plain
/// `error: …` line that used to go to stderr, which was the one line that
/// explained a crash loop.
fn refuse_config(e: &anyhow::Error) -> ! {
    tracing_init::early_error(EarlyErrorKind::ConfigRefused, &format!("{e:#}"));
    std::process::exit(EX_CONFIG);
}

/// Exit 2, clap's status for a usage error, for an invocation the daemon
/// cannot run as given: nothing about the configuration is wrong. Written as
/// [`refuse_config`] writes its reason.
fn refuse_usage(msg: &str) -> ! {
    tracing_init::early_error(EarlyErrorKind::Usage, msg);
    std::process::exit(2);
}

/// The variable a `fault-injection` build needs set to `1` before the daemon
/// or `--check-config` will run.
const FAULT_INJECTION_ENV: &str = "TORRENTD_FAULT_INJECTION";

/// Refuse to run a `fault-injection` build that nobody asked to run.
///
/// That build wraps every session in `FaultEngine` and mounts
/// `POST /v1/faults`, through which a write-scope token can panic a task,
/// stall the alert loop, or report a kill switch gone. It exists for the
/// alert drill (deploy/drill), which sets [`FAULT_INJECTION_ENV`]; a binary
/// from that build that reached a real host does not, and stops here with
/// `EX_CONFIG` before it reads a config or raises anything. `built` is
/// `cfg!(feature = "fault-injection")`, a parameter so a default build's
/// tests reach both answers; `env` is the variable's value. Only `1` opts in.
fn fault_injection_refusal(built: bool, env: Option<&std::ffi::OsStr>) -> Option<anyhow::Error> {
    if !built || env.is_some_and(|v| v == "1") {
        return None;
    }
    Some(anyhow::anyhow!(
        "this torrentd is a fault-injection build (cargo feature `fault-injection`): it \
         mounts POST /v1/faults, which injects panics, alert-loop stalls and fake alerts \
         into the daemon, and exists only for the alert drill (deploy/drill). Deploy a \
         build without that feature; to run this one anyway, set {FAULT_INJECTION_ENV}=1",
    ))
}

/// Load the config with the validation this invocation actually needs.
///
/// The daemon and `--check-config` get the full check, authentication posture
/// included: one is about to serve, and the other exists to answer "would it".
/// An operator subcommand gets everything but the posture — it constructs no
/// session and binds nothing, and holding it to a check about serving is what
/// made `hash-password` unreachable from the very configs the refusal sends an
/// operator to it to fix. `vpn check --bring-up` is excluded from that, per
/// [`is_exempt_operator_tool`]. `net-cleanup` gets no validation at all: it
/// reads only the state directory, and must run from any config that parses.
fn load_config(cli: &Cli) -> anyhow::Result<config::Config> {
    let Some(path) = cli.config.as_deref() else {
        anyhow::bail!("--config <PATH> is required");
    };
    let is_operator_tool =
        cli.command.as_ref().is_some_and(is_exempt_operator_tool) && !cli.check_config;
    let is_net_cleanup = matches!(cli.command, Some(Command::NetCleanup)) && !cli.check_config;
    let loaded = if is_net_cleanup {
        config::Config::load_for_net_cleanup(path)
    } else if is_operator_tool {
        config::Config::load_for_operator_tool(path)
    } else {
        config::Config::load(path)
    };
    loaded.with_context(|| format!("failed to load config from {}", path.display()))
}

/// `torrentd openapi`: print or write the API's OpenAPI document.
fn openapi_cmd(out: Option<&std::path::Path>) -> anyhow::Result<()> {
    let json = http::document_json()?;
    match out {
        Some(path) => std::fs::write(path, json)
            .with_context(|| format!("write the OpenAPI document to {}", path.display())),
        None => {
            use std::io::Write as _;
            std::io::stdout()
                .write_all(json.as_bytes())
                .context("write the OpenAPI document to stdout")
        }
    }
}

/// What `--check-config` establishes beyond the file parsing and validating.
///
/// The daemon runs it too, before it starts anything, and exits 78 for what it
/// refuses, so the unit's `RestartPreventExitStatus=78` leaves a refused
/// config stopped rather than under `Restart=on-failure`. Split out of `main`
/// so the wiring is reachable from a test: `main` parses the CLI and has no
/// other seam.
///
/// The one boot refusal deliberately *not* here is the registry cross-check,
/// which reads the assignment registry from the state directory. A config
/// check that touched disk state would fail on a host where that directory is
/// not yet provisioned, which is the pre-flight case this flag exists for. The
/// flag's own help text says so.
///
/// What is left here are probes of the host rather than of the file. `Config::check_boot_rules` moved
/// into `Config::validate`, above the authentication posture, where "shape
/// before policy" puts every refusal that is a pure function of the config
/// file; these are not, and `Config::validate` is also what the SIGHUP pump
/// and every operator subcommand run. Probing `nft` there refuses a reload,
/// and refuses `hash-password`, on a machine without nftables — demonstrated —
/// which is the check-about-serving-in-front-of-a-tool-that-serves-nothing
/// shape this crate has already repaired twice.
///
/// The kill switch's uid refusal is a probe of the host too: whether the
/// daemon runs as root is not in the file. Made here, it refuses before any
/// tunnel is raised; left to `killswitch::enable`, it came after every
/// profile's tunnel and session were up, as a boot failure the unit restarts.
///
/// So is `CAP_NET_ADMIN`: a vpn profile or the kill switch without it is
/// refused here, with both ways to grant it, rather than failing every
/// tunnel's `ip link add` into a restart loop that names nothing.
fn check_config(cfg: &config::Config) -> anyhow::Result<()> {
    check_config_as(
        cfg,
        vpn::killswitch::current_uid,
        vpn::killswitch::nft_available,
        vpn::caps::CapSets::current,
    )
}

/// [`check_config`], with the effective uid, the `nft` probe and the
/// capability sets handed in, so a test can be root, judge a host with or
/// without nftables, or hold `CAP_NET_ADMIN` or not.
fn check_config_as(
    cfg: &config::Config,
    uid: impl FnOnce() -> std::io::Result<u32>,
    nft_available: impl FnOnce() -> bool,
    cap_sets: impl FnOnce() -> Option<vpn::caps::CapSets>,
) -> anyhow::Result<()> {
    // Not in `Config::validate`: a reload loads the file through it, and a
    // `log_filter` that does not parse there is a failed `log_filter` stage
    // that keeps the log filter in place, not a file that failed to load.
    if let Some(f) = &cfg.log_filter {
        tracing_init::check_log_filter(f)?;
    }
    if cfg.network_kill_switch {
        let uid = uid().context("read this process's uid for the kill switch")?;
        if let Some(refusal) = startup::kill_switch_uid_refusal(uid) {
            return Err(refusal);
        }
    }
    // The kill switch shells out to `nft`; fail the pre-flight check now
    // rather than aborting startup later.
    if cfg.network_kill_switch && !nft_available() {
        anyhow::bail!("network_kill_switch = true but the `nft` binary is not available");
    }
    // An OpenVPN profile's file is executable configuration: one naming a
    // hook, a plugin or a management interface is refused here, before any
    // tunnel is raised, as `bring_up` would refuse it. A file this process
    // cannot read is left to that profile's bring-up (`config_refusal`).
    for p in &cfg.profile {
        let Some(tunnel) = p.vpn_tunnel() else {
            continue;
        };
        if tunnel.r#type != torrentd_engine::VpnType::Openvpn {
            continue;
        }
        if let Ok(Some(refusal)) = vpn::openvpn_config_refusal(&tunnel.config_path) {
            anyhow::bail!("[[profile]] id = \"{}\": {refusal}", p.id.as_str());
        }
    }
    // Sets that cannot be read refuse nothing: the boot's preflight reports
    // them as unknown, and a tool that lacks the capability still fails on
    // its own.
    let needs = vpn::preflight::Needs::of(&cfg.profile, cfg.network_kill_switch);
    if needs.net_admin && cap_sets().is_some_and(|s| !s.permits(vpn::caps::CAP_NET_ADMIN)) {
        return Err(
            anyhow::Error::msg(vpn::preflight::net_admin_missing()).context(NetAdminRefusal)
        );
    }
    Ok(())
}

/// Marks [`check_config`]'s refusal for want of `CAP_NET_ADMIN`, so
/// `--check-config` can say whose capability it judged.
#[derive(Debug)]
struct NetAdminRefusal;

impl std::fmt::Display for NetAdminRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("refused for want of CAP_NET_ADMIN")
    }
}

/// `--check-config`'s reading of a [`check_config`] failure. The uid the
/// kill switch judges is the invoking process's, not the unit's `User=`:
/// under `sudo torrentd --check-config` that is root even where the daemon
/// runs as `torrentd`. So the flag's uid refusal says so, and names the
/// `systemd-run` invocation that judges the daemon's own account with the
/// unit's `CAP_NET_ADMIN`, which the kill switch also needs. The daemon's pre-flight
/// does not add this: there the uid judged *is* the daemon's, and the remedy
/// is to stop running it as root, which the refusal itself already says.
///
/// `CAP_NET_ADMIN` is judged for the invoking process the same way, and
/// `sudo -u` does not carry the unit's `AmbientCapabilities=`, so that
/// refusal names the invocation that does.
fn explain_invoking_uid(e: anyhow::Error) -> anyhow::Error {
    if e.downcast_ref::<NetAdminRefusal>().is_some() {
        return e.context(
            "CAP_NET_ADMIN is judged for this process, not for the daemon: `sudo -u torrentd` \
             does not carry the unit's AmbientCapabilities=. To pre-flight the daemon as the \
             unit runs it: `sudo systemd-run --pipe --wait -p User=torrentd \
             -p AmbientCapabilities=CAP_NET_ADMIN -p CapabilityBoundingSet=CAP_NET_ADMIN \
             /usr/bin/torrentd --config <path> --check-config`",
        );
    }
    let uid_refusal = e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(vpn::killswitch::is_uid_refusal)
    });
    if !uid_refusal {
        return e;
    }
    // Only the kill switch reads the uid, and the kill switch needs
    // CAP_NET_ADMIN, which `sudo -u torrentd` would not carry: so the remedy is
    // the invocation that gives the unit's account the unit's grant.
    e.context(
        "this process runs as uid 0, and the uid judged is the invoking process's, \
         not the unit's User=; to pre-flight the daemon as the unit runs it: \
         `sudo systemd-run --pipe --wait -p User=torrentd \
         -p AmbientCapabilities=CAP_NET_ADMIN -p CapabilityBoundingSet=CAP_NET_ADMIN \
         /usr/bin/torrentd --config <path> --check-config`",
    )
}

/// Log what [`vpn::caps::prepare_children`] did, once the logger is up.
fn log_prepared(prepared: Option<&vpn::caps::Prepared>) {
    match prepared {
        None => {}
        Some(p @ vpn::caps::Prepared::Failed(_)) => warn!(capabilities = %p, "capabilities"),
        Some(p) => info!(capabilities = %p, "capabilities"),
    }
}

fn main() -> anyhow::Result<()> {
    // First, so a panic on any thread from here on is one JSON line and a
    // count in `torrentd_panics_total`, not plain text on stderr alone.
    panic_hook::install();
    // Fixes `torrentd_process_start_time_seconds` here, not when the first
    // metrics sink is built after the config is read.
    metrics_sink::process_start_time();
    let cli = Cli::parse();

    // Exit 2, the usage-error status, rather than 1: nothing about the
    // configuration is wrong, the invocation is. `--check-config` is the
    // daemon's pre-flight and runs no subcommand, so this is written as the
    // daemon writes its refusals.
    if let Some(msg) = check_config_with_subcommand(&cli) {
        refuse_usage(&msg);
    }

    // The one subcommand that reads no configuration: it describes the API
    // this binary serves, which no config file changes. `--check-config
    // openapi` was refused just above, like every subcommand beside it.
    if let Some(Command::Openapi { out }) = &cli.command {
        return openapi_cmd(out.as_deref());
    }

    let Some(config_path) = cli.config.clone() else {
        // A usage error, like the one above. An operator subcommand keeps its
        // human stderr; only the daemon's line is JSON.
        const MSG: &str = "--config <PATH> is required";
        if cli.command.is_none() {
            refuse_usage(MSG);
        }
        eprintln!("error: {MSG}");
        std::process::exit(2);
    };
    // The daemon and its pre-flight, before the config is read: a
    // fault-injection build refuses both unless the drill opted in.
    if cli.command.is_none() {
        let env = std::env::var_os(FAULT_INJECTION_ENV);
        if let Some(e) = fault_injection_refusal(cfg!(feature = "fault-injection"), env.as_deref())
        {
            refuse_config(&e);
        }
    }
    // 78 is for the daemon and its pre-flight, the two a unit's
    // `RestartPreventExitStatus=78` can see. An operator subcommand keeps
    // exiting 1 for a config it cannot load: its exit statuses are its own
    // contract (`vpn check` documents 0/1/2), and nothing restarts it.
    let cfg = match load_config(&cli) {
        Ok(cfg) => cfg,
        Err(e) if cli.command.is_some() => return Err(e),
        Err(e) => refuse_config(&e),
    };

    // Before any thread starts, for everything that runs `ip`, `wg`, `nft` or
    // `openvpn`: a capability set is per thread, and only threads created
    // after this carry what it sets. See `vpn::caps`.
    let runs_vpn_tools = !matches!(
        cli.command,
        Some(Command::Pool { .. } | Command::HashPassword | Command::NewToken { .. })
    );
    let prepared = runs_vpn_tools.then(vpn::caps::prepare_children);

    if cli.check_config {
        if let Err(e) = check_config(&cfg).map_err(explain_invoking_uid) {
            refuse_config(&e);
        }
        // What the boot checks before any profile comes up, judged the same
        // way and refused where the boot refuses: a kill switch `nft` cannot
        // install fails the boot, while a profile the host cannot carry fails
        // alone and the daemon starts without it, so it is reported only.
        let needs = vpn::preflight::Needs::of(&cfg.profile, cfg.network_kill_switch);
        let outcomes = vpn::preflight::run(&needs, &vpn::preflight::Host);
        for o in &outcomes {
            eprintln!("{o}");
        }
        if let Some(nft) = vpn::preflight::missing(&outcomes, vpn::preflight::Requirement::Nft) {
            refuse_config(&anyhow::anyhow!("{nft}"));
        }
        eprintln!("config OK");
        return Ok(());
    }

    // Subcommands are operator tools, not the daemon: they run to completion
    // on this thread and never construct a session.
    if let Some(command) = cli.command {
        // A subcommand's failure to install it is its own human error, exit 1.
        // Operator tools export no spans; their lines still carry ids. A
        // `log_filter` that does not parse is the daemon's refusal to make,
        // not a reason to refuse `hash-password` or `net-cleanup`: a tool
        // runs at `log_level` without it.
        let log_filter = cfg
            .log_filter
            .as_deref()
            .filter(|f| tracing_init::check_log_filter(f).is_ok());
        // Its stdout is its result, which a script reads (`vpn check --json`,
        // `new-token`, `hash-password`), so its log lines go to stderr.
        tracing_init::init(
            cfg.log_level,
            log_filter,
            &telemetry::Telemetry::ids_only(),
            std::io::stderr,
        )?;
        log_prepared(prepared.as_ref());
        return match command {
            Command::Pool { cmd } => match cmd {
                PoolCmd::Scan => pool_cmd::scan(&cfg),
                PoolCmd::Status => pool_cmd::status(&cfg),
                PoolCmd::Check => pool_cmd::check(&cfg),
                PoolCmd::Orphans { limit } => pool_cmd::orphans(&cfg, limit),
            },
            Command::Vpn { cmd } => match cmd {
                // The only subcommand with more than two outcomes: it exits 2
                // when nothing failed but something could not be checked, so
                // it hands back a status rather than a `Result<()>` whose
                // `Err` could only ever mean 1.
                cli::VpnCmd::Check {
                    profile,
                    json,
                    bring_up,
                    egress,
                    as_uid,
                } => {
                    let code =
                        vpn_cmd::check(&cfg, profile.as_deref(), json, bring_up, egress, as_uid)?;
                    std::process::exit(code);
                }
            },
            Command::HashPassword => hash_password_cmd(),
            Command::NewToken { name, scopes } => new_token_cmd(&name, &scopes),
            Command::NetCleanup => net_cmd::cleanup(&cfg),
            Command::Openapi { .. } => unreachable!("`openapi` returns before the config loads"),
        };
    }

    // The daemon makes the host probe `--check-config` makes, and refuses it
    // the same way. The unit runs no `ExecStartPre`, because systemd's
    // `RestartPreventExitStatus=78` reads only the main process's status: a
    // refusal has to come from here for the unit to stay stopped.
    if let Err(e) = check_config(&cfg) {
        refuse_config(&e);
    }

    // Before the subscriber: a gRPC span exporter spawns its channel's task
    // on the runtime it is built in. So a runtime that cannot be built (a
    // pod's thread or memory limit hit at once) is said the way a failed
    // subscriber is below, as JSON and 70, not as a bare error and 1.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("torrentd-tokio")
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing_init::early_error(
                EarlyErrorKind::RuntimeBuildFailed,
                &format!("build tokio runtime: {e}"),
            );
            std::process::exit(70);
        }
    };

    // A daemon whose subscriber did not install would run with every log
    // line lost, so it stops here, 70 (EX_SOFTWARE) as for any other startup
    // failure, saying why in the shape the lost lines would have had.
    let installed = {
        let _entered = runtime.enter();
        telemetry::Telemetry::new(cfg.telemetry.as_ref()).and_then(|t| {
            Ok((
                tracing_init::init(
                    cfg.log_level,
                    cfg.log_filter.as_deref(),
                    &t,
                    std::io::stdout,
                )?,
                t,
            ))
        })
    };
    let (log_handle, telemetry) = match installed {
        Ok(installed) => installed,
        Err(e) => {
            tracing_init::early_error(EarlyErrorKind::TracingInitFailed, &format!("{e:#}"));
            std::process::exit(70);
        }
    };
    log_prepared(prepared.as_ref());
    if telemetry.is_exporting() {
        info!(target: "torrentd::telemetry", "exporting spans over OTLP");
    }
    // The last step of the shutdown drain, and of a failed boot: export the
    // spans still queued, bounded, from a blocking thread, since the gRPC
    // exporter sends on this runtime's workers.
    let telemetry = std::sync::Arc::new(telemetry);
    let flush_spans = move || {
        let telemetry = telemetry.clone();
        async move {
            let flushed = crate::startup::tasks::spawn_blocking(move || {
                telemetry.shutdown(crate::telemetry::SHUTDOWN_FLUSH);
            })
            .await;
            if let Err(e) = flushed {
                warn!(
                    error.kind = "span_flush_failed",
                    error.cause = %e,
                    "spans still queued at shutdown were not all exported",
                );
            }
        }
    };

    runtime.block_on(async move {
        match startup::boot(cfg, config_path, log_handle).await {
            Ok(handle) => {
                let exit_code = handle.run_until_signal().await;
                flush_spans().await;
                std::process::exit(exit_code);
            }
            Err(e) => {
                // `{:#}` rather than `{}`. `{}` Displays the outermost context
                // alone, so a chain like `load assignment registry: <the
                // registry's own message naming the file, the id and the
                // remedy>` reached the operator as four words with nothing
                // actionable in them — under `Restart=on-failure`, where the
                // log line is the only thing they get. Every `.context(...)`
                // on the way up is written to be read; this is what prints it.
                error!(error.cause = %format_args!("{e:#}"), "startup failed");
                flush_spans().await;
                if startup::is_config_refusal(&e) {
                    std::process::exit(EX_CONFIG);
                }
                std::process::exit(70); // EX_SOFTWARE
            }
        }
    });

    // unreachable
    info!("torrentd: clean exit");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fault_injection_build_refuses_to_start_unless_the_variable_is_1() {
        use std::ffi::OsStr;
        // A build without the feature never consults the variable.
        assert!(fault_injection_refusal(false, None).is_none());
        assert!(fault_injection_refusal(false, Some(OsStr::new("0"))).is_none());
        // One with it refuses unset, and every value but `1`.
        for env in [
            None,
            Some(""),
            Some("0"),
            Some("true"),
            Some("yes"),
            Some(" 1"),
        ] {
            let e = fault_injection_refusal(true, env.map(OsStr::new))
                .unwrap_or_else(|| panic!("{env:?} let a fault-injection build start"));
            let msg = format!("{e:#}");
            assert!(msg.contains("fault-injection build"), "{msg}");
            assert!(msg.contains("TORRENTD_FAULT_INJECTION=1"), "{msg}");
        }
        assert!(fault_injection_refusal(true, Some(OsStr::new("1"))).is_none());
    }

    /// A file of the alert drill's, `deploy/drill/<file>`.
    fn drill(file: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/drill")
            .join(file);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// The daemon refuses state in a container's writable layer with exit 78,
    /// and `--check-config` does not look, so the drill's config must keep
    /// every state directory on the volume compose.yaml mounts, and must not
    /// reach for the escape hatch a real deployment should not need.
    #[test]
    fn the_alert_drill_keeps_its_state_on_the_state_volume() {
        let run = drill("run.sh");
        let (_, rest) = run
            .split_once("cat >\"$DRILL_DIR/torrentd.toml\" <<EOF\n")
            .expect("run.sh writes torrentd.toml from a heredoc");
        let (body, _) = rest.split_once("\nEOF\n").expect("the heredoc ends");
        let cfg = cfg_from(body);
        assert!(!cfg.allow_unsupported_state_fs);

        let compose = drill("compose.yaml");
        let volume = compose
            .lines()
            .find_map(|l| l.trim().strip_prefix("- state:"))
            .expect("compose.yaml mounts the state volume");
        // The list the boot check itself asks about.
        for dir in startup::fs_check::state_dirs(&cfg) {
            assert!(
                dir.starts_with(volume),
                "{} is not on the volume at {volume}",
                dir.display(),
            );
        }
    }

    /// A container engine for run.sh whose torrentd has exited 78 and whose
    /// `compose up` waits on it, as podman-compose's does. The exit shows only
    /// once `up` has a child, so the test always sees `up` cut short.
    const ENGINE_WITH_AN_EXITED_DAEMON: &str = r#"#!/usr/bin/env bash
stub=$(dirname "$0")
echo "$*" >>"$stub/calls"
case "$*" in
  "compose "*" up -d")
    sleep 60 &
    echo $! >"$stub/up-child.pid"
    wait
    ;;
  *hash-password) echo a-hash ;;
  *new-token*) echo a-token; echo 'sha256 = "a-sha"' >&2 ;;
  "ps "*status=exited*service=torrentd*)
    if [ -s "$stub/up-child.pid" ]; then echo a-container; fi
    ;;
  "logs "*a-container) echo "the daemon's last words" ;;
  "inspect "*a-container) echo 78 ;;
esac
"#;

    /// Whether `pid` still runs: not gone, and not a zombie nobody reaped.
    fn runs(pid: &str) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|s| !s.rsplit(") ").next().unwrap_or("").starts_with('Z'))
    }

    #[test]
    fn the_alert_drill_fails_once_its_daemon_has_exited_and_ends_compose_up() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let (bin, drill_dir) = (dir.path().join("bin"), dir.path().join("drill"));
        std::fs::create_dir(&bin).unwrap();
        std::fs::create_dir(&drill_dir).unwrap();
        let engine = bin.join("podman");
        std::fs::write(&engine, ENGINE_WITH_AN_EXITED_DAEMON).unwrap();
        std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o755)).unwrap();

        // To a file: `up` would hold a pipe open if it were left running.
        let out = dir.path().join("out");
        let log = std::fs::File::create(&out).unwrap();
        let mut run = std::process::Command::new("bash")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deploy/drill/run.sh"
            ))
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .env("TORRENTD_IMAGE", "a-image")
            .env("DRILL_DIR", &drill_dir)
            .env_remove("KEEP")
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("run.sh starts");
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = run.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() > deadline {
                run.kill().unwrap();
                run.wait().unwrap();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let out = std::fs::read_to_string(&out).unwrap();
        let status = status.unwrap_or_else(|| panic!("run.sh waits on `compose up`: {out}"));
        assert_eq!(status.code(), Some(1), "{out}");
        assert!(out.contains("the daemon's last words"), "{out}");
        assert!(out.contains("torrentd exited 78"), "{out}");

        let up_child = std::fs::read_to_string(bin.join("up-child.pid")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while runs(up_child.trim()) {
            assert!(Instant::now() < deadline, "`compose up` outlived run.sh");
            std::thread::sleep(Duration::from_millis(20));
        }
        let calls = std::fs::read_to_string(bin.join("calls")).unwrap();
        let last = calls.lines().last().unwrap();
        assert!(
            last.ends_with(" down -v"),
            "the stack is left up after: {last}"
        );
    }

    #[test]
    fn the_alert_drill_opts_its_fault_injection_build_in() {
        // The drill's daemon is the one fault-injection build meant to run;
        // without the variable it would exit 78 and the drill would fail on
        // a dead API rather than on a missing alert. run.sh's `--check-config`
        // of the generated config runs the same build outside compose.
        assert!(
            drill("compose.yaml").contains(&format!("{FAULT_INJECTION_ENV}: \"1\"")),
            "deploy/drill/compose.yaml must set {FAULT_INJECTION_ENV}: \"1\" on torrentd",
        );
        assert!(
            drill("run.sh").contains(&format!("-e {FAULT_INJECTION_ENV}=1")),
            "deploy/drill/run.sh's config check must pass -e {FAULT_INJECTION_ENV}=1",
        );
    }

    /// The config an existing non-loopback deployment is holding on upgrade:
    /// no `[auth]`, no opt-out, and a bind it cannot move — a container
    /// publishes `127.0.0.1:8080:8080` to a daemon bound `0.0.0.0` inside the
    /// namespace, so a loopback bind there is a dead port.
    fn non_loopback_without_auth(dir: &std::path::Path) -> std::path::PathBuf {
        let p = dir.join("torrentd.toml");
        std::fs::write(
            &p,
            "default_save_path = \"/data/torrents\"\n\
             resume_dir = \"/var/lib/torrentd/resume\"\n\
             torrent_dir = \"/var/lib/torrentd/torrents\"\n\
             http_listen = \"0.0.0.0:8080\"\n\
             \n\
             [[profile]]\n\
             id = \"public\"\n\
             network = \"host\"\n\
             listen_interfaces = \"0.0.0.0:6881\"\n",
        )
        .unwrap();
        p
    }

    #[test]
    fn hash_password_runs_from_the_config_the_refusal_sends_you_to_fix() {
        // The property: the way out of the refusal has to be reachable from
        // the configuration being refused. `hash-password` constructs no
        // session and binds nothing, so the posture check must not stand in
        // front of it — otherwise the only documented migration has no first
        // step for any deployment whose bind is not loopback.
        let dir = tempfile::tempdir().unwrap();
        let p = non_loopback_without_auth(dir.path());

        for argv in [
            vec!["torrentd", "--config", p.to_str().unwrap(), "hash-password"],
            vec![
                "torrentd",
                "--config",
                p.to_str().unwrap(),
                "new-token",
                "--name",
                "ci",
            ],
        ] {
            let cli = Cli::parse_from(argv.clone());
            assert!(
                load_config(&cli).is_ok(),
                "{argv:?} must load: it serves nothing",
            );
        }
    }

    #[test]
    fn net_cleanup_runs_from_a_config_the_daemon_refuses() {
        // The property: the unit's `ExecStopPost=` cleanup removes a dead
        // daemon's kill switch and tunnels even where the config was edited
        // into one the daemon would refuse while it ran. It raises nothing,
        // so the posture check does not stand in front of it.
        let dir = tempfile::tempdir().unwrap();
        let p = non_loopback_without_auth(dir.path());
        let cli = Cli::parse_from(["torrentd", "--config", p.to_str().unwrap(), "net-cleanup"]);
        assert!(load_config(&cli).is_ok());

        // Not only the posture: a config any validation refuses still loads,
        // and still names the daemon's state directory. A hash-password run
        // against the same file is refused, so the file is one validation
        // rejects.
        let p = dir.path().join("refused.toml");
        std::fs::write(
            &p,
            "default_save_path = \"/data/torrents\"\n\
             resume_dir = \"/srv/torrentd/resume\"\n\
             torrent_dir = \"/srv/torrentd/torrents\"\n\
             allow_unauthenticated = true\n\
             shutdown_drain_secs = 0\n\
             \n\
             [[profile]]\n\
             id = \"public\"\n\
             network = \"host\"\n\
             listen_interfaces = \"0.0.0.0:6881\"\n",
        )
        .unwrap();
        let path = p.to_str().unwrap();
        let cli = Cli::parse_from(["torrentd", "--config", path, "hash-password"]);
        let msg = format!(
            "{:#}",
            load_config(&cli).expect_err("validation refuses it")
        );
        assert!(msg.contains("shutdown_drain_secs"), "got: {msg}");
        let cli = Cli::parse_from(["torrentd", "--config", path, "net-cleanup"]);
        let cfg = load_config(&cli).expect("net-cleanup validates nothing");
        assert_eq!(cfg.state_dir(), std::path::Path::new("/srv/torrentd"));

        let cli = Cli::parse_from(["torrentd", "-c", "x", "--check-config", "net-cleanup"]);
        let msg = check_config_with_subcommand(&cli).expect("two validations in one invocation");
        assert!(msg.contains("net-cleanup"), "got: {msg}");
    }

    #[test]
    fn bringing_a_tunnel_up_is_not_exempt_but_checking_one_is() {
        // The property: the operator-tool exemption is justified on
        // "they construct no session and bind nothing". `vpn check
        // --bring-up` raises a real WireGuard tunnel on the host, so it is
        // held to the daemon's full check — a configuration the daemon
        // refuses to start from must not be usable to mutate the host.
        //
        // Plain `vpn check` keeps the exemption, because the pre-flight has
        // to work on exactly the config an operator is trying to fix. Both
        // arms are pinned: dropping either one is the whole of this change.
        let dir = tempfile::tempdir().unwrap();
        let p = non_loopback_without_auth(dir.path());
        let path = p.to_str().unwrap();

        let cli = Cli::parse_from(["torrentd", "--config", path, "vpn", "check", "--bring-up"]);
        let msg = format!(
            "{:#}",
            load_config(&cli).expect_err("--bring-up mutates the host and is not exempt"),
        );
        assert!(
            msg.contains("allow_unauthenticated"),
            "the refusal must be the posture one; got: {msg}",
        );

        let cli = Cli::parse_from(["torrentd", "--config", path, "vpn", "check"]);
        assert!(
            load_config(&cli).is_ok(),
            "observe-only `vpn check` keeps the exemption",
        );
    }

    #[test]
    fn check_config_beside_a_subcommand_is_refused_naming_both() {
        // The property: an invocation that asks for two incompatible
        // validations is refused rather than silently resolved in favour of
        // one. `load_config` keys the operator-tool exemption on
        // `cli.command.is_some() && !cli.check_config`, so the flag won and
        // the subcommand was dropped: `--check-config hash-password`
        // validated as the daemon, printed `config OK`, exited 0 and never
        // hashed anything. A flag that swallows the subcommand beside it is
        // worse than either behaviour it was choosing between.
        //
        // The message must name both, because the operator has to know which
        // half to drop.
        for (argv, sub) in [
            (
                vec!["torrentd", "-c", "x", "--check-config", "hash-password"],
                "hash-password",
            ),
            (
                vec![
                    "torrentd",
                    "-c",
                    "x",
                    "--check-config",
                    "new-token",
                    "--name",
                    "ci",
                ],
                "new-token",
            ),
            (
                vec!["torrentd", "-c", "x", "--check-config", "pool", "status"],
                "pool status",
            ),
            (
                vec!["torrentd", "-c", "x", "--check-config", "vpn", "check"],
                "vpn check",
            ),
            // No config: `main` relies on this refusal, not a second check of
            // its own, before `openapi` returns without loading one.
            (vec!["torrentd", "--check-config", "openapi"], "openapi"),
        ] {
            let cli = Cli::parse_from(argv.clone());
            let msg = check_config_with_subcommand(&cli)
                .unwrap_or_else(|| panic!("{argv:?} must be refused"));
            assert!(
                msg.contains("--check-config") && msg.contains(sub),
                "the refusal must name both halves; got: {msg}",
            );
        }

        // Neither alone is affected: the daemon, the bare pre-flight, and an
        // operator subcommand on its own all still run.
        for argv in [
            vec!["torrentd", "-c", "x"],
            vec!["torrentd", "-c", "x", "--check-config"],
            vec!["torrentd", "-c", "x", "hash-password"],
            vec!["torrentd", "-c", "x", "vpn", "check", "--bring-up"],
        ] {
            let cli = Cli::parse_from(argv.clone());
            assert!(
                check_config_with_subcommand(&cli).is_none(),
                "{argv:?} asks for one validation and must not be refused",
            );
        }
    }

    #[test]
    fn the_daemon_and_check_config_still_get_the_posture_check() {
        // The exemption is for subcommands only. Widening it to the daemon
        // would remove the refusal this whole change exists to make, and
        // widening it to `--check-config` would make the pre-flight answer a
        // different question from the startup it is a pre-flight for.
        let dir = tempfile::tempdir().unwrap();
        let p = non_loopback_without_auth(dir.path());

        for argv in [
            vec!["torrentd", "--config", p.to_str().unwrap()],
            vec![
                "torrentd",
                "--config",
                p.to_str().unwrap(),
                "--check-config",
            ],
        ] {
            let cli = Cli::parse_from(argv.clone());
            let msg = format!("{:#}", load_config(&cli).unwrap_err());
            assert!(
                msg.contains("allow_unauthenticated"),
                "{argv:?} must be refused; got: {msg}",
            );
        }
    }

    const TOP: &str = r#"
default_save_path = "/data/torrents"
resume_dir = "/var/lib/torrentd/resume"
torrent_dir = "/var/lib/torrentd/torrents"
http_listen = "127.0.0.1:8080"
"#;

    fn cfg_from(body: &str) -> config::Config {
        toml::from_str(body).expect("test config parses")
    }

    #[test]
    fn check_config_reproduces_the_kill_switch_boot_refusal() {
        // `--check-config` is the operator's pre-flight. `boot` refuses this
        // configuration, and the pre-flight used to green-light it — so the
        // failure surfaced only when the daemon started.
        //
        // The refusal now lives in `Config::validate`, above the posture
        // check, because it is a pure function of the file; `--check-config`
        // reaches it through `Config::load` like every other shape check.
        // What is pinned here is that the pre-flight still makes it.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("torrentd.toml");
        std::fs::write(
            &p,
            format!(
                "{TOP}network_kill_switch = true\n\n[[profile]]\nid = \"public\"\n\
                 network = \"host\"\nlisten_interfaces = \"0.0.0.0:6881\"\n"
            ),
        )
        .unwrap();
        let msg = format!("{:#}", config::Config::load(&p).unwrap_err());
        assert!(
            msg.contains("network_kill_switch") && msg.contains("vpn"),
            "got: {msg}",
        );
    }

    /// A kill switch over a WireGuard profile, loaded the way the daemon and
    /// `--check-config` load it.
    fn kill_switch_over_wireguard(dir: &std::path::Path) -> config::Config {
        let p = dir.join("torrentd.toml");
        std::fs::write(
            &p,
            format!(
                "{TOP}allow_unauthenticated = true\nnetwork_kill_switch = true\n\n\
                 [[profile]]\nid = \"acct_a\"\n\
                 network = \"vpn\"\nvpn_type = \"wireguard\"\n\
                 vpn_config = \"/etc/wireguard/wg0.conf\"\nvpn_interface = \"wg0\"\n\
                 listen_port = 6891\nidentity = \"custom\"\npeer_fingerprint = \"-AA1000-\"\n\
                 user_agent = \"ua-a\"\nallowed_tracker_domains = [\"t.example\"]\n"
            ),
        )
        .unwrap();
        config::Config::load(&p).expect("the file is valid on any host")
    }

    /// The sets of a daemon holding `CAP_NET_ADMIN` from its file capability.
    fn permitted() -> Option<vpn::caps::CapSets> {
        Some(vpn::caps::CapSets {
            permitted: 1 << vpn::caps::CAP_NET_ADMIN,
            ..vpn::caps::CapSets::default()
        })
    }

    #[test]
    fn check_config_passes_a_vpn_kill_switch_config_as_non_root_with_nft() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = kill_switch_over_wireguard(dir.path());
        let mut probed = false;
        check_config_as(
            &cfg,
            || Ok(998),
            || {
                probed = true;
                true
            },
            permitted,
        )
        .expect("a non-root daemon on a host with nft passes");
        assert!(probed, "the kill switch asks whether nft is there");
    }

    /// A vpn profile, or the kill switch, without `CAP_NET_ADMIN` permitted
    /// is refused before anything is raised, with both ways to grant it; a
    /// host-only config is never asked about it, and sets that cannot be
    /// read refuse nothing. `--check-config` adds whose capability it judged.
    #[test]
    fn check_config_refuses_a_tunnel_without_cap_net_admin() {
        let dir = tempfile::tempdir().unwrap();
        let ks = kill_switch_over_wireguard(dir.path());
        let none = || Some(vpn::caps::CapSets::default());
        let e = check_config_as(&ks, || Ok(998), || true, none).expect_err("refused");
        let msg = format!("{e:#}");
        for needle in [
            // The marker's own words, which head the chain `--check-config`
            // and the daemon print.
            "refused for want of CAP_NET_ADMIN: ",
            "CAP_NET_ADMIN",
            "AmbientCapabilities=CAP_NET_ADMIN",
            "cap_net_admin+p",
            "securityContext",
            "allowPrivilegeEscalation: true",
        ] {
            assert!(msg.contains(needle), "{needle}: {msg}");
        }
        assert!(!msg.contains("systemd-run"), "the daemon's own: {msg}");
        let explained = format!("{:#}", explain_invoking_uid(e));
        assert!(explained.contains("systemd-run"), "{explained}");
        assert!(explained.contains("AmbientCapabilities=CAP_NET_ADMIN"));

        // A vpn profile alone needs it too.
        let mut tunnel = ks.clone();
        tunnel.network_kill_switch = false;
        check_config_as(&tunnel, || unreachable!(), || unreachable!(), none)
            .expect_err("a vpn profile without the capability is refused");
        check_config_as(&tunnel, || unreachable!(), || unreachable!(), || None)
            .expect("unreadable sets refuse nothing");

        let host = cfg_from(&format!(
            "{TOP}\n[[profile]]\nid = \"public\"\nnetwork = \"host\"\n\
             listen_interfaces = \"0.0.0.0:6881\"\n"
        ));
        check_config_as(
            &host,
            || unreachable!(),
            || unreachable!(),
            || unreachable!("a host-only config is not asked about capabilities"),
        )
        .unwrap();
    }

    #[test]
    fn check_config_refuses_when_nft_is_absent() {
        // Whether `nft` exists is a fact about the host, so it is the
        // pre-flight's to establish and not `Config::load`'s: the SIGHUP pump
        // and every operator subcommand load the config too, and probing the
        // host there refuses a reload, and `hash-password`, on a machine
        // without nftables. The helper's `Config::load` accepted the file;
        // only the probe refuses it.
        let dir = tempfile::tempdir().unwrap();
        let cfg = kill_switch_over_wireguard(dir.path());
        let msg = format!(
            "{:#}",
            check_config_as(&cfg, || Ok(998), || false, permitted).expect_err("no nft is refused")
        );
        assert!(
            msg.contains("network_kill_switch") && msg.contains("`nft`"),
            "got: {msg}",
        );
    }

    #[test]
    fn check_config_refuses_the_kill_switch_as_root_before_boot() {
        // As root the kill switch is refused whatever the host has, so the
        // pre-flight makes the refusal, ahead of the `nft` probe — and both
        // `--check-config` and the daemon exit 78 for it, before boot raises
        // a single tunnel only to be refused after all of them are up.
        let cfg = cfg_from(&format!(
            "{TOP}network_kill_switch = true\n\n[[profile]]\nid = \"public\"\n\
             network = \"host\"\nlisten_interfaces = \"0.0.0.0:6881\"\n"
        ));
        let e = check_config_as(
            &cfg,
            || Ok(0),
            || unreachable!("refused before the nft probe"),
            || unreachable!("refused before the capability is read"),
        )
        .expect_err("uid 0 is refused");
        assert!(startup::is_config_refusal(&e), "got: {e:#}");
        assert!(format!("{e:#}").contains("non-root user"), "got: {e:#}");
        // The daemon's pre-flight is judged as the daemon itself, so its
        // refusal does not send a root daemon to re-run a pre-flight.
        assert!(!format!("{e:#}").contains("systemd-run"), "got: {e:#}");

        // `sudo torrentd --check-config` is judged as root, not as the unit's
        // `User=`; the flag's message says which uid it judged and how to
        // judge the daemon's, and stays a refusal.
        let e = explain_invoking_uid(e);
        assert!(startup::is_config_refusal(&e), "got: {e:#}");
        assert!(format!("{e:#}").contains("non-root user"), "got: {e:#}");
        assert!(format!("{e:#}").contains("invoking process"), "got: {e:#}");
        assert!(format!("{e:#}").contains("systemd-run"), "got: {e:#}");
        assert!(format!("{e:#}").contains("-p User=torrentd"), "got: {e:#}");
        assert!(!format!("{e:#}").contains("sudo -u torrentd"), "got: {e:#}");

        // Any other pre-flight failure is left as it was.
        let other = explain_invoking_uid(anyhow::anyhow!("no nft"));
        assert_eq!(format!("{other:#}"), "no nft");

        // With the kill switch off the uid is never read.
        let off = cfg_from(&format!(
            "{TOP}\n[[profile]]\nid = \"public\"\nnetwork = \"host\"\n\
             listen_interfaces = \"0.0.0.0:6881\"\n"
        ));
        check_config_as(
            &off,
            || unreachable!("no kill switch, no uid"),
            || unreachable!("no kill switch, no nft probe"),
            || unreachable!("no tunnel, no capability"),
        )
        .unwrap();
    }

    /// An OpenVPN profile whose `.ovpn` names a hook or a plugin is
    /// refused by `--check-config` — and by the daemon's pre-flight, which
    /// is the same call — with the profile, the file and the directive
    /// named. A file the check cannot read is left to that profile's
    /// bring-up rather than refusing the whole configuration. Drop the scan
    /// from `check_config_as` and the first two expectations fail.
    #[test]
    fn check_config_refuses_an_ovpn_that_names_a_hook_or_a_plugin() {
        let dir = tempfile::tempdir().unwrap();
        let profile = |ovpn: &std::path::Path| {
            cfg_from(&format!(
                "{TOP}\n[[profile]]\nid = \"acct_b\"\nnetwork = \"vpn\"\n\
                 vpn_type = \"openvpn\"\nvpn_config = \"{}\"\nvpn_interface = \"tun-b\"\nidentity = \"honest\"\n",
                ovpn.display()
            ))
        };
        for (line, name) in [
            ("script-security 2\nup /bin/sh", "script-security"),
            ("up \"/bin/sh -c id\"", "up"),
            ("plugin /usr/lib/openvpn/evil.so", "plugin"),
        ] {
            let ovpn = dir.path().join("acct_b.ovpn");
            std::fs::write(&ovpn, format!("client\ndev tun\n{line}\n")).unwrap();
            let msg = format!(
                "{:#}",
                check_config_as(
                    &profile(&ovpn),
                    || unreachable!("no kill switch"),
                    || unreachable!("no kill switch"),
                    permitted,
                )
                .expect_err(line)
            );
            assert!(msg.contains(&format!("`{name}`")), "{line:?}: {msg}");
            assert!(msg.contains("acct_b.ovpn"), "{line:?}: {msg}");
            assert!(msg.contains("id = \"acct_b\""), "{line:?}: {msg}");
        }

        let clean = dir.path().join("clean.ovpn");
        std::fs::write(&clean, "client\ndev tun\nremote 203.0.113.7 1194\n").unwrap();
        let check = |cfg: &config::Config| {
            check_config_as(cfg, || unreachable!(), || unreachable!(), permitted)
        };
        check(&profile(&clean)).expect("a file with no hook passes");
        check(&profile(&dir.path().join("missing.ovpn")))
            .expect("an unreadable file is the profile's bring-up's to refuse");
    }

    #[test]
    fn check_config_passes_a_configuration_the_daemon_would_boot() {
        let cfg = cfg_from(&format!(
            "{TOP}\n[[profile]]\nid = \"public\"\nnetwork = \"host\"\n\
             listen_interfaces = \"0.0.0.0:6881\"\n"
        ));
        check_config(&cfg).unwrap();
    }

    /// A `log_filter` that does not parse loads, so a reload can count it as
    /// its own stage, and the boot's pre-flight refuses it.
    #[test]
    fn check_config_refuses_a_log_filter_that_does_not_parse() {
        let profile = "\n[[profile]]\nid = \"public\"\nnetwork = \"host\"\n\
                       listen_interfaces = \"0.0.0.0:6881\"\n";
        let bad = cfg_from(&format!("{TOP}log_filter = \"torrentd=loud\"\n{profile}"));
        let msg = format!("{:#}", check_config(&bad).expect_err("refused"));
        assert!(
            msg.contains("log_filter") && msg.contains("torrentd=loud"),
            "{msg}"
        );
        let good = cfg_from(&format!(
            "{TOP}log_filter = \"torrentd_pool::apply=debug,torrentd::vpn=trace\"\n{profile}"
        ));
        check_config(&good).unwrap();
        // A whitespace-only `log_filter` is unset, as a reload applies it.
        let blank = cfg_from(&format!("{TOP}log_filter = \"  \"\n{profile}"));
        check_config(&blank).unwrap();
    }
}
