//! CLI argument parsing.

use std::path::PathBuf;

use clap::Parser;
use clap::Subcommand;

#[derive(Debug, Parser)]
#[command(
    name = "torrentd",
    version,
    about = "Headless torrent seeding daemon for libraries already on disk, benched at a million files and 5,000 torrents under one root",
    long_about = "Headless torrent seeding daemon for libraries already on disk, benched at a million files and 5,000 torrents under one root (mise run bench, held to crates/torrentd-bench/budgets.toml).\n\nSetup and operation: docs/running.md. Annotated config: deploy/torrentd.sample.toml."
)]
pub struct Cli {
    /// Path to the daemon's TOML configuration file. Required for everything
    /// but `openapi`, which describes the API and reads no configuration.
    #[arg(short, long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Validate the config file and exit, 78 on a refusal. Run it before
    /// restarting the daemon onto a changed config; the daemon makes the same
    /// checks itself when it starts, so the unit needs no `ExecStartPre`.
    ///
    /// Checks everything decidable from the file itself, including the boot
    /// refusals for `network_kill_switch = true` with no `network = "vpn"`
    /// profile or with any `network = "host"` one. It does NOT read the state directory, so the one boot check
    /// that does — the assignment registry naming a profile no `[[profile]]`
    /// table declares — still happens at startup and can still fail there. A
    /// config check that touched disk state would fail on a host whose state
    /// directory is not yet provisioned, which is the pre-flight case this
    /// flag exists for.
    ///
    /// Of the host, with `network_kill_switch = true` it refuses uid 0, which
    /// the kill switch refuses, and an `nft` that is missing or whose
    /// `nft list tables` does not run. With a `vpn` profile or the kill
    /// switch it refuses a process without `CAP_NET_ADMIN` permitted, and
    /// prints the boot's VPN preflight: `cap_net_admin`, `wireguard_kernel`,
    /// `nft_runs` and `tun_device`, as the configuration needs them. A
    /// missing WireGuard kernel or `/dev/net/tun` is printed, not refused,
    /// because the daemon starts without that profile.
    ///
    /// The uid and the capability judged are the invoking process's, not the
    /// unit's: `sudo` judges root, and `sudo -u torrentd` lacks the unit's
    /// `AmbientCapabilities=`. Pre-flight such a config as the unit runs it:
    /// `sudo systemd-run --pipe --wait -p User=torrentd
    /// -p AmbientCapabilities=CAP_NET_ADMIN -p CapabilityBoundingSet=CAP_NET_ADMIN
    /// /usr/bin/torrentd --config <path> --check-config`.
    ///
    /// It does not check the rest of the VPN: that profile files are
    /// readable, or that `ip`, `wg` or `openvpn` are installed. Run
    /// `torrentd --config <path> vpn check` for those. That command is kept
    /// out of this flag on purpose: its checks can come back "could not be
    /// checked" for want of a capability, and as a start-up check that would
    /// refuse to start a daemon nothing is known to be wrong with.
    #[arg(long, verbatim_doc_comment)]
    pub check_config: bool,

    /// Optional subcommand. Omit it to run the daemon.
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Inspect and maintain the managed-pool index.
    Pool {
        #[command(subcommand)]
        cmd: PoolCmd,
    },
    /// Hash a password for the `[auth] password_hash` config key.
    ///
    /// On a terminal it prompts twice with echo switched off (via `stty`);
    /// piped, it reads one line. Ctrl-C at a prompt exits without switching
    /// echo back on: run `stty echo` to restore it.
    HashPassword,
    /// Verify VPN configuration against the real host, without seeding.
    Vpn {
        #[command(subcommand)]
        cmd: VpnCmd,
    },
    /// Remove the network state a daemon that did not exit cleanly left
    /// behind: its uid's `torrentd_ks_<uid>` kill-switch table, and every WireGuard link a
    /// raised-interface record in the state directory vouches for, with its
    /// `ip rule`s.
    ///
    /// The packaged unit runs it as `ExecStopPost=`, after every exit of the
    /// daemon. It removes only what the daemon put there, by the rules a
    /// graceful shutdown uses: a link the daemon adopted rather than raised
    /// is left standing. Idempotent, and succeeds when there is nothing to
    /// remove. It refuses while a daemon holds the state directory, and does
    /// nothing without `CAP_NET_ADMIN`, which a daemon needs to raise a link or
    /// install a table at all. Exits 1 when anything it found would not go.
    #[command(verbatim_doc_comment)]
    NetCleanup,
    /// Print the HTTP API's OpenAPI 3.2 document.
    ///
    /// The document is derived from the handlers this binary serves, so it is
    /// exactly what `GET /v1/openapi.json` returns. CI regenerates
    /// `docs/api/openapi.json` with it and fails when the committed copy is
    /// stale.
    Openapi {
        /// Write the document here instead of to stdout.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Generate an API token and the hash to record in the config.
    NewToken {
        /// Label for the token, so a leaked one is identifiable from logs.
        #[arg(long)]
        name: String,
        /// One or more of: read, write, metrics.
        #[arg(long, value_delimiter = ',', default_value = "read")]
        scopes: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum VpnCmd {
    /// Run every VPN pre-flight check the daemon would depend on, and report
    /// each one separately.
    ///
    /// Observe-only unless `--bring-up` is given: it reads interfaces, `wg`
    /// state and sysctls, makes no host change, and deletes nothing. A NAT-PMP
    /// profile's mapping is negotiated with the same short lease the daemon
    /// uses and left to expire — NAT-PMP's delete removes every mapping the
    /// tunnel address holds for a protocol, or the `listen_port`'s with
    /// `port_forward_mapping = "listen_port"`, and either would include a
    /// running daemon's, so the client used here issues none on any branch. No libtorrent session is
    /// constructed and no tracker is contacted, so this is safe to run against
    /// real credentials. Against a live daemon its one interaction is that
    /// NAT-PMP request, from the same client identity the daemon uses: a
    /// gateway that keys mappings as RFC 6886 says renews the daemon's. A
    /// provider's that answers with a second one is not tested here.
    ///
    /// Exit status: 0 when every check passed, 1 when any check failed, and 2
    /// when nothing failed but at least one check could not be performed. A
    /// check reported `?cap`, which nothing this invocation could settle, does
    /// not raise it to 2. `--bring-up` cut short by SIGINT or SIGTERM exits
    /// 130 or 143. docs/running.md §9 says what each status establishes.
    Check {
        /// Check only this profile. Default: every configured profile.
        #[arg(long, value_name = "ID")]
        profile: Option<String>,
        /// Emit the report as JSON.
        #[arg(long)]
        json: bool,
        /// Raise a tunnel that is not already up, check it, and lower again
        /// only what this command raised. An interface that was already there
        /// belongs to something else — usually a running daemon — and is
        /// checked and left alone. This is the only option here that modifies
        /// the host.
        ///
        /// Needs `CAP_NET_ADMIN`: a WireGuard link is raised with `ip` and
        /// `wg`, exactly as the daemon raises it, and `openvpn` and its
        /// routing need the same. Run it under `sudo`, or as a user holding
        /// that capability. Every other flag here works unprivileged.
        ///
        /// Because it modifies the host, this is also the one `vpn check`
        /// invocation that is NOT exempt from the authentication-posture
        /// check: it takes the daemon's full validation, so a configuration
        /// the daemon refuses to start from cannot be used to bring a tunnel
        /// up either. Observe-only `vpn check` keeps the exemption and still
        /// runs against a config the daemon refuses, which is the pre-flight
        /// it exists for.
        #[arg(long, verbatim_doc_comment)]
        bring_up: bool,
        /// Prove the tunnel carries traffic: send a DNS query from a socket
        /// bound to the tunnel address and require a reply, e.g. `1.1.1.1:53`.
        /// Without this the check confirms the tunnel has an address, not that
        /// anything can leave through it.
        #[arg(long, value_name = "IP:PORT")]
        egress: Option<std::net::SocketAddr>,
        /// Judge the kill-switch checks against this uid rather than this
        /// process's own. The daemon runs as its own user (the packaged unit
        /// uses `User=torrentd`) while `--bring-up` needs root, so the uid
        /// running this check is routinely not the uid the ruleset would
        /// confine.
        ///
        /// The ruleset is rendered and dry-run through `nft --check` for the
        /// uid given, whoever is invoking. The `kill_switch_uid` line itself
        /// reports `unknown` when the invoker is not that uid — this process
        /// cannot observe the daemon's uid — except for uid 0, which fails
        /// whoever asks, because the kill switch refuses to install for root
        /// unconditionally.
        #[arg(long, value_name = "UID")]
        as_uid: Option<u32>,
    },
}

#[derive(Debug, Subcommand)]
pub enum PoolCmd {
    /// Walk the managed roots, read the torrent library, and match them.
    Scan,
    /// Summarise the existing index without touching the filesystem.
    Status,
    /// Re-stat claimed files and report what changed since the last scan.
    Check,
    /// Show bytes on disk that no torrent in the library claims.
    Orphans {
        /// Maximum entries to list per root.
        #[arg(long, default_value_t = 40)]
        limit: usize,
    },
}
