# Running torrentd

Everything needed to take `torrentd` from a clone to a daemon seeding a real
pool, in order. Where a step is easy to miss, the failure it causes is named.

If you only want to hack on it, [`CONTRIBUTING.md`](../CONTRIBUTING.md) is
shorter and covers the dev loop.

---

## 1. Packages

**Build host** — Fedora:

```bash
sudo dnf install -y gcc-c++ make cmake ninja-build pkgconf-pkg-config \
                    openssl-devel clang-devel git
```

Ubuntu 24.04:

```bash
sudo apt-get install -y build-essential cmake ninja-build pkg-config \
                        libssl-dev libclang-dev git
```

`libclang` is for `bindgen`, which parses the C shim header.

**Runtime host**, if different from the build host. These are shelled out to at
runtime and are easy to miss because nothing checks for them at startup:

| Binary | Package | Needed for |
| --- | --- | --- |
| `ip` | `iproute2` / `iproute` | Any deployment with a `vpn` profile. Raises and routes each tunnel, and is polled every 30s per profile for the tunnel IP and the route from it. |
| `wg` | `wireguard-tools` | WireGuard profiles — bring-up, teardown, handshake age and transfer counters. The daemon raises every link with `ip` and `wg` itself, as root or not, and never runs `wg-quick` (§11.6). |
| `openvpn`, `kill` | `openvpn`, `util-linux` (`util-linux-core` on Fedora) | OpenVPN profiles. Teardown signals the pid `openvpn --writepid` recorded, after verifying it against `/proc/<pid>/cmdline`. `kill` is spawned as a binary and not as a shell builtin, so `/usr/bin/kill` has to be on the host: that is `util-linux`, not `procps-ng`, which ships `pgrep` and `pkill` and no `kill`. |
| `nft` | `nftables` | Only with `network_kill_switch = true`. `--check-config` pre-flights this one (`nft list tables` must run), along with refusing uid 0 for the kill switch. |

A deployment whose profiles are all `network = "host"` needs none of them.

The daemon runs each of them by bare name, looked up on its own `PATH`, and
treats that environment as trusted: whoever can set it can also change
`ExecStart=`. The packaged unit sets no `PATH`, so systemd's default for
system services applies. Do not put a directory writable by anyone but root
on it. Of the host, `--check-config` refuses, with `network_kill_switch =
true`, an `nft` whose `nft list tables` does not run and a process running as
uid 0; with a `vpn` profile or the kill switch, a process without
`CAP_NET_ADMIN`. It also prints the boot's VPN preflight (§8, "In a
container", lists each requirement). The uid and the capability are the invoking
process's, not the unit's: under plain `sudo` it judges root, and under
`sudo -u torrentd` it lacks the unit's `AmbientCapabilities=`, so either
refuses a config the daemon would boot. Run it as the unit runs the daemon,
with the `systemd-run` invocation of §8.
`torrentd --config <path> vpn check` (§9) checks the rest.

**The shipped container image is WireGuard-only.** `deploy/Containerfile`'s
runtime layer installs `iproute`, `wireguard-tools`, `nftables` and
`procps-ng`, and no `openvpn`, so a profile configured `vpn_type = "openvpn"`
cannot come up in it — bring-up fails, the profile is reported failed, and with
no other profile the daemon exits. Run that configuration on a host, or add `openvpn` to
the runtime stage yourself. `procps-ng` is there for the `sysctl` that
`wg-quick` runs when it raises a full-tunnel (`AllowedIPs = 0.0.0.0/0`)
profile — which the daemon no longer does, but an operator raising a link by
hand inside the image still may; the daemon itself calls none of its
binaries, and the `ps`, `pgrep` and `pkill` it also ships are what a
`podman exec` into the image has for process inspection.

## 2. Submodules

libtorrent and Boost are vendored as git submodules and compiled from source.

```bash
mise run native     # submodules, then the one-off libtorrent build
```

Roughly 1.5 GB shallow (Boost's super-repo references ~150 sub-repos); over
4 GB without `--depth 1`, which `mise run native` passes. If this is skipped
the build fails with an error pointing back at this command rather than
something cryptic.

The submodules are needed only to build the native prefix described in §3.
Once that exists they can be absent.

The pins are the submodule commits [`.gitmodules`](../.gitmodules) declares
(`git submodule status` prints them). libtorrent's entry names an immutable
tag rather than a branch; the Boost entry has no `branch` at all, so `git submodule update --remote` would
still move it to boostorg/boost's default branch. Don't run it unless you mean
to re-pin.

## 3. Build

A release tarball replaces this section, §2 and §1's build host: download
and verify it as [README.md § *Install*](../README.md#install) shows, and
take `torrentd` from it in step 4b. From source:

```bash
cargo build --workspace --release
```

The first build compiles Boost and libtorrent and takes 5–15 minutes, into a
content-addressed prefix under `${XDG_CACHE_HOME:-~/.cache}/torrentd/native`.
Every later build reuses it — across cargo profiles, git worktrees and
`cargo clean` alike — and costs about a second. `mise run native-clean` deletes
it; `LIBTORRENT_SYS_FORCE_REBUILD=1` rebuilds past it. See CONTRIBUTING.md for
the full set of knobs.

## 4. Service user, binary, directories

The packaged systemd unit assumes all three. Its `StateDirectory=torrentd`
creates `/var/lib/torrentd` (mode `0750`, owned by the unit's `User=`) when the
unit starts; nothing in the repository creates the rest. 4c creates
`/var/lib/torrentd` too, which is harmless, and leaves it in place for
anything you put there before the first start.

```bash
# 4a. A dedicated user. The kill switch matches on its uid, so it must not be
#     shared with anything else that talks to the network.
sudo useradd --system --home-dir /var/lib/torrentd --shell /usr/sbin/nologin torrentd

# 4b. The unit's ExecStart hardcodes /usr/bin/torrentd. (The container image
#     installs to /usr/local/bin instead; that path is the image's alone.)
#     From a release tarball, install its torrentd instead of target/release's.
sudo install -m0755 target/release/torrentd /usr/bin/torrentd

# 4c. Directories.
sudo install -d -o torrentd -g torrentd -m0750 /etc/torrentd /var/lib/torrentd
sudo install -d -o torrentd -g torrentd -m0755 /data/torrents
```

**On the compose stack, the payload directory belongs to uid 1000 instead.**
`deploy/compose.yaml` bind-mounts the host's `/data/torrents`, which hides the
image's own copy, and the image runs as `USER 1000:1000`. A host directory
created as above belongs to `torrentd`'s uid, and one Docker creates because
it was missing belongs to root; either way every add and every plan step fails
with `EACCES`. Before the first `compose up`:

```bash
sudo install -d -o 1000 -g 1000 -m0755 /data/torrents
```

Rootless podman maps the container's uid 1000 to one of your subordinate
uids, and `podman unshare chown` can only change a directory your own uid
already owns: on one created as host uid 1000 above, it fails with `EPERM`
unless your uid is 1000. Create the directory as yourself instead, then hand
it to the container's uid:

```bash
sudo install -d -o "$USER" -g "$USER" -m0755 /data/torrents
podman unshare chown 1000:1000 /data/torrents
```

Changing `user:` to match the host directory's owner instead is no shortcut:
the state volume's directories belong to uid 1000 too.

What the daemon does and does not create:

- **Creates on first write:** `resume_dir`, `torrent_dir`, and the parent of the
  pool index.
- **Tolerates missing at startup:** the same three, plus the assignment
  registry — an absent directory reads as "nothing to load".
- **Must already exist:** `default_save_path`. Nothing creates it, and a missing
  one does not fail at startup — it surfaces much later as a libtorrent
  `file_error` alert against a torrent that will not seed.
- **Must already exist:** `[pool] roots` and `library_dir`. Missing roots are a
  scan-time error, not a config error.

The daemon also writes small state files of its own, beside the resume data, in
**the parent of `resume_dir`** (`/var/lib/torrentd` under the shipped unit),
and creates that directory at startup if it is missing. Every file below is
safe to delete **while the daemon is stopped**, and none is safe to delete
while it is running:

- **`torrentd.lock`** — the single-instance lock. Startup takes an exclusive
  lock on it before anything else and holds it until the daemon has shut down,
  so a second `torrentd` against the same state directory exits at once
  (status 70) with `… is already running against this state directory` and the
  running daemon's pid, having touched nothing (§12). The file holds that pid.
  The lock is the kernel's and goes with the process, however it ends, so
  there is never a stale one to clear after a crash. Delete the file while the
  daemon runs and the next start no longer sees it. The lock is per state
  directory; the kill switch's table is per uid, and a second daemon of the
  same uid on another state directory is refused by the table lock instead
  (§11, "Two daemons in one network namespace need separate uids").

A deployment with no `vpn` profile has none of the next three:

- **`openvpn-<iface>.pid`** — the pid `openvpn --writepid` recorded for an
  OpenVPN profile. It is the only handle the teardown has on that process, and it
  is verified against `/proc/<pid>/cmdline` before anything is signalled, so a
  recycled pid is not signalled. Delete it while the daemon is running and the
  tunnel survives the next shutdown.
- **`openvpn-<iface>.table`** — the routing table an OpenVPN profile's
  source-address rules point at (§11.6), written before the first rule is
  added. Teardown removes the rules pointing at it even when the openvpn
  process has already died, then deletes the file; the next bring-up clears a
  table left recorded by a run that never tore down. It carries the host's
  **boot id** and is never believed after a reboot: a table number is an
  ifindex, and after a reboot it may be a live WireGuard link's. Delete it while the
  daemon is running and a tunnel whose openvpn dies on its own leaves its
  `ip rule` entries behind.
- **`wireguard-<iface>.raised`** — a note that *this boot of this host* raised
  the link now standing under that name, written only after the daemon's own
  `ip`/`wg` bring-up of it. It is how a restart after an unclean shutdown
  adopts a link the daemon itself raised, still standing, instead of leaving
  the profile dark, when the profile's config gives no `PrivateKey` that start
  can derive a public key from; a config whose key reads is adopted on the
  matching key alone, and two readable keys that disagree are never overruled
  by the record. It carries two things and both have to
  still hold: the host's **boot id**, so it is never believed after a reboot;
  and the **public key the interface was carrying** when it came up, so it is
  never believed for a link that merely has the same name. That second one is
  what makes it safe to delete a stuck interface by hand and let something else
  take the name — the record stops applying the moment the link does.
  It is written once the link is up, so a daemon killed in the
  moment between leaves no record and the profile fails rather than adopting.
  The daemon discards it at startup if the interface it names is gone, and
  again whenever it declines to adopt one; it **keeps** it when a teardown
  failed and left the interface standing, which is the one case the record is
  still needed for. Deleting it costs at most one adoption.

> If you point `resume_dir` somewhere else, these move with it — and
> `ReadWritePaths=` has to list wherever they land, or the daemon logs that it
> could not record a raised interface and the adoption above stops working.

> **`ProtectSystem=strict` will refuse to start the unit** if anything in
> `ReadWritePaths=` does not exist. The shipped unit lists
> `/var/lib/torrentd /data/torrents`. If you point any path at somewhere else,
> edit `ReadWritePaths` to match or every write fails with `EROFS`. That
> includes **every `[pool] roots` entry and its `library_dir`**: a mutation
> plan moves and deletes payload there, and a root the unit leaves read-only
> fails every such plan at its first step.
> `ProtectHome=yes` likewise makes any path under `/home` invisible — worth
> knowing if you try it on your own box first.

## 5. Configuration

Copy [`deploy/torrentd.sample.toml`](../deploy/torrentd.sample.toml) to
`/etc/torrentd/torrentd.toml`. Unknown keys are a fatal startup error, so a
typo is caught rather than ignored.

[`deploy/torrentd.multi-account.sample.toml`](../deploy/torrentd.multi-account.sample.toml)
is the other one to look at: a complete two-account file — one tunnelled
profile and one host profile — with every key live rather than commented, so it
is a configuration the daemon accepts as it stands. Both files are loaded and
validated by the test suite.

**Required** — the daemon will not start without the first three, a stated
authentication posture, and at least one `[[profile]]`:

| Key | Meaning |
| --- | --- |
| `default_save_path` | Where payload lives. Must exist (§4). |
| `resume_dir` | Root of the resume store. Each profile gets a subdirectory named after its id. |
| `torrent_dir` | Root of the `.torrent` store, same partitioning. |
| `allow_unauthenticated` | `true` to state that access control belongs to something in front. Required **unless** `[auth]` is configured, and refused alongside it — the daemon will not start having been told neither, and will not start having been told both. §6. |
| `[auth]` | The other way to state the posture: a `password_hash`, plus any `[[auth.token]]` tables and, for sign-in with an OpenID Connect provider, `[auth.oidc]` (§6b). Required **unless** `allow_unauthenticated = true` is set, and refused alongside it. A non-loopback `http_listen` leaves no choice — it requires this. Generate the values with `torrentd --config <path> hash-password` and `… new-token`, which run against a config the daemon still refuses. §6. |

**Optional, with the defaults actually used:**

| Key | Default |
| --- | --- |
| `http_listen` | `127.0.0.1:8080`. A non-loopback value requires `[auth]` — §6. `"unix:/run/torrentd/api.sock"` serves the API on a unix socket, and on no TCP port — §6. |
| `http_socket_mode` | `0o660`, the permission bits of a `unix:` `http_listen` socket, as an octal TOML integer. Connecting takes write permission, so these bits decide who may call the API. Refused beside a TCP `http_listen`. Read once, at startup. |
| `http_socket_group` | The daemon's own group. The group, by name or number, a `unix:` `http_listen` socket is given, so its members reach the API through the group bits. Refused beside a TCP `http_listen`. Read once, at startup. |
| `trusted_proxies` | `[]`, so no forwarding header is read and the socket's peer address is the client — §6a. Read once, at startup. |
| `allowed_hosts` | `[]`, so a daemon without `[auth]` answers only a loopback `Host` (`localhost`, `127.0.0.0/8`, `[::1]`). List the names a reverse proxy passes through as `Host`, as bare names or addresses with no scheme, port or path. Refused beside `[auth]` — §6. Read once, at startup. |
| `allow_unsupported_state_fs` | `false`, so a state directory (that of `resume_dir`, `registry_path` or `[pool] db_path`) on overlayfs, NFS, CIFS/SMB or FUSE refuses the start with exit 78. `true` starts anyway, with a WARN and `torrentd_state_fs_unsupported` at 1 — [operations.md, Storage the daemon runs on](operations.md#storage-the-daemon-runs-on). Read once, at startup. |
| `log_level` | `info`. Sets every crate of the workspace, `torrentd_pool` included; every other target logs at `info`. Reloadable. |
| `log_filter` | unset. `EnvFilter` directives laid over `log_level`, e.g. `"torrentd::pool::apply=debug,torrentd::vpn=trace"`: a target named here wins over `log_level`. Reloadable. One that does not parse refuses the boot with exit 78, and fails a reload with the filter in place kept, counted in `torrentd_config_reload_failures_total{stage="log_filter"}` — §12. |
| `registry_path` | `<resume_dir>/../registry.db`, a SQLite database. A path ending in `.json` names a pre-SQLite registry file: it is imported into a database beside it with a `.db` extension. |
| `enable_lsd` | `false` (ignored by `vpn` profiles, which disable it unconditionally) |
| `vpn_handshake_max_age_secs` | `180` — how long a WireGuard profile with torrents that can send may go with no handshake answering them before it is fenced. An aged handshake fences only once the link has sent bytes that nothing answered for this long, so neither an idle profile nor a quiet seeding one is fenced on its handshake (§11, drill 5). For an OpenVPN profile, how long `openvpn` may stay out of `CONNECTED`, reconnecting or negotiating, before the profile is fenced `disconnected`, whatever it carries. |
| `shutdown_drain_secs` | `60` — how long a stop waits for outstanding resume saves (`1`–`3600`). `deploy/torrentd.service`'s `TimeoutStopSec=120` is sized to the default. A larger value is covered by the `EXTEND_TIMEOUT_USEC` the daemon sends while it stops, so `TimeoutStopSec` needs raising only for a stop that must fit without those extensions. |
| `config_watch` | `false`. `true` reloads when the config file changes, as a `SIGHUP` would, by watching its directory with inotify: an in-place write, an editor's rename over the file, and kubelet's `..data` symlink swap when a mounted ConfigMap or Secret is updated — §8. Read once, at startup. |
| `network_kill_switch` | `false` — **refused as uid 0 and beside an OpenVPN profile**; see §11.6 |
| `kill_switch_api_interfaces`, `kill_switch_dns_servers` | empty — the kill switch's carve-outs for a cluster: the API's replies on the named interfaces, and DNS to the named resolvers. Restart-only, and refused without `network_kill_switch`; see §11, "In a cluster" |
| `connections_limit`, `file_pool_size`, `aio_threads`, `max_concurrent_http_announces`, `upload_rate_limit` | libtorrent's high-performance-seed preset, adjusted for servers — see `Settings::server_seed_overrides` for each value and why |
| `unchoke_slots_limit` | unset: libtorrent's rate-based choker, which unchokes as many peers as the achieved upload rate supports. Set, it unchokes exactly that many per session (fixed-slots choker). Read once, at startup. |
| `peer_fingerprint`, `user_agent` | **refused** at the top level, naming their replacement: each profile states its own `identity` — see the `[[profile]]` rows below. |

Numeric overrides are range-checked at startup, so `aio_threads = 0` is refused
rather than producing a daemon that starts and cannot seed.

`max_concurrent_http_announces` bounds the HTTP announces one session has in
flight, and nothing sent to a UDP tracker. What bounds both at boot is the
pace: each profile starts 100 of its torrents a second once all are loaded
([operations.md, Planned restart](operations.md#planned-restart)).

**`[[profile]]`** — at least one is required. There is no default profile and
no implicit one: every profile states how it reaches the network, because the
alternative (the host's own interfaces, with DHT on) is the least private
posture the daemon has and should not be what you get by writing nothing.
`POST /v1/torrents` therefore always requires `profile_id`.

Every profile takes `id` plus `network`, and then:

| `network = "host"` | |
| --- | --- |
| `listen_interfaces` | **required**, e.g. `"eth0:6881"` or `"0.0.0.0:6881,[::]:6881"`. The unspecified address is refused when any `vpn` profile is configured — see [Account isolation](#account-isolation). A port another process holds is a listen failure: see below. |
| `dht` | default `false`. DHT is a public announcement of what this host holds, so it is opt-in. It applies to a magnet only once its metadata shows it public: see below. |

| `network = "vpn"` | |
| --- | --- |
| `vpn_type`, `vpn_config`, `vpn_interface` | **required**. For WireGuard, `vpn_config` must be `/etc/wireguard/<vpn_interface>.conf`, the file `wg-quick` reads for that interface (§5). |
| `listen_port` | required for `port_forward = "static"` (the default) and for `port_forward_mapping = "listen_port"`; otherwise omitted for `"natpmp"`. A port another process holds is a listen failure: see below. |
| `port_forward`, `port_forward_gateway` | default `static`, and `10.2.0.1` |
| `port_forward_mapping` | with `port_forward = "natpmp"` only: `"proton"` (the default), or `"listen_port"` for a standard RFC 6886 gateway — see [ProtonVPN](#protonvpn-a-forwarded-port-over-nat-pmp) |
| `identity` | **required**, with no default: `"honest"` or `"custom"` — see [Client identity](#client-identity). |
| `allowed_tracker_domains` | **required**, non-empty: the domains of this account's trackers — see [Account isolation](#account-isolation). |
| `allowed_tracker_urls` | optional; **required** where another profile's `allowed_tracker_domains` overlaps this one's: announce-URL prefixes carrying this account's passkey — see [Account isolation](#account-isolation). |
| `tracker_dns`, `tracker_dns_servers` | default `"host"`: tracker hostnames are looked up by the host's resolver. `"tunnel"` looks them up through this profile's own tunnel, asking `tracker_dns_servers` or, where that is not set, the WireGuard config's `DNS =` addresses (an OpenVPN profile must set it), and turns uTP off for the profile — see [Tracker lookups through a tunnel](#tracker-lookups-through-a-tunnel). |

DHT, PEX and LSD are disabled unconditionally on a `vpn` profile; no key turns
them on.

A profile listens on the port it is given or not at all. Where another process
holds that port, for TCP or for UDP, the daemon does not move to another one,
since no port forward or firewall rule would name it. It logs the listen
failure with the port. Where that profile is the only one with a live session,
the daemon then stops and exits `70`; otherwise the others keep seeding, and
`torrentd_listen_failure_active` reads 1 for that profile.

The exception is a `natpmp` profile whose gateway hands out a new port while
the daemon runs. Where that new port is taken, the session goes back to its
previous port and the daemon keeps running, even with no other live session.
`torrentd_profile_port_forward_up` reads 0 for that profile until a retried
renewal succeeds.

#### Client identity

`identity` is what a profile's session calls itself to peers and trackers, and
it is exactly one of two things. A `vpn` profile must write it; a `host`
profile that does not is `"honest"`.

| `identity` | |
| --- | --- |
| `"honest"` | The labels of what runs: the peer-id prefix and user agent of the libtorrent the daemon is built on (`-LT20E0-` and `libtorrent/2.0.14.0`). `peer_fingerprint` and `user_agent` are refused beside it. |
| `"custom"` | Another client's labels, both **required** beside it: `peer_fingerprint`, the peer-id prefix itself — exactly 8 printable ASCII characters, handed to libtorrent as written, and never libtorrent's own `-LT` code, which is what `"honest"` announces — and `user_agent`, sent as the HTTP user agent and as the extension handshake's client version. |

**A custom identity changes labels, not wire behaviour.** The rest of the peer
id, the extension handshake, the request pipeline, the choker and the announce
parameters stay libtorrent's, so a tracker or peer that compares behaviour
with the claimed client still sees libtorrent. Take both labels from the one
client presented as, built on libtorrent 2.0: the one example these documents
use is qBittorrent 5.3.1, `"-qB5310-"` with `"qBittorrent/5.3.1"`, as its
`release-5.3.1` tag builds them. Nothing checks the pairing.

**Some trackers prohibit a custom identity.** A client that reports itself as
another breaks the rules of some private trackers, which can ban for it; read
the tracker's rules before choosing `"custom"`, and choose `"honest"` where it
is not allowed or where the tracker's client list admits libtorrent.

**Profiles may share an identity.** It is not unique per account: the tunnel,
the port and the tracker binding keep two accounts apart, and an identity no
other client uses would itself single an account out.

**Upgrading.** The top-level `peer_fingerprint` and `user_agent`, and a
profile's `peer_fingerprint` or `user_agent` without `identity`, are refused at
load with the replacement named. Write `identity = "custom"` above a profile's
existing two keys to keep announcing them, or `identity = "honest"` and delete
them; move a top-level pair into each profile that should announce it.

A host profile otherwise relies on each torrent's own `private` flag to keep a
private torrent off DHT, PEX and LSD. A magnet has no flag to read until its
metadata arrives, and libtorrent announces a torrent without metadata on the
DHT regardless, so a private tracker's magnet would publish its infohash and the
host's address before anything knew it was private. A magnet is therefore added
with DHT, PEX and LSD disabled on every profile, host or `vpn`. Until its
metadata arrives, its metadata and its peers come from the trackers in its
`tr=` parameters; a magnet with none can fetch its metadata only from a peer
its `x.pe` parameters name.

When the metadata arrives, the daemon reads its `private` key. On a host
profile, metadata with no `private` key, or `private` 0, lifts the guard: the
torrent takes the profile's own posture, as the same torrent added from a
`.torrent` would, and the daemon saves its resume data so the lift outlasts a
restart. Private metadata, or metadata whose `private` key cannot be read,
keeps the guard for good, across restarts that reload its resume data. A
`vpn` profile keeps it whatever the metadata says. The lift is logged at
`info` (`lifted its discovery guards`). A crash before the lift's resume save
lands reloads the guard and keeps it, since the metadata does not arrive
again: the torrent then finds peers through its trackers only, until it is
removed and added again as a `.torrent`.

A torrent whose resume data reloads with no `.torrent` beside it, as a magnet
still fetching metadata does, gets the guard at boot too. A former magnet
re-added at boot from its `.torrent` alone, with no resume file, takes the
profile's own posture instead: its `private` flag is known by then, and
libtorrent honours it.

Each `vpn` profile's tunnel must come up with its own address. A tunnel is
routed by its address (`from <address> lookup <table>`), so two sharing one — every Proton
WireGuard config assigns `10.2.0.2/32` — leave nothing that keeps one account's
traffic out of the other's tunnel. The session sends from each global IPv6
address the tunnel holds as well, so none of those may be shared either. The
addresses are known only once the tunnel is
up, so this is checked at startup rather than by `--check-config`: the second
profile to come up with an address already taken is disabled, with a reason
naming the other profile, and the rest of the daemon runs. A profile whose
tunnel's IPv6 addresses cannot be read is disabled the same way, since they
cannot be checked. Two accounts behind
a provider that gives every client the same address cannot share one daemon;
run the second in a daemon of its own, in its own network namespace, with a
config for a different server (see [Account isolation](#account-isolation)).

### ProtonVPN: a forwarded port over NAT-PMP

Proton hands out no fixed forwarded port. The port is asked for over NAT-PMP
through the tunnel, carries a 60-second lease, and can change whenever the
tunnel reconnects. `port_forward = "natpmp"` does that for a profile.

1. **Generate the WireGuard config with NAT-PMP on.** In Proton's WireGuard
   configuration page, pick a P2P server and enable *NAT-PMP (Port
   Forwarding)* before downloading. A config generated without it connects
   normally and then answers every port request with an error, which fails
   the profile at startup: `NAT-PMP negotiation failed`.
2. **Configure the profile** with `port_forward = "natpmp"` and no
   `listen_port`. `port_forward_gateway` defaults to `10.2.0.1`, the gateway
   of Proton's WireGuard configs. The daemon does not derive it; **an OpenVPN
   profile must set it** to its own tunnel's gateway, which `ip route show
   dev <vpn_interface>` names once the tunnel is up. Whether Proton's OpenVPN
   username also needs the suffix `+pmp` is unconfirmed. [Proton's client
   code](https://github.com/ProtonVPN/python-proton-vpn-api-core)
   (`proton/vpn/connection/vpnconnection.py`) can add that flag to the username
   of a username/password login when port forwarding is on, but does not name
   OpenVPN. The username is the one in the credentials file that the `.ovpn`'s
   `auth-user-pass` names.
3. **Check it before seeding:** `torrentd vpn check --profile <id>` (§9)
   asks the gateway for a port from the tunnel address, the same exchange
   the daemon makes.

What the daemon does with the port:

- It negotiates it during that profile's bring-up and binds the session to
  it. Failing to get a port disables the profile rather than seed on an
  unforwarded one.
- While later profiles are being brought up, it renews the ports already
  negotiated before each bring-up, and the renewal monitor starts as soon
  as every profile is built. No lease waits on the resume and `.torrent`
  scans.
- Each profile renews on its own schedule, so one slow gateway cannot delay
  another profile: at half the lease, 30 seconds in, and after a failure
  sooner the less of the lease is left. Eight renewals in a row can fail
  before a 60-second lease lapses
  ([the margin](operations.md#the-nat-pmp-lease-margin)). A renewal sends
  the first request again, unchanged. A failed renewal never
  pauses anything: an expired mapping blocks new inbound peers and nothing
  else.
- When the gateway answers with a different port, the session is rebound to
  it and **every torrent in the profile reannounces, 100 torrents a second**,
  the first 100 immediately. Reannouncing 10,000 torrents takes about 100
  seconds, but no torrent waits for its next scheduled announce, which may be
  up to an hour away.
- A renewal that answers the same port checks that the session still listens
  on it. Where it does not, `torrentd_profile_port_forward_up` reads 0, and
  the daemon reopens the listener, again every few seconds until it holds.

The requests are the ones Proton documents, `natpmpc -a 1 0 tcp 60 -g
10.2.0.1` and the same for `udp`, repeated to renew. `natpmpc -a` takes the
public port first, so each names external port `1` and internal port `0`; the
gateway answers with the port it assigned, and the session listens on that
number. TCP is mapped first, then UDP (uTP). RFC 6886 gives internal port `0`
with lifetime `0` to its delete-all request: the daemon sends that only to
release its own mappings, on shutdown and for a UDP mapping the gateway put
on another port than TCP's. `torrentd vpn check` never sends it.

A **standard RFC 6886 gateway** forwards to the internal port it is asked for,
so Proton's form does not fit one. Set `port_forward_mapping = "listen_port"`
and a `listen_port`: that port is asked for as both the internal and the
external port, for TCP and UDP, at startup and on every renewal, and a release
deletes only that port's mappings. The session announces the port it listens
on, so a gateway that grants another external port is refused: at startup the
profile is disabled, and a renewal fails and is retried. The `listen_port`
must be unique across profiles, as a static profile's must.

The `torrentd_profile_forwarded_port*`, `torrentd_profile_port_forward_*`,
`torrentd_profile_port_change_reannounce_seconds` and
`torrentd_profile_vpn_gateway_reboots_total` series, each labelled
`profile_id`, are described in [`deploy/metrics.md`](../deploy/metrics.md).

Several Proton accounts cannot share one daemon: every Proton WireGuard
config gives the tunnel `10.2.0.2/32`, and the paragraph above says what
happens to the second profile. Run each extra account in its own daemon and
network namespace, and **download each account's config for a different
server**. Two configs for the same server (the fastest P2P server, picked
twice) give both accounts one exit address, and the tracker sees two accounts
announcing from one IP. The daemons run separately, so neither can see the
other's config: nothing warns about this across daemons.

Either kind may set `identity`, `resume_dir`, `torrent_dir`,
`allowed_tracker_domains`, `allowed_tracker_urls`, `upload_rate_limit` and
`download_dir` (with `download_rate_limit` and `download_free_space_reserve`).
`id`, `listen_port`, `vpn_interface`, `resume_dir` and `torrent_dir` must all
be unique across profiles, and no `download_dir` may overlap another
profile's; `identity` need not be.

#### Account isolation

Four rules keep one account's identity off another account's traffic, and a
configuration that breaks one is refused at load, on reload and by
`--check-config`:

- **`allowed_tracker_domains` is required on every `vpn` profile.** It
  separates *trackers*, not accounts: it compares only the tracker's host, so
  it cannot tell two accounts on one tracker apart — the next rule does. Each entry
  is a domain, such as `"tracker.example.com"`, matching that host and its
  subdomains, case-insensitively; an entry that is blank or contains a comma or
  whitespace is refused on any profile. A profile that sets the list takes a
  torrent only when **every** tracker it would announce to is on it, and it
  announces to at least one. One allowed tracker beside a foreign one does not
  admit the torrent: libtorrent would announce to both. The check runs on all
  five add paths, against what each hands the session: `POST /v1/torrents` (a
  `.torrent`'s announce list, a magnet's `tr=` parameters), `POST
  /v1/pool/adoptions` (the previous client's resume data, whose own `trackers`
  list replaces the `.torrent`'s where it has one, and the `.torrent` the
  verify queue adds), and at startup each profile's resume directory and
  `.torrent` directory. The API answers `422 tracker-not-allowed`, an adoption
  lists the torrent under `refused`, and a startup scan leaves it unloaded with
  a warning; each counts it in `profile_assignment_registry_errors_total`. A
  host profile may set the list too, and is not checked when it does not.
- **Two accounts on one tracker each bind their passkey with
  `allowed_tracker_urls`.** Their announce URLs share a host and differ only in
  the passkey, in the path or query, so a torrent added to the wrong profile
  passes the domain list and announces one account's passkey from the other's
  tunnel. Two profiles whose `allowed_tracker_domains` overlap — the same
  entry, or one a parent domain of the other's (`example.com` beside
  `tracker.example.com`) — are therefore refused unless both set
  `allowed_tracker_urls`, and no prefix of one may overlap a prefix of the
  other. This compares every profile that sets a domain list, a host profile
  included. Each entry is the start of the account's announce URL as the
  tracker hands it out, `scheme://host[:port]/path`, such as
  `"https://tracker.example.com/<passkey>/"` or
  `"https://tracker.example.com/announce.php?passkey=<passkey>"`. Its host must
  be on the profile's own domain list. A profile that sets the list takes a
  torrent only when **every** announce URL is under one of its entries, beside
  being on its domains, so a second tracker of the same account needs an entry
  of its own. The scheme and host compare case-insensitively and must match
  exactly, port included; the rest compares byte for byte and must end where
  the entry ends at a `/`, `?` or `&`, so `?passkey=abc` does not admit
  `?passkey=abcd`. It is checked on the same five add paths, and a refusal
  says the torrent is under none of the profile's `allowed_tracker_urls`. An
  entry holds a passkey, so neither `GET /v1/profiles` nor any error repeats
  one: a refusal of the config names the entry by its index.
- **A host profile may not listen on `0.0.0.0` or `[::]` beside a `vpn`
  profile.** libtorrent expands the unspecified address to every interface
  that is up, the tunnels included, and announces from each listen socket, so
  the host profile would announce from the accounts' tunnel addresses too.
  Name the host's own address (`"192.0.2.10:6881"`) or network device
  (`"eth0:6881"`) instead. A host profile with no `vpn` profile beside it keeps
  the wildcard.
- **A custom `peer_fingerprint` may not start with `-LT`.** That is
  libtorrent's own client code, which `identity = "honest"` announces
  (`-LT20E0-` in the version this daemon is built on); any other `-LT` version
  claims a libtorrent that does not run.

**Each account needs its own exit address.** A tracker sees the public address
a tunnel leaves from, never the tunnel's own address, so a different tunnel
address, interface or daemon gives an account no address of its own. Two
accounts whose WireGuard configs name the same server announce from one IP,
which is the most direct sign of one person holding both. At startup the daemon
reads each WireGuard profile's `[Peer]` `Endpoint` and logs a warning naming
the profiles when two of them name the same host, port aside. It is a warning,
not a refusal: the host is compared as written and not resolved, so two names
for one server, or two servers behind one exit, are not caught, and an OpenVPN
profile's `remote` is not read at all. To compare the exits themselves, ask an
address-echo service through each tunnel once it is up, e.g. `curl
--interface <vpn_interface> https://ifconfig.me`, and check no two answers
match.

Pool adoption also refuses a torrent the pool index assigns to another profile,
even when no session holds it now; `DELETE /v1/torrents/{infohash}` clears the
index's record along with the assignment.

**Upgrading.** A configuration that loaded on a build from before these rules
can be refused by them. Add `allowed_tracker_domains` to each `vpn` profile, add
`allowed_tracker_urls` to each of two profiles on one tracker, replace a
host profile's wildcard `listen_interfaces` where `vpn` profiles sit beside it,
and replace a custom `-LT` fingerprint with `identity = "honest"`. Existing torrents are held to the list at the next start:
one whose trackers fall outside it is left unloaded, with its assignment and
files in place, and a warning names it.

**`[pool]`** (optional) — `roots` (required, must not nest and must not contain
the daemon's own state), `library_dir` (required), `db_path`
(default `<resume_dir>/../pool.db`), `max_concurrent_verify` (default `4`;
the daemon's bound on concurrent hash checks of every kind, which keeps the
default without `[pool]`),
`import_legacy_registry` (default `true`), and **`allow_mutations`
(default `false`)**. Leave the last one off until you actually want torrentd
moving and deleting files inside your roots; the index, matching, adoption and
reporting are all read-only without it.

### Tracker lookups through a tunnel

A `vpn` profile's announces leave by its tunnel, but by default **the tracker
hostnames it looks up do not**, with or without `network_kill_switch`.
libtorrent resolves names with libc, through the one `/etc/resolv.conf` the
process has. Under the kill switch only a resolver on loopback is reachable
(§11.6), and a local resolver forwards the query under its own uid by
whatever interface its configuration picks, usually the physical one. So the
host's upstream resolver, typically the ISP's, sees every tracker hostname
the daemon looks up, even though no announce reaches it.

**`tracker_dns = "tunnel"`** keeps a profile's tracker lookups in its own
tunnel, with nothing to configure on the host:

```toml
[[profile]]
id = "acct_a"
network = "vpn"
# …
tracker_dns = "tunnel"
# Optional: the WireGuard config's `DNS = 10.2.0.1` is used without it.
# tracker_dns_servers = ["10.2.0.1"]
```

The daemon then runs a SOCKS5 proxy for that profile's tracker connections
on the tunnel's own address, and has libtorrent hand it each tracker's
hostname rather than resolve it. The proxy asks the profile's resolvers over
UDP from the tunnel address, through the tunnel, and connects to the tracker
(or relays a UDP tracker's datagrams) from there too, so the question and
the announce leave by the same tunnel, and each provider sees only its own
account's tracker names. The kill switch's per-tunnel rule already lets
both out: no `kill_switch_dns_servers` carve-out is needed, and none should
be set for these lookups. Only that profile's session can use the proxy: it
accepts connections from the tunnel address alone, with a username and
password random per start. A tracker's HTTP redirect goes through the proxy
like the announce.

What it costs:

- **uTP is off** for the profile, and its peers are reached over TCP alone.
  libtorrent sends a UDP tracker's announces through the proxy, and while it
  does, it ignores every datagram on the listen socket that does not come
  from the proxy, uTP's included.
- **Announces go over IPv4 only.** libtorrent names one proxy for every
  listen socket, and the proxy is on the tunnel's IPv4 address, so the
  announce from an IPv6 listen socket cannot reach it: a tracker learns the
  profile's IPv4 address alone, and logs of tracker errors show the IPv6
  endpoint failing. For the same reason the proxy asks only the IPv4
  resolvers and connects only to a tracker's IPv4 addresses: an IPv6
  resolver is passed over, and a tracker with no IPv4 address fails its
  announce, rather than either leaving by the host's own route.
- The resolvers must answer within 3 s over UDP. A name none of them knows
  fails the announce; it is never handed to the host's resolver.
- A profile with `tracker_dns = "tunnel"` and no resolver to ask (no
  `tracker_dns_servers`, and no `DNS =` address in its WireGuard config, or
  only resolvers of the other family from the tunnel address's), or whose
  proxy cannot start, is failed at startup and its tunnel lowered, as
  for any other bring-up failure. Changing either key takes a restart.

The rest of this section is the alternative for a profile left at
`tracker_dns = "host"`: configure
**`systemd-resolved`** (the host's resolver, through its stub on `127.0.0.53`
or `nss-resolve`) with a DNS server on each tunnel link and that profile's
tracker domains as **routing domains** on the link. A lookup for a name under
a link's routing domain goes only to that link's DNS servers, over that link.
Every other name the host looks up keeps using the host's resolvers.

resolved forgets a link's settings when the link is removed, and the daemon
applies no `DNS` line to a link it raises itself and runs no hooks (§11.6).
It also starts torrents, whose first 100 announce at once, before it reports
ready, so nothing run after it starts would be in place for the first lookups.
So raise each link **as root with `wg-quick` before the daemon starts**, and
set the DNS in the config's hooks. The daemon adopts a link standing under the
profile's interface name when its key matches the profile's config, and
leaves it standing at shutdown (§11.6). A Proton profile, with
`allowed_tracker_domains = ["tracker-a.example"]`:

```ini
# /etc/wireguard/wg-acct-a.conf
[Interface]
PrivateKey = …
Address = 10.2.0.2/32
# No host-wide route: only traffic from the tunnel address uses the tunnel,
# which is the routing the daemon would install itself.
Table = off
PostUp = ip -4 route add 0.0.0.0/0 dev %i table 51821
PostUp = ip -4 rule add from 10.2.0.2 lookup 51821
# The provider's in-tunnel resolver, reached by the tunnel. The metric is
# this link's table number, so the route stays unique per link when another
# account's provider uses the same resolver address (see "Several tunnels").
PostUp = ip -4 route add 10.2.0.1/32 dev %i metric 51821
PostUp = resolvectl dns %i 10.2.0.1
# This profile's allowed_tracker_domains, each with a leading "~".
PostUp = resolvectl domain %i '~tracker-a.example'
# Never a default route for the host's other lookups.
PostUp = resolvectl default-route %i false
PreDown = ip -4 rule del from 10.2.0.2 lookup 51821

[Peer]
PublicKey = …
AllowedIPs = 0.0.0.0/0
Endpoint = …
```

Leave out the `DNS` line: `wg-quick` would hand it to `resolvconf`, which
makes the link the route for **every** name the host looks up. Raise the link
from its unit, and make the daemon wait for it with a drop-in
(`systemctl edit torrentd`):

```ini
[Unit]
Requires=wg-quick@wg-acct-a.service
After=wg-quick@wg-acct-a.service
```

```bash
sudo systemctl enable --now wg-quick@wg-acct-a
```

The daemon still reads the config, to match the key, so keep it readable by
its group as in §11.6, step 2. If the link is not standing when the daemon
starts, the daemon tries to raise it itself, refuses the config's hooks, and
reports the profile failed rather than running it without the DNS settings.

**Check it** before trusting it:

```bash
resolvectl status wg-acct-a          # Current DNS Server: 10.2.0.1,
                                     # DNS Domain: ~tracker-a.example,
                                     # Default Route: no
resolvectl flush-caches
resolvectl query tracker.tracker-a.example   # each answer ends "-- link: wg-acct-a"
sudo tcpdump -ni eth0 port 53        # started first, in another shell, on the
                                     # physical interface: nothing during the query
```

**Several tunnels.** The daemon is one process with one resolver, so which
tunnel a lookup leaves by is decided by the name, not by the profile that
asked. Give each profile's link its own profile's `allowed_tracker_domains`
as routing domains, with its own table number and its own provider's
resolver:

- A profile only takes torrents whose trackers are all on its list (§5,
  "Account isolation"), so the announce URLs it looks up fall under its own
  link's domains, and each provider sees only its own account's tracker
  hostnames. A tracker's redirect is the exception: see "What it does not
  cover" below.
- A domain on **two** profiles' lists is routed to both links: resolved sends
  the query to every link that ties for the best match, so both providers see
  it. Keep the lists disjoint where that matters.
- Keep the routing domain `~.` (what `wg-quick`'s `DNS` line sets) off the
  tunnel links. It does not outrank a longer domain, but it takes every name
  no link routes, the host's own lookups included, and sends each one to every
  link that carries it.
- Providers often give every account the **same** resolver address (two
  Mullvad accounts both use `10.64.0.1`, for example). The host route to it
  lives in the main table, and without the `metric` a second
  `ip route add 10.64.0.1/32 dev …` fails with "File exists": `wg-quick`
  then removes the link, and the `Requires=` drop-in stops the daemon from
  starting. Give each link's resolver route its own metric (its table number,
  as above) so the routes coexist. resolved sends a link's queries on that
  link, and the kernel then takes the route through that link whatever its
  metric. Confirm it per link with `tcpdump -ni <link> port 53` while you run
  each account's `resolvectl query`.

**What it does not cover.** A name outside every link's routing domains, a
DHT bootstrap node for example, still goes to the host's resolvers. So does
the target of a tracker's HTTP redirect: libtorrent follows an announce's
redirect to any host, the domain list is checked only against the announce
URLs a torrent is added with, and a redirect to a name under none of the
profile's domains is looked up by the host's resolver, beside the profile's
own announces. Keep a tracker that redirects off-domain out of a `vpn`
profile, or add the target's domain to its link's routing domains. Web seeds are not among
these lookups: the daemon drops a torrent's web seeds (a `.torrent`'s
`url-list` and `httpseeds`, a magnet's `ws=`, a resume file's `url-list` and
`httpseeds`) on every add, so it never looks their hosts up. While a
link stands, a tunnel that has stopped carrying traffic makes its lookups time
out rather than leak. A link that is **removed** takes its settings with it,
and from then its tracker names fall back to the host's resolvers; the VPN
monitor pauses that profile on the next poll (§11.5), so it stops announcing,
but a lookup inside that window leaves by the host's resolver.

### What a profile is refused for

**`peer_fingerprint_hex` is refused by name.** A profile that sets it fails to
load with that key named; write `identity = "honest"`, or `identity = "custom"`
with the 8-character prefix you mean in `peer_fingerprint`, such as
`"-qB5310-"`, beside its `user_agent`.

**`peer_fingerprint` or `user_agent` without `identity` is refused**, naming
`identity` ([Client identity](#client-identity)). So is a `vpn` profile with
no `identity`, a custom one missing either label, and an honest one that
writes either.

**A WireGuard profile's `vpn_config` must be `/etc/wireguard/<vpn_interface>.conf`
— exactly that directory, and a file name matching the interface.** This is
refused at startup, and by `--check-config`, rather than discovered later.
The daemon never runs `wg-quick` (§11.6): it names the link `vpn_interface`
itself and removes it by that name. The rule is for a link root raises before
the daemon starts — `wg-quick up <iface>` or `wg-quick@<iface>`, both of which
read `/etc/wireguard/<iface>.conf` — which the daemon adopts only when its key
matches the profile's `vpn_config`. Pinning `vpn_config` to that path keeps the
file root raises from and the file the daemon checks the key against the same
file. OpenVPN profiles are unaffected —
torrentd passes `--dev` explicitly, so their config's name carries no meaning.

It is a hard refusal: a daemon started on such a config exits `78`, which
`deploy/torrentd.service` leaves stopped rather than restarting.
`--check-config` refuses the same config, so run it before a restart. Move
the file to `/etc/wireguard/<vpn_interface>.conf` and update `vpn_config`.

**An OpenVPN profile's `vpn_config` is executable configuration.** An `.ovpn`
can run programs (`up`, `route-up` and the other hooks, once `script-security
2` allows them), load a shared library into `openvpn` (`plugin`, and
`pkcs11-providers`, `engine`, or `providers` naming a path, which
`--script-security` does not gate at all), and open a socket that drives it (`management`) — all as the daemon's user, holding
whatever `CAP_NET_ADMIN` it has, with which a hook could re-point another
profile's routing. Treat a provider's bundle, or a file in a shared
directory, as code. The daemon closes this two ways, as it refuses
`wg-quick` hooks for WireGuard (§11.6):

- `openvpn` runs with `--script-security 1` after `--config`, so whatever
  level the file sets is overridden and no hook it names can run.
- The file is read before `openvpn` is spawned, and by `--check-config` and
  the daemon's own pre-flight, and is **refused** — the error names the line
  and the directive — when it carries any of `up`, `down`, `route-up`,
  `route-pre-down`, `ipchange`, `tls-verify`, `auth-user-pass-verify`,
  `tls-crypt-v2-verify`, `client-connect`, `client-disconnect`,
  `learn-address`, `dns-updown` (unless it is `dns-updown disable`),
  `iproute`, `plugin`, `pkcs11-providers`, `show-pkcs11-ids`, `engine`,
  `providers` with an argument holding a `/` (a bare name such as
  `providers legacy default` loads only from OpenSSL's own module directory
  and is allowed), `management` or any `management-*` directive (the
  daemon gives `openvpn` its own management socket, which the file may not
  configure), `script-security` above 1, `daemon`,
  `chroot`, `cd`, `config` (a nested include), or one that has `openvpn` create or overwrite a path the file chooses as the
  daemon's user — `log`, `log-append`, `status`, `replay-persist`,
  `ifconfig-pool-persist`, `tls-export-cert`, `genkey` (the daemon's
  state, resume and token files are writable by that user). Words are
  split as `openvpn`
  splits them, so a word ends at its closing quote (`"plugin"/x.so` is
  `plugin`). A leading `--` and `setenv opt` do not hide one; the body of an inline
  `<ca>`/`<key>`/… block is data and is not read as directives, a
  `<connection>` block is. `crl-verify` and `verify-x509-name` are not
  programs and are allowed. A refusal at the pre-flight exits `78`; a file
  the pre-flight cannot read is left to that profile's bring-up, which fails
  the profile alone. Remove the line. A provider's DNS hook such as `up
  /etc/openvpn/update-resolv-conf` is not run either way, and neither is
  OpenVPN 2.7's built-in DNS script: `openvpn` also runs with `--setenv opt
  dns-updown disable` after `--config`, so a server that pushes `dhcp-option
  DNS` or `dns` changes neither systemd-resolved, `resolvconf` nor
  `/etc/resolv.conf`. OpenVPN 2.6 has no such script, and logs one warning
  about the unknown `dns-updown` option; 2.6 and 2.7 are both supported.
  Routing is the daemon's (§11.6), and lookups through a tunnel are set up
  as "Tracker lookups through a tunnel" (§5) describes.

**`[[profile]] upload_rate_limit`** (optional, bytes/sec) is applied to that
profile's session at boot. **Omit it to inherit the top-level
`upload_rate_limit`; set it to `0` to make that profile explicitly unlimited**
under a global cap. A profile may set a limit **above** the top-level one —
that key is a default, not a ceiling — up to `2147483647`, past which
libtorrent would read the value as a negative rate limit and the config is
refused; the top-level key has the same bound. It is not reloadable: a change
to it is reported on SIGHUP and ignored until a restart, and a SIGHUP that
changes the *top-level* limit is withheld from any profile that sets its own.

**`[[profile]] download_dir`** (optional, an absolute path) lets a profile
download, into that directory and nowhere else. **A profile that omits it
never downloads**: every torrent it holds stays in upload mode. A torrent
downloads only where its add asks for it, with `"download": true`
([api/README.md](api/README.md#downloading)). None of the three keys is
reloadable.

```toml
[[profile]]
id = "public"
# …
download_dir                = "/srv/downloads/public"
download_rate_limit         = 0           # bytes/sec for the profile; 0 or omitted: unlimited
download_free_space_reserve = 5368709120  # bytes left free on its disk; the default, 5 GiB
```

- **It is a directory of its own.** The config is refused where it overlaps,
  in either direction and through symlinks and bind mounts,
  `default_save_path`, a `[pool]` root, `library_dir` or `db_path`, the state
  directory, any profile's `resume_dir` or `torrent_dir`, or another profile's
  `download_dir`. Peers choose what lands in it.
- **You mark it.** With the disk mounted, create an empty file named
  `.torrentd-download-dir` in it, once:

  ```bash
  sudo install -d -o torrentd -g torrentd /srv/downloads/public
  sudo -u torrentd touch /srv/downloads/public/.torrentd-download-dir
  ```

  The daemon checks for that file at boot and every two seconds after, and
  lets the profile download only while it is there. When the disk is not
  mounted the file is missing, and the empty mount point is not filled in its
  place. The daemon never creates the file: if it did, it would mark an empty
  mount point too. For the seconds between two checks, leave the mount point
  itself owned by root and not writable by the daemon.
- **A missing directory stops downloads and nothing else.** The profile keeps
  seeding, and an ERROR from `torrentd::download_dir` says why. Downloads that
  were loaded go on by themselves once the directory is back, and are hashed
  again before they count as complete, across a restart too. A boot that finds
  it missing does not load the profile's downloads at all (counted in
  `torrentd_boot_torrent_load_failures`), nor one whose recorded save path is
  missing or outside `download_dir`. Their records are kept: mount the disk,
  or fix the path, and restart the daemon.
- **The reserve is free space downloads leave alone.** When less is free on
  the filesystem that holds `download_dir`, the profile's downloads stop, shown
  as `disk_error`, with a WARN in the log. They go on once a tenth more than the
  reserve is free. Free space is read every two seconds, so downloads can pass
  the line by what arrives in that time: keep the reserve well above it. `0`
  turns it off. Only the one filesystem is read, so do not mount another
  inside the directory.
- **Under the packaged unit, list it in `ReadWritePaths=`** (§4), in a drop-in
  with `RequiresMountsFor=` naming it too, so the disk is mounted first. The
  unit has a mount namespace of its own, which may not follow a disk mounted
  or unmounted while it runs: restart the daemon after either.
- **The tunnel fence covers downloads.** On a `vpn` profile, a lost tunnel
  pauses downloads as it pauses seeds.

Validate without starting anything, as the daemon's own user:

```bash
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml --check-config
```

With a `vpn` profile or `network_kill_switch = true` that form is refused:
`--check-config` then judges `CAP_NET_ADMIN` for the invoking process, and
`sudo -u` does not carry the unit's `AmbientCapabilities=` (nor does plain
`sudo` pass, whose uid 0 the kill switch refuses). Validate such a config as
the unit runs the daemon, with the `systemd-run` invocation of §8:

```bash
sudo systemd-run --pipe --wait -p User=torrentd \
  -p AmbientCapabilities=CAP_NET_ADMIN -p CapabilityBoundingSet=CAP_NET_ADMIN \
  /usr/bin/torrentd --config /etc/torrentd/torrentd.toml --check-config
```

## 6. Authentication — required, one way or the other

The daemon refuses to start unless you have either configured `[auth]` or
written `allow_unauthenticated = true`.

Without `[auth]` it authenticates nothing: every route, including every
mutating one, is open to any client that can reach the port and is not a
browser on another site's behalf. That is a legitimate posture behind a
reverse proxy that does its own access control — it is just not one to arrive
at by omission, which is what it was. The opt-out does not extend to a
routable address, either: `allow_unauthenticated` with a non-loopback
`http_listen` is refused outright, because that is an unauthenticated mutating
API on the network.

Loopback keeps out the network, not the operator's own browser, so a daemon
without `[auth]` answers `403` to a request whose `Host` is neither loopback
nor listed in `allowed_hosts` (a DNS-rebound page), and to a state-changing
request that `Sec-Fetch-Site`, a foreign `Origin` or a form `Content-Type`
marks as sent from another site. `curl` and `torrentctl` send none of those
and are unaffected. A proxy in front must pass the client's `Host` through
(nginx: `proxy_set_header Host $host;`), and that name goes in
`allowed_hosts`. Each refusal counts in
`torrentd_auth_cross_site_refusals_total` by the header that refused it, and
is logged as a `warn` on `torrentd::auth` at most once a minute. The full
rules are in [`docs/api/README.md`](api/README.md).

So there are three safe shapes:

| `http_listen` | `[auth]` | |
| --- | --- | --- |
| `unix:` socket | absent, `allow_unauthenticated = true` | access control is the socket's mode and group |
| loopback | absent, `allow_unauthenticated = true` | access control is the proxy's job — on a single-user host only |
| anything | configured | the daemon authenticates itself |

**Loopback is not private to the daemon's user.** Every uid on the host can
connect to `127.0.0.1`, so a TCP listener cannot tell the proxy from any
other local process — and a local client does not go through the proxy at
all. Without `[auth]`, any local user or service (another login, a web app, a
CI runner) can pause and reconfigure every profile and delete its torrents,
and with `[pool]` `allow_mutations` move payload to the trash. The loopback
shape is therefore safe only on a host where every local process belongs to
you, or inside a network namespace or container that no other uid shares.
Anywhere else, serve the API on a unix socket, or configure `[auth]`.

**A unix socket is private to whom its mode admits.** With
`http_listen = "unix:/run/torrentd/api.sock"` the daemon binds no TCP port at
all; connecting takes write permission on the socket file, so
`http_socket_mode` (default `0o660`) and `http_socket_group` decide who may
call the API, and the kernel enforces it. Give the operators who run
`torrentctl` membership of that group:

```toml
http_listen       = "unix:/run/torrentd/api.sock"
http_socket_mode  = 0o660
http_socket_group = "torrentd"
```

The socket's directory must exist and be writable by the daemon's user.
`deploy/torrentd.service` provides `/run/torrentd` (`RuntimeDirectory=torrentd`,
`RuntimeDirectoryMode=0750`), owned by its `User=` and `Group=`, so members of
`Group=` can reach a socket whose `http_socket_group` is that group; a socket
for another group's members, or elsewhere, needs its own directory. The socket is
bound in a private (`0700`) staging directory beside it, given its mode and
group, and only then renamed into place, so nobody but the daemon's user can
connect before its permissions are set. That staging path is up to 14 bytes
longer, so the configured path may be at most 93 bytes, and a longer one is
refused at `--check-config`; a socket left by a daemon that was killed is replaced at the next
start, a socket another process still answers on or a file that is not a
socket refuses the start, and a clean stop removes it. `allow_unauthenticated`
on a socket whose mode lets every user connect (an "other" write bit, as in
`0o666`) is refused, as a routable address is. Requests over the socket carry
no client address, so `trusted_proxies` never applies to them, and the login
throttle counts every socket caller as one client with a bucket of its own:
TCP clients that fill the throttle's per-client table do not lock the socket
out, and a socket login clears only the socket's own record, earning socket
callers the returning-client reserve as an address's login earns it that
address; each request's log lines
carry the caller's `peer.uid` and `peer.pid`, as the kernel reported them
when it connected (`SO_PEERCRED`).

A socket serves only the API: Prometheus cannot scrape `/metrics` over one,
and the `[[auth.token]]` with the `metrics` scope has nothing to reach it
through. A socket-only daemon is scraped by something on the host relaying
the socket (`socat TCP-LISTEN:9180,bind=127.0.0.1,fork
UNIX-CONNECT:/run/torrentd/api.sock`), which is a TCP port with every caveat
above.

`torrentctl` connects to `/run/torrentd/api.sock` whenever that socket exists
and no URL is configured for it; `--url unix:/other/path` (or
`TORRENTCTL_URL`, or `url` in its config file) names another one.

**A TCP port can be taken over while the daemon is down.** `[auth]` does not
close this gap: the default `http_listen` is a TCP port above 1024, so while
the daemon is stopped or restarting another local user can bind it, and the
next `torrentctl` call sends its bearer token (or login password) to that
listener — nothing authenticates the server end of a plain-HTTP loopback
connection. A unix socket in a directory only the daemon's user can write to
removes this risk: nobody else can create a file at its path. So does a port
below 1024, since an unprivileged user cannot bind it (unless the host lowers
`net.ipv4.ip_unprivileged_port_start`), but the daemon then needs
`CAP_NET_BIND_SERVICE`, and `deploy/torrentd.service` grants no capability
by default: add it to both `AmbientCapabilities=` and `CapabilityBoundingSet=`.
Otherwise, on a shared host, keep a restart short and do not run `torrentctl`
against a daemon you know to be down.

**A proxy in front of an unauthenticated daemon must strip `Authorization`.**
Without `[auth]` the daemon checks no credential, but it still reads the
header: one that is not a well-formed `Bearer` credential is answered `401`
on every operation, because a request carrying a credential nobody checked is
not an anonymous one. A proxy doing its own HTTP Basic login forwards that
`Basic` header by default, and every request through it then fails. Drop it
before forwarding — nginx `proxy_set_header Authorization "";`, Caddy
`header_up -Authorization`.

And exactly two, so `[auth]` **and** `allow_unauthenticated = true` together is
refused as well: the flag does nothing once `[auth]` is present, but it is the
line anyone reads to answer "does this daemon authenticate?", and a stale copy
of it answers no. Delete it when you add the section, which is what the sample
config tells you to do.

`http_listen` defaults to `127.0.0.1:8080`.

**Restart, not reload.** `[auth]`, `allow_unauthenticated`, `http_listen`,
`http_socket_mode`, `http_socket_group`, `trusted_proxies` and
`allowed_hosts` are read once, at startup: the session
store is built, the listener bound and the trusted-proxy and allowed-host sets
parsed before anything is served, and none of them can change under a live
server. Editing any of them and then
sending `SIGHUP` or calling `POST /v1/config/reload` logs

```
SIGHUP: change to non-reloadable field requires daemon restart; ignored
```

and leaves the running daemon exactly as it was. Use
`systemctl restart torrentd`.

That includes revoking a static token. A `[[auth.token]]` entry deleted from
the file keeps authenticating, with every scope it had, until the daemon
restarts; the reload's `202` and the `SIGHUP` say nothing else, and the only
trace is the warning above (`changed_field=auth`) and a second one naming the
token table. To revoke a leaked token, remove its entry and restart.

> **Bootstrapping order matters.** `--config` is required *before* any
> subcommand and is read first, so `hash-password` cannot run until a config
> file exists and parses. What it does *not* have to satisfy is the
> authentication posture: `hash-password`, `new-token`, the `pool` subcommands
> and observe-only `vpn check` construct no session and bind nothing, so they
> load a config the daemon itself would refuse to start from. `vpn check
> --bring-up` is not one of them — it raises a real tunnel on this host, so it
> takes the daemon's full check.
> Write the config with the `http_listen` the deployment actually needs and no
> `[auth]`, generate the values, add the `[auth]` section, then start.

```bash
torrentd --config /etc/torrentd/torrentd.toml hash-password
torrentd --config /etc/torrentd/torrentd.toml new-token --name prometheus --scopes metrics
```

That exemption is what makes a non-loopback deployment migratable at all. In
`deploy/compose.yaml` the daemon is reached by a *sibling container* — `proxy`,
over the compose network — so it binds `0.0.0.0` inside its namespace and a
loopback bind there would be a dead port. Having a routable bind it cannot
move, it cannot write `allow_unauthenticated = true` either — the opt-out on
a routable address is refused outright. Run the subcommands in a throwaway
container against the same config the service mounts:

```bash
podman compose -f deploy/compose.yaml run --rm torrentd hash-password
podman compose -f deploy/compose.yaml run --rm torrentd new-token --name ci --scopes read
# `docker compose … run --rm torrentd …` is the same command.
```

`run --rm` publishes no ports and starts no listener; the image's entrypoint
already carries `--config /etc/torrentd/torrentd.toml`, so the subcommand is
the only argument. Paste the output into the mounted config and
`compose up -d` as usual.

`hash-password` prompts twice, with the terminal's echo off, when stdin is a
TTY, and reads one line when piped. Ctrl-C at a prompt exits without
switching echo back on; run `stty echo` to restore it. `new-token`
prints the **token on stdout** and the **config stanza on stderr**, so
`new-token … > token.txt` captures only the secret. A static token starts
with `tdp_`.

There is no token-only mode: `[auth]` requires `password_hash`, or an OpenID
Connect provider with `password_sign_in = false` (§6b). Scopes are
`read` (safe methods), `write` (anything that mutates, and implies `read`) and
`metrics` (`/metrics` and nothing else). `/healthz` is always unauthenticated.

**Every API call is bearer-authenticated**: `Authorization: Bearer <token>`.
There are no cookies. The password is exchanged for a session token, which
starts with `tds_`, carries `read` and `write` — never `metrics` — and lasts
until it expires (`expires_at` in the response; `[auth] session_ttl_secs`,
60 seconds to 30 days, default 12 hours), is revoked with
`DELETE /v1/sessions/current`, or the daemon restarts. An open
`GET /v1/events` stream ends within a second of its session doing either.
A static token has no such call: `DELETE /v1/sessions/current` answers it
`409 not-a-session`, and it stops working only once its entry is removed and
the daemon restarted (a reload does not revoke it). Each `[[auth.token]]` needs a name and a token of its own: two entries sharing
either are refused at startup.
`GET /v1/sessions/current` describes whichever credential you present. The
examples on this page call it `$TOKEN`; either kind works:

```bash
TOKEN=$(curl -s -X POST localhost:8080/v1/sessions \
             -H 'content-type: application/json' \
             -d '{"password":"…"}' | jq -r .token)
```

A throttled attempt is refused with `429` and a `Retry-After` header (§6a).
`POST /v1/sessions` returns 409 `auth-not-configured` when the daemon is
running unauthenticated, rather than a 404 that would look like a missing
route. Every failure the API returns is an RFC 9457 problem
(`application/problem+json`); branch on its `type`, catalogued in
[`docs/api/problems.md`](api/problems.md). The API's conventions are in
[`docs/api/README.md`](api/README.md), and its contract is
[`docs/api/openapi.json`](api/openapi.json), which every daemon also serves at
`GET /v1/openapi.json`.

## 6a. Reverse proxy

torrentd does not terminate TLS and will not. An HTTP server's TLS
configuration is a thing to get wrong, there is no certificate handling here,
and there is a mature implementation one hop away. What the daemon does
provide is an origin that behaves correctly behind one: every response carries
`Cache-Control: no-store`, so nothing it serves lands in a shared cache, and
the real client's address is recovered from the proxy's headers as below.

[`deploy/Caddyfile`](../deploy/Caddyfile) and
[`deploy/compose.yaml`](../deploy/compose.yaml) are a working pair. The
contract is three headers:

| Header | What torrentd does with it |
| --- | --- |
| `X-Forwarded-For` | the client address, for the per-client throttle on `POST /v1/sessions` and the `client_ip` on its log lines |
| `X-Forwarded-Proto` | logged as `via_https` on the `session issued` line, and used for nothing else |
| `Forwarded` (RFC 7239) | `for=` supplies the client address where `X-Forwarded-For` is absent; `proto=` supplies the scheme where `X-Forwarded-Proto` is absent |

Each header is named here so that the stripping requirement below can be read
off the list. A proxy that emits only the standardised `Forwarded` is fully
supported: it can name its client and its scheme without sending either `X-`
header. Where both arrive, the `X-` header decides and `Forwarded` is the
fallback — an explicit `X-Forwarded-Proto: http` from the proxy is not
overridden by a `proto=https` the client may have sent.

**All are read only from a peer listed in `trusted_proxies`.** That key is
empty by default, and with it empty no forwarding header is read at all — the
socket's peer address is the client. Set it to the addresses your proxies
connect from and nothing else: anything in that list can claim to be any client.

Getting it wrong fails safe rather than open. An unset `trusted_proxies` means
no header is read and the socket's peer address is the client. Behind a proxy
that is the proxy's address for every request, so the login throttle behaves
as one shared bucket; on a **directly exposed** daemon it is the real client's
address, so the throttle keys per source IP — which is the better property,
because one attacker's failures no longer land in the same bucket as yours.
An IPv6 client is keyed by its /64, since one host is routinely handed a whole
/64 and would otherwise hold that many buckets.
Either way nothing becomes forgeable.

Above the per-client buckets sits one daemon-wide ceiling: at most ten
password verifications back to back, regaining one every three seconds,
however many addresses the attempts come from. The one exception is the
returning-client reserve described below: a client that has logged in
before can draw five more, regaining one every six seconds, once the
ceiling is spent. Without the ceiling a caller with many source addresses —
one routed IPv6 /64 supplies more than enough — would get a bucket per
address, and the Argon2 work and the guessing rate would scale with how many
they hold. With it, a `POST /v1/sessions` that would exceed the ceiling (and,
for a returning client, the reserve) gets `429`, with `Retry-After`, without running the KDF.

That ceiling can be kept spent, and it does not take many addresses. A
request the ceiling refuses costs its client nothing, so each address takes
its five attempts, sits out its thirty seconds, and comes back. Five
addresses (or IPv6 /64s) looping on a wrong password keep it spent
indefinitely; four let a login through every few minutes; and three that
take turns precisely come close, since three bursts of five every
forty-five seconds is exactly what the ceiling regains. That costs them
nothing but requests: the ~50 ms of Argon2 behind each attempt is spent by
torrentd, not by the caller, which is why the ceiling exists. What the
per-client key removes is the lockout by a caller with one address.

A client that has **logged in before** gets past a spent ceiling. Once its
address (or /64) has had a session issued since the daemon started, it can
draw on a reserve of five more verifications, regaining one every six
seconds, that only such clients can spend and only once the shared ceiling is
empty. So a browser or `torrentctl` you have already logged in from keeps
working through the loop above, and the daemon logs `login admitted from the
returning-client reserve` when it happens. The reserve is no help to an
address that has never logged in, or to any address after a restart, which
forgets them all; behind a proxy with `trusted_proxies` unset, every client
is the proxy's address, so the reserve is shared with whoever else comes
through it. Every caller on a unix socket counts as one client, so once any
of them has logged in, all of them share the reserve; the socket's own mode
and group already decide who may reach the login route.

**Keep a static `write` token as the break-glass credential.** A
`[[auth.token]]` entry with the `write` scope (§6) never touches
`POST /v1/sessions` or either budget, so it works however long the login
route is held. Store it where you can reach it when you cannot log in, and
use it with `torrentctl --token-file` (or `TORRENTCTL_TOKEN`) or as
`Authorization: Bearer`.

The proxy must **strip or overwrite client-supplied forwarding headers before
adding its own** — all three of the names in the table above, not just the two
`X-` ones. That is the only requirement torrentd places on it, and
[`deploy/Caddyfile`](../deploy/Caddyfile) is the worked example of meeting it:
`header_up X-Forwarded-For {remote_host}` and `header_up X-Forwarded-Proto
{scheme}` overwrite the first two with values Caddy computed, and `header_up
-Forwarded` removes the third outright. A proxy that strips only the two `X-`
names leaves `Forwarded` a client-controlled input arriving from a peer this
daemon believes.

**A proxy that sets only the `X-` names must still strip `Forwarded`.** This
is the part that is easy to skip, because such a proxy never sends
`Forwarded` and it is tempting to conclude it has nothing to do about it. It
does: where an `X-` name is **absent**, the client's `Forwarded` is what the
daemon reads. Send no `X-Forwarded-For` and a client's `for=` becomes the
throttle key and the `client_ip` on the failed-login line — a client that
chooses its own bucket, and writes whatever address it likes into your
security log. Send no `X-Forwarded-Proto` and a client's `Forwarded:
proto=https` is what `via_https` records; that misstates one log field and
changes nothing else.

That fallback is deliberate: it is what makes a proxy emitting only the
standardised `Forwarded` work at all, and that proxy is fully supported. The
price is that the fallback is live in every deployment that sets only some of
the three, and stripping the ones you do not set is what pays it.

**A chain of proxies is walked back to the client.** Every hop appends the
address it received the request from, so the forwarding header reads, left to
right, from the furthest hop to the nearest. When the socket peer is in
`trusted_proxies`, torrentd reads the address chain (`X-Forwarded-For`, or
`Forwarded`'s `for=` where `X-Forwarded-For` is absent) **right to left**:

1. Each element that is itself in `trusted_proxies` is a proxy, and is skipped.
2. The first element that is not is the client.
3. If every element is trusted, the client is the leftmost one.
4. An element that carries no readable address — empty, unparseable, an
   obfuscated `for=_hidden` or `for=unknown`, a `Forwarded` element with no
   `for=`, or a field line that is not UTF-8 — stops the walk, and the client
   is the trusted hop that wrote it (the socket peer, if that element was the
   last). Nothing to its left was vouched for by anyone you trust.
5. The walk skips at most 16 trusted hops. In a longer header, the element
   beyond them is the client whatever its address, and nothing further left
   is read.

An unspecified address (`0.0.0.0`, `::`) is never a trusted hop, whatever the
list holds, exactly as it is never a trusted socket peer.

So with a CDN in front of an ingress controller, list both — the CDN's
published edge ranges and the controller's addresses — and `X-Forwarded-For:
198.51.100.7, 104.16.0.5` from the controller resolves to `198.51.100.7`. A
client cannot get past this by writing its own entries: they sit to the left
of the address your outermost proxy appended for it, which is untrusted and
stops the walk first. List only the controller and the same request resolves
to the CDN edge, so every client behind that CDN shares one throttle bucket
and one `client_ip`.

The cost of listing a range is that every host in it is believed. A host
inside a trusted range that reaches the daemon directly can name any client,
and one that is the *client* of a proxy is walked past like a proxy. Keep the
range to what your proxies actually run on, and keep everything else in it
from reaching the API.

**Kubernetes.** The ingress controller's pod address is not fixed, so trust
the cluster's pod CIDR (and, behind a CDN, the CDN's ranges), for example
`trusted_proxies = ["10.42.0.0/16"]`. Every pod in that CIDR can then name any
client, so a NetworkPolicy must admit traffic to torrentd's API port **only
from the ingress controller's pods** — otherwise any workload in the cluster
picks its own throttle bucket and writes what it likes into `client_ip`. Set
`externalTrafficPolicy: Local` on the ingress controller's `LoadBalancer` or
`NodePort` Service: with the default `Cluster`, a node forwarding the
connection to a controller pod on another node rewrites its source address,
so the controller sees a node address instead of the client's and every
client shares whatever bucket that node's address keys.

A v4-mapped address is folded to its v4 form, so `::ffff:198.51.100.9` and
`198.51.100.9` are one client: one throttle bucket, one spelling in the log.
The fold runs on every path — the socket peer, an address a forwarding header
supplied, and both sides of a `trusted_proxies` entry — so you may write
either spelling in the trust list and mean the same host.

**A dual-stack `http_listen` is a supported posture.** `[::]:8080` binds both
families and reports every v4 client as `::ffff:a.b.c.d`; that is the reason
the fold exists, and it is why one host reaching the daemon directly and the
same host named through your proxy are one throttle bucket rather than two.
The default is still `127.0.0.1:8080`, and a non-loopback bind of either
family still requires `[auth]` (§6).

Each of these headers is a chain every hop appends to, so torrentd starts from
the *last* entry — the one the trusted proxy added — and walks left only past
hops it trusts, rather than reading the first, which is whatever the original
client chose to send. Whether your proxy appends by
extending the existing field line (nginx, Caddy) or by adding a second one
(HAProxy's `option forwardfor`) makes no difference: repeated field lines are
joined in order first, exactly as RFC 9110 §5.2-5.3 defines them. A proxy that
forwards client-supplied values intact is a proxy that cannot be trusted about
anything.

**The scheme is the exception, and it reads the whole chain.** "Which client
is this" is answered by walking back from the nearest hop past trusted ones
only; "was the original
request over TLS" is answered by **any** hop that says `https`, because TLS is
terminated at the edge and every hop behind it honestly reports plain HTTP. So
`X-Forwarded-Proto: https, http` — a TLS edge in front of a plain-HTTP inner
proxy — means the request *was* over TLS, and the `session issued` line
records `via_https = true`. Reading the last entry there would log a
deployment that really is TLS-fronted as plain HTTP.

`Forwarded`'s `proto=` is read under the same rule, so the same deployment
gets the same answer whichever name your proxies speak: `Forwarded:
proto=https, proto=http` and `Forwarded: proto=https, for=198.51.100.9` both
mean TLS, the second being the ordinary RFC 7239 shape where an inner proxy
appends only the client it saw because it terminated no TLS.

If the final element of the chain carries nothing readable the header is
unreadable, and unreadable is `false` however much `https` sits to its left —
that is the same readability rule the address arm uses, and it is what stops
an appending proxy's empty contribution promoting a client's earlier entry.

**What this rule gives up.** A client's own earlier `https` does win,
wherever your proxy appends rather than overwrites. Nothing in a request
distinguishes "TLS edge, then plain inner proxy, both honest" from "client's
forgery, then honest appending proxy" — they are the same bytes. The scheme
feeds only that one log field, so a forged `https` misstates the forger's own
`session issued` line and nothing else. Stripping what the client sent, which
this section already requires, removes that case entirely.

**The compose stack does not publish the API to the host.** `deploy/compose.yaml`
publishes only the BitTorrent ports on `torrentd` and 80/443 on `proxy`; the
API is reachable over the compose network, by the proxy, and nowhere else.
That is deliberate — a proxy fronting the daemon is the whole point of this
section — but it means `localhost:8080` is not an address on that deployment.
See §9 for what the first-run checks look like there.

One nginx-specific note: `proxy_buffering off` is required on `/v1/events`,
or the SSE stream arrives in one lump at timeout. Caddy streams by default.

## 6b. Sign in with an OpenID Connect provider

`[auth.oidc]` lets people sign in with a provider you already run, instead of
the shared password or beside it. Leave it out and nothing changes. It is
tested against a mock provider in the test suite and against no real one, so
try yours before you turn the password off.

**Register the daemon at the provider** as a client:

- Allow the authorization code flow with PKCE (`S256`). The redirect goes to
  `torrentctl` on the person's own machine: `http://127.0.0.1/callback`, on a
  port picked each time. A provider that follows RFC 8252 ignores the port of
  a loopback redirect; some want it registered with a wildcard.
- Allow the device authorization grant (RFC 8628) if people run `torrentctl`
  where there is no browser, such as over SSH.
- Have the ID token carry each person's roles as an array of strings in one
  top-level claim, often called `groups` or `roles`.
- Sign ID tokens with RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384
  or EdDSA. A token signed with a shared secret (HMAC) or not at all is
  refused.

**Then configure it:**

```toml
[auth]
password_hash = "$argon2id$..."        # may go once password_sign_in = false

[auth.oidc]
issuer             = "https://id.example.com"
client_id          = "torrentd"
client_secret_file = "/etc/torrentd/oidc-secret"   # leave out for a public client
request_scopes     = ["groups"]
roles_claim        = "groups"

[auth.oidc.roles]
"torrent-admins"  = ["write"]
"torrent-viewers" = ["read"]
```

| Key | Meaning |
| --- | --- |
| `issuer` | The provider's issuer URL, exactly as its `/.well-known/openid-configuration` spells it. `https`, or `http` on a loopback host. |
| `client_id` | The client you registered. |
| `client_secret_file` | A file holding the client's secret, readable by the daemon and nobody else. Read at each use, so a rotated secret needs no restart. Leave it out for a public client. |
| `request_scopes` | OAuth scopes to ask for beside `openid`, such as the one that puts the roles in the ID token. Default none. |
| `roles_claim` | The ID token claim with the roles. |
| `roles` | What each role may do: any of `read`, `write` (which implies `read`) and `metrics`. |
| `session_ttl_secs` | How long such a session lasts: 60 to 86400, default 3600. |
| `backchannel_logout` | Accept the provider's logout tokens, below. Default `false`. |

All of `[auth]` is read once, at startup: restart to apply it.

**Signing in.** `torrentctl` offers what the daemon has on: `Ctrl-O` signs in
with a browser on the same machine, and `Ctrl-D` shows a page and a code to
use on any device. A role with only `metrics` can scrape and nothing else: it
cannot use `torrentctl`, nor end its own session early.

**Access is denied unless a role grants it.** Someone with several mapped
roles gets the scopes of all of them. Someone with none, or whose claim is
missing or is not an array of strings, gets no session, and the log says
which it was. Roles are read at sign-in, so a change at the provider applies
from the person's next one.

**Someone removed at the provider keeps access until their session ends.**
That is at most `session_ttl_secs`, or at once with back-channel logout.
Set `backchannel_logout = true` and register
`https://<the daemon>/v1/oidc/backchannel-logout` as the client's
back-channel logout URI. The provider has to be able to reach it. When it
sends a logout token, every session of that person ends, and their open
event streams close about a second later; a token that names only one
provider session (`sid`) ends the sessions begun in it. Whether disabling or
deleting an account sends one is up to the provider, so check that yours
does. A logout token that never reaches the daemon ends nothing, unless the
daemon was down: a restart ends every session anyway.

**To turn the shared password off**, set `password_sign_in = false` under
`[auth]`. `POST /v1/sessions` then answers `403 password-sign-in-disabled`.
Static tokens keep working.

**When the provider is gone**, nobody new can sign in through it. Sessions
already issued last until they expire, static tokens keep working, and
torrents are not affected: the daemon starts and seeds without it. To get
back in:

- with the password still on, sign in with it; or
- use a static `write` token kept for this, as §6a says; or
- set `password_sign_in = true` with a `password_hash` (`torrentd --config …
  hash-password`) and restart. That needs only access to the host.

With `password_sign_in = false`, keep such a token or be sure you can reach
the host.

**The daemon talks to the provider itself**, over the host's own route and
not a profile's tunnel, and `HTTPS_PROXY` applies. With
`network_kill_switch = true` that route is closed to it: only a provider or
a proxy listening on loopback can be reached (§11).

Each sign-in is logged on `torrentd::auth` with the person's `sub`, the
provider's own id for them, and every request they make is logged with it.
No token, code or email is. A refused sign-in is logged with its reason, and
counted in `torrentd_auth_login_failures_total` as `oidc_refused`,
`oidc_throttled` or `oidc_unavailable`. Starting sign-ins is throttled like
password attempts (§6a), but on its own budget: neither can lock out the
other.

## 7. Limits and sysctls

The daemon sets none of these itself.

- **`LimitNOFILE`.** The sample config's `connections_limit = 10000` and
  `file_pool_size = 1000` will exhaust a default 1024-descriptor limit
  immediately. The systemd unit sets 65536 and the compose file matches; **a
  bare-metal run outside either gets nothing** and will hit `EMFILE`. The
  daemon warns at boot when the soft limit is below `connections_limit +
  file_pool_size + 32` per profile plus the API's 256-connection cap and 64
  for the process itself (the database, logs, listeners and the commands it
  runs), and a reload that raises `connections_limit` past that soft limit is
  refused: the key keeps its running value, the reload warns and counts under
  `config_reload_failures_total{stage="apply_settings"}`, and the rest of the
  reload still applies. A peer listener that runs out of descriptors accepting a connection
  keeps listening: libtorrent accepts again at once, disconnecting a peer and
  lowering `connections_limit` only while that limit is above 10 and a
  torrent has a peer to drop. The daemon counts every such failure in
  `listen_accept_errors_total{profile_id, errno="EMFILE"}` and logs a warning
  once per streak of them, a streak ending after 60 s with none. It is not a
  listen failure, so it neither stops a single-profile daemon nor raises
  `listen_failure_active`; a counter that keeps rising means the limit is too
  low for the load. Any other accept error stops that listener and is a
  listen failure. An API that runs out of descriptors accepting a connection
  keeps listening too: its open requests carry on, and it accepts again after
  10 ms, doubling to 1 s, logging a warning each time: `retrying failed
  accept` with `local_addr` (the server library's own line, on TCP and on a
  unix socket alike). That warning is the only
  signal: no metric counts it and the systemd status does not change, so
  search the journal for it when the API stops answering while the daemon
  still reports healthy. The daemon does not restart. The
  HTTP API draws on the same table and holds at most 256 connections; the
  next waits in the listen backlog. An HTTP/2 connection carries at most 16
  requests at once. It closes a connection that has not sent a whole
  request head within 10 seconds of being accepted, whatever protocol it
  speaks — one that sends no byte at all, or stops partway through the HTTP/2
  preface, included — and an HTTP/1 connection whose later request head takes
  more than 10 seconds. It closes an HTTP/2 connection that stops answering
  pings for 30 seconds, and sends `GOAWAY` to and closes one that has held no
  request in flight for 30 seconds however promptly it answers them; a
  `/v1/events` stream is a request in flight for as long as it runs. It
  answers `408` to a request whose
  body has not arrived and been answered within 30 seconds (300 for
  `POST /v1/torrents`). Adopting, creating a plan and applying one may run
  for minutes, so for them the 30 seconds bound only the body's arrival,
  and the work itself has no deadline. A `408` does not undo what the
  request already started: an add may still complete (a retry then gets
  `409` `torrent-exists`; re-read the torrent), and a pool verification's
  rechecks may still start. Every operation that takes a body checks the
  token from the request head, before it reads a byte of the body, except
  the ones that take none: `POST /v1/sessions`, `POST /v1/oidc/authorizations`,
  `POST /v1/oidc/sessions` and `POST /v1/oidc/backchannel-logout`. To any
  other, a request without a valid `write`
  credential is answered `401` or `403` at once, so it can neither hold a
  connection until the deadline nor make the daemon buffer its body. A body
  sent without `Content-Length` (chunked, or HTTP/2 without the header) is
  held in memory as it arrives, up to the operation's limit
  ([body limits](api/README.md#requests-and-responses)), so with `[auth]` configured only a
  credential holder can make the daemon spend that, beyond the 64 KiB a
  request to one of those four may carry. Without `[auth]`, any
  same-site caller is admitted as anonymous and can. Every idle connection is
  bounded, but a caller that opens 256 connections, sends nothing on them, and
  opens another as each is closed holds every API connection, and `/healthz`
  and `/metrics` stop answering while it does. The default loopback bind leaves
  that to callers who can already run code on the host; a
  non-loopback `http_listen` belongs behind the proxy of §6 with its own
  client idle timeouts (nginx `client_header_timeout`, Caddy
  `timeouts.read_header` and `timeouts.idle`, as `deploy/Caddyfile` sets
  them), which keep such connections from reaching the daemon. The proxy needs no body timeout
  of its own, since the daemon bounds every body; `deploy/Caddyfile` says
  why it sets none, and caps a body at the daemon's own largest limit.
- **`net.ipv4.conf.all.rp_filter = 2`** for `vpn` profiles. Sockets are source-bound
  to a tunnel IP, and strict reverse-path filtering drops the replies. The
  compose file sets it; the systemd unit does not, so set it yourself on
  bare metal. The kernel uses `max(conf/all, conf/<iface>)` per interface, so
  `all = 2` is sufficient on its own — but `all = 0` is *not* safe, because a
  tunnel interface created later inherits `conf/default` and may come up
  strict. `vpn check` reports both values and the effective mode, judging
  an interface it has not raised on `conf/default`, the value it will take.
  The daemon judges each `vpn` profile's interface the same way once its
  tunnel is up: an effective strict mode fails that profile, takes its
  tunnel down, logs the sysctl and the value to set, and sets
  `torrentd_profile_boot_failed{reason="rp_filter_strict"}` to `1`, which
  `TorrentdProfileBootFailed` pages on. A value it cannot read is logged as
  a warning and fails nothing. On the host, write it to a `sysctl.d` file so
  it outlasts a reboot, and load it:

  ```bash
  echo 'net.ipv4.conf.all.rp_filter = 2' | sudo tee /etc/sysctl.d/90-torrentd.conf
  sudo sysctl --system
  sysctl net.ipv4.conf.all.rp_filter          # net.ipv4.conf.all.rp_filter = 2
  ```

  In a Kubernetes pod, `net.ipv4.conf.*` is an unsafe sysctl, and a pod
  without it runs on the node's value, which is often strict. Allow it on
  the node (on k3s, `--kubelet-arg=allowed-unsafe-sysctls=net.ipv4.conf.*`)
  and set it in the pod's `securityContext`:

  ```yaml
  securityContext:
    sysctls:
      - name: net.ipv4.conf.all.rp_filter
        value: "2"
  ```

## 8. Start it

```bash
sudo install -m0644 deploy/torrentd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now torrentd
```

The unit is `Type=notify`: `READY=1` once the HTTP listener is bound,
`WATCHDOG=1` while the alert loop is making progress, `STOPPING=1` as the
shutdown begins, and `EXTEND_TIMEOUT_USEC` while a long boot or drain is
still running, so `TimeoutStartSec`/`TimeoutStopSec` bound a phase that has
stalled rather than one that is merely large. A boot is extended for as long
as it keeps getting further — the profiles' bring-up finishing, each resume
or torrent directory read, every 256 entries a scan gets through — and stops
being extended 15 minutes after its last such step, so a 100K-torrent scan on
slow storage is not cut off however long it takes. A stop is extended up to
the sum of its stages' own bounds. The watchdog ping is withheld if
the alert loop stops advancing or a batch writer thread dies - the checks
`/livez` makes (§9) - so a wedged daemon gets restarted rather than reported
healthy.

A configuration the daemon or `--check-config` refuses exits `78`
(`EX_CONFIG`); an operator subcommand such as `vpn check` keeps its own exit
statuses and exits `1` for a config it cannot load. The daemon's and
`--check-config`'s reason is a JSON line on stdout, in the shape of every later
log line, with `error.kind` set to `config_refused`; a usage error the daemon
refuses exits `2` the same way with `usage`, a logger that cannot be
installed exits `70` with `tracing_init_failed`, and an async runtime that
cannot be built (a thread or memory limit hit at start) exits `70` with
`runtime_build_failed`. Operator subcommands keep
their human stderr. The unit's
`RestartPreventExitStatus=78` leaves it stopped with the reason as the last
journal line rather than restarting it every five seconds. That directive reads
only the main process's exit status, so the unit has no `ExecStartPre`
`--check-config`: the daemon makes the same checks as it starts, and a refusal
from an `ExecStartPre` would be restarted every five seconds regardless. A
stop runs the
HTTP drain (10 s; a client that holds on past it is cut off and the exit is
still `0`), lets pool work finish its current step (up to 20 s), drains resume
data (`shutdown_drain_secs`), then closes the sessions, takes the tunnels
down, and removes the kill switch last.

Uncomment `AmbientCapabilities=CAP_NET_ADMIN` and
`CapabilityBoundingSet=CAP_NET_ADMIN` for a deployment **with** a `vpn`
profile; they are only needed to manage tunnels. A deployment without one
takes the unit as shipped, which grants no capability and bounds the set to
empty. A `vpn` profile or `network_kill_switch = true` under a unit that
grants no `CAP_NET_ADMIN` exits 78 at boot, naming the two directives.
`sudo -u torrentd torrentd --check-config` judges its own capabilities, which
`sudo` does not give the unit's; pre-flight such a config as the unit runs it:

```bash
sudo systemd-run --pipe --wait -p User=torrentd \
  -p AmbientCapabilities=CAP_NET_ADMIN -p CapabilityBoundingSet=CAP_NET_ADMIN \
  /usr/bin/torrentd --config /etc/torrentd/torrentd.toml --check-config
```

**Signals:** `SIGHUP` reloads the six keys the
[README lists as reloadable](../README.md#http-api); every other key takes a
restart.
`SIGTERM` pauses every session, which sends each tracker, HTTP or UDP, its
`stopped` announce; drains resume data (`shutdown_drain_secs`, default 60s);
persists session state; closes each session once its `stopped` announces are
answered or 5 s (libtorrent's `stop_tracker_timeout`) have passed; brings
tunnels down; and exits.

`POST /v1/config/reload` does what `SIGHUP` does, over HTTP, for a caller that
has no way to signal the process — a container without `kill`, or a remote
client.

```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" localhost:8080/v1/config/reload
```

| Status | Meaning |
| --- | --- |
| `202` | Accepted. The reload runs asynchronously; watch the journal for its result. A request made while another reload is running is queued behind it and also gets `202`. It is also the answer when every change in the file needs a restart, and a reload never applies a restart-only key — among them `[auth]` (including a removed `[[auth.token]]`), `allow_unauthenticated`, `http_listen`, `trusted_proxies` and `allowed_hosts`. |
| `409` | `reload-pending`: a reload is already queued and has not started. The queue, which `SIGHUP` shares, holds one reload, and the queued one reads the file as it stands when it runs, so this request adds nothing to it; a `SIGHUP` sent then is likewise folded into it. |
| `503` | `reload-unavailable`: the daemon is shutting down, or was built without the reload channel wired up. |

It needs a token with the `write` scope — a session token has it — where
`[auth]` is configured (§6); `read` and `metrics` tokens are refused with 403
`insufficient-scope`. Under `allow_unauthenticated` the header is not needed. It reloads exactly what
`SIGHUP` reloads, and reports the same warnings for a `[[profile]]` field that
changed and cannot be applied without a restart: the Safety Rule 7 warning
(`profile identity change requires daemon restart`) where the field is an
identity — the network block, `identity` (with a custom one's
`peer_fingerprint` and `user_agent`) — and the
ordinary non-reloadable-field warning where it is not: `upload_rate_limit`,
`download_dir`, `download_rate_limit`, `download_free_space_reserve`,
`allowed_tracker_domains`, `allowed_tracker_urls`, and the two store
directories. The field name is on the event either way, and never its value.

The store directories are in the second group because nothing a tracker reads
is not an identity, and no announce or handshake carries where a profile keeps
its files. They are still not reloadable — the stores are opened once at
startup — but pointing a profile at its files is routine configuration, and
the privacy warning is the line an alert rule watches for an account's identity
changing under a live session.

**Reloading on a changed file:** with `config_watch = true` the daemon needs
neither `SIGHUP` nor the API. It watches the config file's directory with
inotify, and once the directory has been quiet for half a second (five at most,
however busy it is) and the file's bytes differ from the ones it last read, it
runs the same reload `SIGHUP` does, with the same validation, warnings and
`torrentd_config_reload_failures_total`. That is what a Kubernetes ConfigMap
or Secret mount needs: kubelet updates one by swapping a `..data` symlink, and
sends no signal. The key itself is read once, at startup. The watch starts
once the profiles are up; an edit made while the daemon was starting is
reloaded then, as one. The watch does not see a file that is a symlink to
somewhere outside its directory changing, nor a file bind-mounted on its own
(as `deploy/compose.yaml` mounts it) edited from outside the container; reload
those as above. A watch that cannot be set up, or stops, is logged at `WARN`
and counted at `stage="watch"`, and the daemon carries on reloading on
`SIGHUP` and the API.

Whatever starts it, a reload that finds a restart-only key changed sets
`torrentd_config_restart_pending{key}` to 1, and `TorrentdConfigRestartPending`
fires once it has stayed so for 30 minutes: the file says one thing and the
daemon runs another until a restart, or until the file is edited back and
reloaded ([metrics.md](../deploy/metrics.md#config-reloads)).

### On the compose stack

[`deploy/compose.yaml`](../deploy/compose.yaml) runs the daemon from the
image `deploy/Containerfile` builds, behind Caddy, which terminates TLS
(§6a). Every command runs from the repository root; `docker compose` takes
the same arguments as `podman compose`.

1. **Write the config the stack mounts**, `deploy/torrentd.toml` (git ignores
   it). Create it before anything else: a bind mount of a file that does not
   exist mounts an empty directory in its place.

   ```bash
   cp deploy/torrentd.sample.toml deploy/torrentd.toml
   ```

   In it, set `http_listen = "0.0.0.0:8080"`, since `proxy` reaches the
   daemon over the compose network and a loopback bind inside the container
   is a dead port; uncomment `trusted_proxies = ["172.28.0.2"]`, the address
   `compose.yaml` pins `proxy` to; and delete `allow_unauthenticated = true`,
   which a non-loopback bind refuses. The rest of the sample's paths are the
   ones the stack mounts.
2. **Name the site.** In [`deploy/Caddyfile`](../deploy/Caddyfile), replace
   `torrentd.example.com` with the name the host answers to. Caddy fetches a
   certificate for it, so that name must resolve to this host and ports 80
   and 443 must reach it.
3. **Create the payload directory** for the container's uid, as §4 shows for
   rootful and rootless engines.
4. **Generate the credentials** and add them to `deploy/torrentd.toml` as an
   `[auth]` section (§6, and the bottom of the sample), with a `metrics` token
   if a Prometheus will scrape through the proxy:

   ```bash
   BUILDAH_FORMAT=docker podman compose -f deploy/compose.yaml build
   podman compose -f deploy/compose.yaml run --rm torrentd hash-password
   podman compose -f deploy/compose.yaml run --rm torrentd new-token --name prometheus --scopes metrics
   ```

   `BUILDAH_FORMAT=docker` keeps the image's health check. It is the
   `HEALTHCHECK` in `deploy/Containerfile`, which curls
   `localhost:8080/readyz` every 30 s, and it lives only in a Docker-format
   image: podman builds the OCI format by default, which has no field for it,
   and drops it with the warning `HEALTHCHECK is not supported for OCI image
   format`. `mise run container` builds Docker format for the same reason;
   `docker compose build` and the published release image keep it already.
   An image built without it has no health status at all, so nothing marks
   the container unhealthy.

5. **Start it**, and check it from inside the container (§9):

   ```bash
   podman compose -f deploy/compose.yaml up -d
   podman compose -f deploy/compose.yaml exec torrentd curl -s localhost:8080/healthz
   curl -s https://<your host>/healthz
   ```

A `vpn` profile in this container needs the `cap_add` line, the `devices`
line for an OpenVPN profile, and the `/etc/wireguard` volume that
`compose.yaml` carries commented. It runs as the image's uid 1000, so the
kill switch can run beside it; the next section says how.

### In a container

The image's `/usr/local/bin/torrentd` carries the file capability
`cap_net_admin+p` (`deploy/Containerfile`). That is how a `vpn` profile and
`network_kill_switch = true` run together in a container: the daemon stays
the unprivileged uid the kill switch matches on, and still holds the
`CAP_NET_ADMIN` its tunnels and its nftables table need. At boot it raises
the capability to effective, and hands it as an ambient capability to each
`ip`, `wg`, `nft`, `openvpn` and `kill` it runs, and to no other process. A
Kubernetes pod running the image needs this `securityContext` on the
container:

```yaml
securityContext:
  runAsUser: 1000
  runAsGroup: 1000
  capabilities:
    drop: [ALL]
    add: [NET_ADMIN]
  allowPrivilegeEscalation: true
  readOnlyRootFilesystem: true
```

- **`runAsUser: 1000`.** The kill switch confines the daemon's own uid to
  loopback and its tunnels, and refuses uid 0, whose rule would drop every
  root-owned socket in the pod's network namespace. 1000 is the uid the image
  owns its state directories as.
- **`capabilities: {drop: [ALL], add: [NET_ADMIN]}`.** `add` puts
  `CAP_NET_ADMIN` in the container's bounding set, which is the most a file
  capability can grant: without it the daemon holds nothing. For a non-root
  uid, `add` alone grants nothing effective, which is why the file
  capability is there. `drop: [ALL]` leaves `CAP_NET_ADMIN` as the only one.
- **`allowPrivilegeEscalation: true`.** `false` sets `no_new_privs`, under
  which the kernel ignores file capabilities, and the daemon holds nothing.
  Kubernetes defaults it to `true`, except where a `restricted` Pod Security
  Standard or a policy engine sets it `false`; set it explicitly so neither
  does. compose's `security_opt: [no-new-privileges:true]` is the same
  setting and has the same effect.
- **`readOnlyRootFilesystem: true`.** The image runs on a read-only root
  when it is given the writable paths below, and nothing else.

#### Writable paths

The daemon writes to these and nowhere else; `deploy/Containerfile` keeps
the same list beside the directories it creates:

| Path | Holds | Mount |
| --- | --- | --- |
| `/var/lib/torrentd` | The state directory, `resume_dir`'s parent: the resume and `.torrent` stores, `registry.db`, `pool.db`, each profile's session state, `last_shutdown.json`, the single-instance lock, and the WireGuard and OpenVPN link records | A persistent volume |
| `/data/torrents` | `default_save_path` and any `[pool]` root: the payload, and `<root>/.torrentd-trash` | A persistent volume |
| Each profile's `download_dir`, where one is set | What the profile downloads. The marker file in it is yours to create, once, on the volume | A persistent volume |
| `/tmp` | SQLite's temporary files (large sorts, statement journals), which it puts in the first writable of `/var/tmp`, `/usr/tmp` and `/tmp` | `tmpfs`: an `emptyDir` with `medium: Memory`, or compose's `tmpfs:` |

A `unix:` `http_listen` also needs its directory writable. Logs go to
standard output, and `tini`, `ip`, `wg` and `nft` write nothing. The config
and `/etc/wireguard` are only read, so a ConfigMap and a Secret serve them.
[`deploy/compose.yaml`](../deploy/compose.yaml) runs the image this way
(`read_only: true`), and `mise run image-check` boots it with exactly these
mounts.

#### PID 1

The image's `ENTRYPOINT` runs `tini -s -- torrentd`, so tini is PID 1 and
compose's `init: true` and podman's `--init` are not needed. tini forwards
`SIGTERM` and `SIGINT` to the daemon, exits with the daemon's status (a
refused config still exits `78`), and reaps every orphaned process, such as
the child `openvpn --daemon` forks away from. A daemon that was PID 1 itself
would leave each such orphan a zombie, and a zombie OpenVPN reads as gone
to the daemon's own teardown. `-s` makes tini a subreaper too, for an engine
that puts its own init at PID 1 instead.

#### Image labels

The image carries the OCI labels `org.opencontainers.image.source`,
`.version`, `.revision` and `.licenses`. A release image's version and
revision are its release's tag and commit; a local build reads `dev` and
`unknown` unless `--build-arg VERSION=… --build-arg REVISION=…` says
otherwise.

An OpenVPN profile also needs the host's `/dev/net/tun` in the container,
and a WireGuard profile needs the host kernel's `wireguard` module, which a
container cannot load itself (`modprobe wireguard` on the host).

The capability is checked before any profile comes up. Where a `vpn` profile
or the kill switch is configured and `CAP_NET_ADMIN` is not permitted, the
daemon exits 78 and names the two ways to grant it: this `securityContext`,
and the unit's `AmbientCapabilities=` (§8). The same boot preflight then
checks that the kernel has WireGuard (its `wireguard` generic-netlink family
is registered, asked without raising a link), that `nft list tables` runs
when the kill switch is on, and that `/dev/net/tun` exists for an OpenVPN
profile. A kill switch whose `nft` does not run fails the boot before any
tunnel is raised. A profile whose tunnel the host cannot carry is failed
with a reason that starts `preflight wireguard_kernel:` or
`preflight tun_device:`: that is the profile's `failure_reason` in
`GET /v1/profiles/{id}` and the `reason` on the boot's log line, and
`torrentd_profile_boot_failed` is `1` for it, with `reason="other"`.
`reason="rp_filter_strict"` is the one failure labelled on its own: the
tunnel came up on an interface whose reverse-path filter is strict (§7).
`torrentd --check-config` and
`torrentd vpn check` report the same verdicts, run in the same container.

## 9. First-run checks

These address the daemon directly, so they are written for a deployment that
publishes the API — the systemd path of §8, and any run bound to loopback.

```bash
curl -s localhost:8080/healthz            # {"heartbeat_age_secs":0,"kill_switch_dns_exempt":false,"ok":true,"profiles":1,"profiles_failed":0,"profiles_fenced":0}
curl -s -H "Authorization: Bearer $TOKEN" localhost:8080/v1/status | jq   # counts by phase, rates, peers
curl -s -H "Authorization: Bearer $METRICS_TOKEN" localhost:8080/metrics | head   # torrentd_* series
```

With `[auth]` configured, `$TOKEN` is any `read` credential (§6) and
`$METRICS_TOKEN` a static token with the `metrics` scope — a session token
never has it. Without `[auth]`, drop the headers.

**On the compose stack there is no `localhost:8080`** — §6a explains why — so
run the same checks from inside the container, or through the proxy:

```bash
docker compose exec torrentd curl -s localhost:8080/healthz
curl -s https://your.host/healthz         # through `proxy`, once TLS is up
```

The daemon answers three probes, none of which needs a credential or checks
the `Host` header:

- `/livez` asks whether the process is wedged, which a restart fixes. It
  answers 503 only when the alert loop's heartbeat is older than 15 seconds
  (`alert_loop_stalled`), a batch writer thread - the one that writes resume
  data - has died (`batch_writer_dead`), or the async runtime's tick - a task
  that stamps the time twice a second - is older than 2 seconds, so its
  scheduler or timer is starved (`runtime_stalled`), and its body's `failed`
  names which. It never fails for a fenced, offline or failed profile, or for
  no session at all: those are not fixed by a restart, and a fence holds until
  an operator lifts it (operations.md, "Recovering a fenced profile").
- `/readyz` asks whether the daemon should take traffic; the rest of this
  section is its report.
- `/healthz` is `/readyz` under its older name, kept so scripts, the
  `HEALTHCHECK` of images built before it moved to `/readyz`, and existing
  probes keep working.

`profiles` is the number of **live** sessions, and `profiles_fenced` is how
many of those the VPN monitor has fenced. `profiles_failed` is how many
configured profiles never got a session at all — a tunnel that did not come up
at boot — and is reported in every response, so an account that is dark from
the start is visible in the payload rather than only in the startup log.

`/readyz` (and `/healthz`) returns 503 with one of four reasons:

| `reason` | Meaning |
| --- | --- |
| `starting` | The boot has not finished: a torrent it loaded has not reached the state map yet. It stops after ten minutes even if one never does. |
| `no_sessions` | No session is up, because every configured profile failed to come up. |
| `alert_loop_stalled` | The alert loop stopped advancing for 15 seconds. |
| `all_profiles_fenced` | Every live profile is fenced: its tunnel is down and its torrents are paused. With any failed profiles, that is every configured profile out of service. Some-but-not-all stays **200** — the remaining profiles are still serving — with the count in `profiles_fenced`. |

`kill_switch_dns_exempt` is true while the kill switch lets the daemon's DNS
out to the resolvers kill_switch_dns_servers names, outside the tunnels (§11,
"In a cluster"), so tracker hostnames are visible to them. It never makes the
daemon unready.

Confirm settings actually applied rather than trusting the config parsed:

```bash
curl -s -H "Authorization: Bearer $METRICS_TOKEN" localhost:8080/metrics | grep torrentd_libtorrent_
```

(Compose: `docker compose exec torrentd curl -s -H "Authorization: Bearer
$METRICS_TOKEN" localhost:8080/metrics | grep torrentd_libtorrent_`.)

Then add one torrent and watch it reach `seeding` in `/v1/status`:

```bash
curl -s -X POST localhost:8080/v1/torrents \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d '{"profile_id":"acct_a","save_path":null,"source":{"kind":"magnet","uri":"magnet:?xt=urn:btih:…"}}'
```

`source` may instead be `{"kind":"server_path","path":"…"}` for a `.torrent`
on the daemon's host, or `{"kind":"metainfo","data":"<base64 .torrent>"}`;
`save_path: null` uses `default_save_path`.

A `.torrent` added this way, or found in a profile's `torrent_dir` at boot
with no resume file beside it, is hashed before it seeds. A payload that is
absent, truncated or still being copied ends `incomplete`, never announced as
complete, and stays there, since a torrent added this way never downloads. Put
the payload in place, then `POST /v1/torrents/{infohash}/recheck`. To fetch the
payload from peers instead, the profile must name a `download_dir` (§5) and the
add must carry `"download": true`
([api/README.md](api/README.md#downloading)).

That first check waits its turn. The daemon bounds hash checks at
`[pool] max_concurrent_verify` (`4` without `[pool]`) at once, adoptions,
rechecks and the disk-error retry's checks included, so the torrent is added
`paused`, and the daemon's check queue resumes it once a slot is free; it
shows `checking` from then for as long as reading the payload takes. A
directory of thousands of `.torrent` files, or a script adding them, is
checked a few at a time. The torrent is recorded in `check_holds.json` in the
state directory until its check ends, so a restart loads it paused and
queues it again rather than leaving it paused for good. Pausing it while it
waits takes it out of the queue; resuming it by hand starts its check at
once. A magnet's check once its metadata arrives is not bounded: libtorrent
starts it as the metadata lands ([import.md §7](import.md#7-monitoring-the-queue)).

`POST /v1/torrents/{infohash}/recheck` answers `202`, and the torrent shows
`checking` from the moment its check starts until it ends. Each check
disconnects the torrent's peers until it ends. The recheck is queued, not
started, `[pool]` or not, and a queued recheck shows the torrent's old phase
until the check queue starts it: the queue starts it once a slot is free,
within the same bound, so a script that rechecks every torrent does not hash
them all at once. `GET /v1/pool` counts a queued recheck in
`verify_queue_depth` until it starts and `verify_in_flight` while it hashes,
as `torrentd_pool_verify_queue_depth` and `torrentd_pool_verify_in_flight`
do, and as `torrentd_check_queue_depth` and `torrentd_checks_in_flight` do
with or without `[pool]`; asking again for a torrent already queued or
checking adds nothing. The queue starts it only while the profile is on the
network, and drops it, counted in `torrentd_pool_recheck_dropped_total`,
where the torrent was removed or paused while it waited or libtorrent
refused to start it. A restart drops the queued rechecks that had not
started. For a torrent that is paused or has no metadata yet, libtorrent is
asked at once; a paused torrent's check starts when it is resumed.
`torrentd_checks_started_total` counts every check started, by `source`.

### Probes: Kubernetes and the systemd watchdog

In Kubernetes, give each probe the route that asks its question:

```yaml
startupProbe:          # covers the boot: scans, then `starting`
  httpGet: { path: /readyz, port: 8080 }
  periodSeconds: 10
  failureThreshold: 180      # 30 minutes; raise it for a very large library
livenessProbe:         # restarts only a wedged process
  httpGet: { path: /livez, port: 8080 }
  periodSeconds: 10
  timeoutSeconds: 5
  failureThreshold: 3
readinessProbe:        # takes it out of rotation, fenced or starting
  httpGet: { path: /readyz, port: 8080 }
  periodSeconds: 10
  failureThreshold: 1
```

The API does not listen until the boot's scans are done, so for a large
library the startup probe sees refused connections for a while and then
`starting` while the loaded torrents reach their sessions; `starting` ends at
the latest ten minutes after the API comes up. Size `failureThreshold` for the
whole of that, since the kubelet kills a container whose startup probe never
passes. Never point `livenessProbe` at `/readyz` or `/healthz`: every profile
fenced makes them answer 503, and the restart that follows undoes the fence.
`timeoutSeconds` matters for `/livez`: a runtime wedged too hard to run its
handler gives no answer at all, which the kubelet counts as a failure. With
`network_kill_switch` on, the kubelet's probes need the API carve-out (§11,
"In a cluster").

Under systemd there is no probe: the unit's `WatchdogSec=60s` is the liveness
check. The daemon pings the watchdog while `/livez`'s heartbeat and batch
writer checks pass, and withholds the ping once either fails, so systemd
restarts a wedged process; it never withholds it for a fenced profile.
Outside systemd, with no `NOTIFY_SOCKET`, nothing pings and nothing restarts
a wedged daemon except a probe of `/livez`.

### Monitoring: Prometheus alerts and a Grafana dashboard

`deploy/` ships what a Prometheus and a Grafana you already run need; neither
is part of the compose stack.

- [`deploy/metrics.md`](../deploy/metrics.md) names every series `/metrics`
  can hold, with its labels, its type, and when it first exists. Start there
  when writing a query of your own.
- [`deploy/prometheus/torrentd.rules.yml`](../deploy/prometheus/torrentd.rules.yml)
  is the alert rules. Add it to `rule_files` in `prometheus.yml`, and scrape
  the daemon under `job_name: torrentd`, which `TorrentdDown` matches on. The
  scrape authenticates with a `metrics`-scoped token (§6).
- [`deploy/dashboard.json`](../deploy/dashboard.json) is the dashboard: in
  Grafana, **Dashboards → New → Import** and upload it, or drop it into a
  provisioned dashboards directory. It asks for no datasource at import; pick
  the Prometheus one from its `Prometheus` selector. Five rows — Fleet, Disk,
  Durability, VPN, Pool — every panel filtered by the `Instance` selector, and
  every panel on a per-profile series by the `Profile` selector too; the
  Pool row's series are all daemon-wide.
  The VPN row is empty for a `host` profile, and its port-forward panels are
  empty for any profile without NAT-PMP.

Two alerts stand in for probes you would otherwise have to run yourself.
`TorrentdUnready` fires when every configured profile either got no session
at boot or is fenced, which is when `/healthz` answers 503 `no_sessions` or
`all_profiles_fenced`; its third 503, `alert_loop_stalled`, is
`TorrentdAlertLoopStalled`. `TorrentdKillSwitchOff` is `info`: it notes that
every profile is vpn-backed and `network_kill_switch` is still off. Silence it
where that is intended, as it must be for an OpenVPN profile (§11, drill 6).

`mise run test-alerts` checks the rules with `promtool` and runs a fixture per
alert; it needs podman or docker.

### Traces: OpenTelemetry over OTLP

Every span the daemon opens at INFO or above (an HTTP request's, an engine
call's under `op`, a pool step's) has an OpenTelemetry trace id and span id,
and every JSON log line inside one ends with them:

```json
{"timestamp":"…","level":"INFO","message":"…","target":"torrentd_engine::real","span":{"op":"add_torrent","name":"add_torrent"},"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7"}
```

They are there with nothing exported, so a log query can already group one
operation's lines by `trace_id`. A line outside any span has neither key.

Every API request runs in a span named `request`, carrying its
`request_id` (the response's `X-Request-Id`), `method`, `route` template,
`status`, and caller (`principal`: `session`, `token` or `anonymous`, and a
static token's `token_name` or, for someone an OpenID Connect provider signed
in, their `sub`, never the token). Work the request hands to
another task or thread stays inside it, so an engine line an adoption causes
has the request's `trace_id`. Every line inside a request also has its
`request_id` as a key of its own, just before `trace_id`, however deep the
span it was logged in, so the id a client quotes finds them all. Work that
outlives its request, such as a `DELETE`'s pool release deferred behind a
scan, runs in a trace of its own, linked to the request's, and keeps the
request's `request_id`. The `server error response` line a 5xx writes runs
outside the request's span, so it names `request_id` and `trace_id` as
fields. A request carrying a W3C `traceparent` joins the caller's trace, and
every response returns its own `traceparent`.

The spans each layer opens, by name, to search for in the log's
`span.name` or in Tempo. INFO spans are logged and exported; DEBUG spans
appear only with `log_level = "debug"` and are never exported. Nothing
that runs once per torrent on a recurring path opens an INFO span, so a
10K-torrent daemon's trace volume does not grow with its torrents.

| Layer | Span | Level | Fields |
| --- | --- | --- | --- |
| HTTP API | `request` | INFO | `request_id`, `method`, `route`, `status`, `principal` |
| Startup | `startup`, and under it `startup.fs_check`, `startup.instance_lock`, `startup.table_lock`, `startup.preflight`, `startup.release_wireguard`, `startup.release_openvpn`, `startup.stale_kill_switch`, `startup.profiles`, `startup.pool_open`, `startup.listen_check`, `startup.resume_scan`, `startup.torrent_dir_scan`; then `startup.http_bind` | INFO | |
| Reload | `reload`, one trace per reload | INFO | `trigger` (`request`, `watch`, `boot_catch_up`), `path` |
| VPN monitor | `vpn_monitor.check`, one trace per profile per poll, linked to the long-lived `vpn_monitor` | INFO | `profile_id`, `vpn_iface`, `verdict` (`up` or the fence reason) |
| Port-forward monitor | `port_forward_monitor.renew`, one trace per renewal, linked to the profile's long-lived `port_forward_monitor` | INFO | `profile_id`, `rebound`, `next_in_s` |
| Host tools | `external_command` | INFO | `program`, `command` (redacted), `timeout_s`, `duration_ms`, `exit_status`, `error` |
| Pool | `pool.scan`, `pool.scan_root`, `pool.scan_library`, `pool.match`, `pool.drift`, `pool.plan`, `pool.plan_prepare`, `pool.plan_finish`, `pool.adopt`, `pool.apply` | INFO | `root`, `kind`, `plan_id`, `infohash`, `profile_id`, `refused` |
| Pool apply steps | `pool.apply_step`: INFO for a relocate's move, DEBUG for each delete | INFO / DEBUG | `plan_id`, `step`, `op`, `src`, `outcome`, `error` |
| Check queue | `check_queue.verify_outcome` | INFO | `infohash`, `outcome` |
| Check queue | `check_queue.tick`, `check_queue.admit` (`kind`: `adoption`, `recheck`, `add`), `pool.adopt_plan` | DEBUG | `infohash`, `profile_id`, `depth`, `in_flight` |
| Pool index (SQLite) | `pool_store.<operation>` (`pool_store.transaction`, `pool_store.torrent`, `pool_store.set_step_status`, …) | DEBUG | `infohash`, `plan_id`, `step`, `root_id` |
| Assignment registry (SQLite) | `registry.open` (under it `registry.open_db`, and `registry.import` for a JSON import), `registry.assign` (under it `registry.insert`), `registry.remove` (under it `registry.delete`); a lookup, served from memory, opens none | DEBUG | `infohash`, `profile_id`, `path`, `file`, `entries`, `imported` |
| libtorrent FFI | `ffi.<call>` (`ffi.add_torrent`, `ffi.torrent_statuses`, `ffi.pop_alerts`, `ffi.save_resume_data`, …) | DEBUG | `infohash`, `duration_us` |
| Engine | one span per engine call, named for it, with `op` | INFO | `op`, `infohash` |

A failed operation records its error on its span: as `error`, `refused` or
`outcome`, or as an event logged inside it. A host tool that failed (could
not start, timed out, or exited non-zero where its caller needed a zero
exit) is also logged at WARN, target `torrentd::vpn::exec`, with its stderr
redacted and cut at 512 bytes (withheld where the tool was fed stdin, which
may hold a private key), and counted in
`torrentd_external_command_failures_total{program}`;
`torrentd_external_command_duration_seconds{program}` times every run, and
`TorrentdExternalCommandFailures` alerts on a failure.

A `[telemetry]` section exports the spans themselves over OTLP. It is off by
default and restart-only; `deploy/torrentd.sample.toml` lists its keys and the
`OTEL_EXPORTER_OTLP_*` variable each falls back to. Pointing it at Grafana
Alloy, which forwards to Tempo:

```toml
[telemetry]
otlp_endpoint = "http://127.0.0.1:4318"   # http/protobuf; /v1/traces is appended
```

```alloy
otelcol.receiver.otlp "default" {
  http { endpoint = "127.0.0.1:4318" }
  grpc { endpoint = "127.0.0.1:4317" }
  output { traces = [otelcol.exporter.otlp.tempo.input] }
}

otelcol.exporter.otlp "tempo" {
  client { endpoint = "tempo:4317" }
}
```

Straight to Tempo, which has an OTLP receiver of its own, is
`otlp_endpoint = "http://tempo:4317"` with `protocol = "grpc"`. For a
collector that wants credentials (Grafana Cloud's OTLP gateway), put them in
a `headers_file` of `name=value` lines readable by the daemon's user alone,
not in the TOML. To join logs to traces in Grafana, give the Loki data
source a derived field on `"trace_id":"(\w+)"` linking to the Tempo data
source, and Tempo's trace-to-logs setting a `{job="torrentd"} |= "${__span.traceId}"`
query.

What is exported, and what is not:

- Spans and the events logged inside them, at INFO and above, each held to
  the redaction every log line gets: a tracker credential reaches the
  collector no more than it reaches the journal. `service.name` is
  `torrentd`, `service.version` the build's; `resource_attributes` and
  `OTEL_RESOURCE_ATTRIBUTES` add the rest.
- `sample_ratio` keeps that share of new traces (default all of them); a span
  under a sampled parent is kept with it. Unsampled spans still have ids in
  the log.
- Nothing waits on the collector. Spans queue in a bounded buffer that drops
  when full, and each export is bounded (10 s for http/protobuf,
  `OTEL_EXPORTER_OTLP_TIMEOUT` for grpc). A failed export drops its batch,
  counts in `torrentd_telemetry_export_errors_total`, and logs a WARN under
  `torrentd::telemetry` at most once a minute, with `held_back` counting the
  failures it did not log. On a stop, the spans still queued are exported
  after the resume drain, for at most 5 s more; `TimeoutStopSec=120s` covers
  it.
- With `network_kill_switch`, the daemon's egress is loopback and its tunnels
  only, so the collector has to be on loopback: Alloy on the host, or a
  sidecar in the same pod. An exporter pointed anywhere else fails every
  export, and the counter says so.
- Operator subcommands (`pool …`, `vpn check`, …) export nothing; their log
  lines carry ids all the same.

### Checking the VPN on its own

`vpn check` runs the VPN pre-flight without constructing a session, so "does
my VPN configuration work" can be answered before "does my seeding setup
work".

```bash
torrentd --config /etc/torrentd/torrentd.toml vpn check
torrentd --config /etc/torrentd/torrentd.toml vpn check --profile acct_a --json
torrentd --config /etc/torrentd/torrentd.toml vpn check --egress 1.1.1.1:53
```

| Flag | What it adds |
| --- | --- |
| `--profile ID` | Check one profile instead of every configured profile. The bare form checks every `vpn` profile and reports each `host` profile as `skip`, since it has no tunnel to check; a `skip` does not change the exit status. |
| `--json` | Emit the report as JSON instead of the human table. |
| `--egress IP:PORT` | Send a DNS query from a socket bound to the tunnel address and require a reply. Without it the check confirms the tunnel has an address, not that anything leaves through it. |
| `--bring-up` | Raise a tunnel that is not already up, check it, and lower it again. The only option that changes the host, and **the only one that needs `CAP_NET_ADMIN`** — see below. |
| `--as-uid UID` | Render and dry-run the kill-switch ruleset for this uid instead of this process's own. |

Exit status: `0` clean, `1` any check failed, `2` nothing failed but at least
one check could not be performed — an unreadable sysctl, a `wg` probe that
failed. A caller that treats only `0` as success gets the strict reading; one
that accepts `0` and `2` gets "nothing is known to be broken". `--bring-up` cut
short by a signal exits `130` (SIGINT) or `143` (SIGTERM), whatever the checks
before it said and whether or not the tunnel could be lowered: the
`bring_down` line says that.

A check that *nothing this invocation could be given would settle* is reported
`[?cap]` and does **not** raise the status to `2`. Counting it would make `2`
the normal answer on a host where nothing is wrong, and the distinction the
exit code carries would mean nothing. Two things land in that class:

- **A missing `CAP_NET_ADMIN`**, which is the common one and the one the marker
  is named for. The daemon holds it and an operator shell usually does not, so
  `wg show <iface> latest-handshakes` and `nft --check`'s kernel validation are
  routinely refused on a healthy host.
- **The `kill_switch_uid` mismatch.** `--as-uid` names a uid the invoker is not
  by definition, and nothing here can observe which user the daemon runs as, so
  no argument, privilege or configuration settles it. Raising privileges only
  moves the problem: as root the subject becomes `0`, which fails outright.

Each line says which of the two it is. They are still printed, and the `--json`
report marks them with `"needs_capability": true`. An `unknown` a different
input *would* settle — an unreadable sysctl, a `wg` probe that failed for a
reason other than permission — still raises the status to `2`.

**No host change, and nothing deleted.** The default path reads state and
writes none. It interacts with a running daemon in at most two ways. For an
OpenVPN profile, the `handshake` line connects to the management socket of the
`openvpn` the daemon spawned, sends `state`, reads the answer and sends
`quit`; that changes nothing in `openvpn`, but it is the same socket the
health monitor's own liveness probe uses, for the length of one exchange
bounded the way the monitor bounds its own. The other is the NAT-PMP check,
which asks the gateway for a mapping with the daemon's own short lease and
leaves that lease to expire. In Proton's form, NAT-PMP's delete removes
*every* mapping the tunnel address holds for a protocol; with
`port_forward_mapping = "listen_port"` it removes that port's mapping. Either
includes the daemon's own, so the client this command negotiates with issues
no delete on any branch, not even the one that tidies a UDP mapping the
gateway put on an unexpected port. The request goes out from
the same NAT-PMP client identity the daemon uses, with the same ports, so a
gateway that keys a mapping by client, internal port and protocol, as RFC 6886
has it, renews the daemon's mapping and makes no second one. The netns suite
runs the check beside a live daemon against two that do, the fake in Proton's
form and miniupnpd on the `listen_port`: nothing the daemon or a connected peer
can see changes. A provider's gateway that keys them otherwise may hand out a
second port; nothing here tests one. `--bring-up` is the exception
that changes the host: it skips an interface that already exists and lowers
again only what it was observed to have raised, because lowering a live
profile's tunnel fences that profile ([Recovering a fenced
profile](operations.md#recovering-a-fenced-profile)). SIGINT and SIGTERM end it
early and lower what it raised all the same: at once while it waits for the
gateway or for `--egress`, and otherwise once the command under way, or an
OpenVPN tunnel's bring-up, ends. One the command was started ignoring, as
`nohup` and a script's `&` have it, stays ignored. A SIGKILL leaves the tunnel
standing. An `openvpn` that made no link before its bring-up timed out is
stopped too. One that a daemon started for the same interface in the meantime
is left running, and the `bring_down` line then fails. That line passes once
the link, or that `openvpn`, is gone, fails while it stands, and is `unknown`
where that could not be read.

**`--bring-up` needs `CAP_NET_ADMIN`.** It raises a WireGuard link exactly as
the daemon does, with `ip` and `wg`, and routes it by source address; run it
under `sudo`, or as a user holding the capability. Without the flag the
command changes nothing and needs no privilege at all, which is the form worth
automating.

**It reports the health monitor's own verdict.** The `route` line is the
monitor's route probe, asked the way the monitor asks it:
`ip route get 1.1.1.1 from <tunnel address>`, then
`ip route get 2606:4700:4700::1111 from <address>` from each global IPv6
address on the device, must each leave by the tunnel device, and the line
names the first that does not. The `health` line is what the monitor's
judgement — the same function, on the address, route and handshake just
observed — would decide about the profile. For an OpenVPN profile the
`handshake` line is the monitor's liveness probe for it: `openvpn`'s own
`state`, asked over the management socket the daemon gives the `openvpn` it
spawns (`openvpn-<iface>.mgmt` in the state directory, beside its pid file).
`CONNECTED` passes; any other state — `RECONNECTING` once its server stops
answering, while the tun device keeps its address — fails, naming it, since
the monitor fences the profile `disconnected` once `openvpn` stays out of
`CONNECTED` past `vpn_handshake_max_age_secs`. The `health` line, judging
one sample with no run of polls behind it, still passes there; the
`handshake` line carries the failure. A socket nothing answers on is a
`skip`: an interface no `openvpn` of the daemon's (or `--bring-up`'s) is
running on has none, and a user other than the daemon's cannot reach it, so
run as the daemon's user. A socket that answered and then failed is
`unknown`. The `kill_switch_ruleset` line
dry-runs the exact script boot hands to `nft -f`, rendered by the same
function, over the tunnel addresses, listen ports and peer endpoints it can
read; a tunnel that is not up has none of them to read, and the line says
which tunnel's accept or exemption it had to leave out.
`--egress` asserts that the route to its destination leaves by the tunnel
(`egress_route`) before it trusts a reply: a round trip that went out of the
physical interface proves nothing about the tunnel, so it is not attempted.
The tunnel address is IPv4, so an IPv6 destination fails `egress_route` as an
address-family mismatch; give it an IPv4 one.

**Run it as the daemon's user** where you can, so the `wg` probes describe the
process that will actually run them. The kill-switch pair is the one place
that is not enough: with `sudo` (which `--bring-up` usually needs) pass
`--as-uid` so the ruleset is rendered and dry-run for the daemon's uid rather
than root's. The `kill_switch_uid` line itself still reports `unknown`
whenever the invoker is not the uid named — nothing here can observe which
user the daemon runs as — while the ruleset below it is validated for the uid
you gave either way. The exception is uid `0`, which fails whoever asks,
because the kill switch refuses to install for root unconditionally.

**What a pass establishes**, for a WireGuard profile with
`port_forward = "natpmp"`, depends on what the invocation could reach. Each
line below names the capability it needs; anything marked `[?cap]` in the
report was *not* established, and a `0` does not carry it.

| A pass establishes | Needs |
| --- | --- |
| the tunnel config is readable | nothing beyond read access to it |
| `wg` and `ip` are executable | nothing — it is a binary-presence probe, and says nothing about the configuration |
| the interface holds an IPv4 address | nothing |
| a packet from that address would leave by the tunnel device | nothing — `ip route get` needs no privilege |
| the effective `rp_filter` for that interface is not strict | nothing |
| the gateway hands out a forwarded port when asked over the tunnel | a live tunnel and a live gateway; this is the strongest thing the command does. `port_forward` is the TCP mapping and the lease it was granted; `port_forward_udp` fails where UDP was not mapped to the same port, though the daemon would run on TCP alone |
| the latest handshake is inside `vpn_handshake_max_age_secs` | **`CAP_NET_ADMIN`.** Without it `wg show <iface> latest-handshakes` is refused, the check reports `[?cap]`, and a `0` says nothing about handshake liveness |
| `nft --check` accepts the ruleset boot would install for the uid given | **`CAP_NET_ADMIN`.** Without it `nft` cannot initialise its netlink cache and the check reports `[?cap]`. A ruleset that does not *parse* is still reported as a failure without the capability, because nftables parses before it touches netlink |
| the uid named is the one the daemon runs as | nothing establishes this. `--as-uid` names a uid the invoker is not, and no process here can observe the daemon's; the line reports `[?cap]` and does not colour the status |

So on the invocation this page recommends — the daemon's user, in an operator
shell without `CAP_NET_ADMIN` — a `0` carries the first five rows and not the
last three. That is materially less than "the VPN is working", and it is the
honest content of a pass.

**What it does not.** It does not establish that any port is reachable from
the public internet — there is no inbound test — nor that the port a session
ends up announcing is the one tested, since boot negotiates its own. It takes
one sample of the handshake and one negotiation: a profile whose first
negotiation succeeds and whose renewals all fail passes. And with `--egress`
it proves a round trip from the tunnel address, not the identity of the exit.

To check the exit address itself, ask something that reports it:

```bash
curl --interface wg-acct-a -s https://api.ipify.org; echo
```

### Day one: WireGuard behind the kill switch

One ordered sequence, for a host running the packaged unit, from nothing to
a WireGuard account seeding behind the kill switch. Each step points at the
section that explains it; none can be skipped. The account here is `acct_a`
on `wg-acct-a`. Run the steps before anything is seeded through the
profile.

1. **The user, the binary and the capability.** Create the dedicated user
   and the directories as §4 does: the kill switch matches the daemon's uid,
   so no other process may share it, and it refuses uid 0. Install the unit
   (§8) without starting it, and in `/etc/systemd/system/torrentd.service`
   uncomment `AmbientCapabilities=CAP_NET_ADMIN` and
   `CapabilityBoundingSet=CAP_NET_ADMIN`. Install `iproute2`,
   `wireguard-tools` and `nftables` (§1).
2. **The WireGuard config.** Put it at
   `/etc/wireguard/wg-acct-a.conf`, the one path a profile on `wg-acct-a`
   accepts (§5), and keep it to what the daemon applies itself (§11, drill
   6, step 3): `PrivateKey` in the file, no `PreUp`, `PostUp`, `PreDown` or
   `PostDown`, `Table` absent or `auto`, and
   `AllowedIPs = 0.0.0.0/0` (plus `::/0` for IPv6). A `DNS` line is ignored.
   (`Table = off` works only for a link raised by root before the daemon,
   which the daemon adopts.)
   `PersistentKeepalive = 25` keeps the handshake fresh on a quiet profile
   (§11, drill 5). Each account needs its own tunnel address and its own
   server (`Endpoint`); see [Account isolation](#account-isolation). Then
   let the daemon's group read it:

   ```bash
   sudo chgrp torrentd /etc/wireguard /etc/wireguard/wg-acct-a.conf
   sudo chmod 0750 /etc/wireguard
   sudo chmod 0640 /etc/wireguard/wg-acct-a.conf
   ```

   For tracker lookups through the tunnel, raise the link as root before the
   daemon instead, with the hooks [Tracker lookups through a
   tunnel](#tracker-lookups-through-a-tunnel) gives; the daemon adopts it.
3. **The profile and the switch.** A daemon with the kill switch carries
   `vpn` profiles only: a `network = "host"` profile beside it is refused, and
   so is an OpenVPN one. Host profiles, and OpenVPN accounts, go in a second
   daemon under a user of its own (§11, drill 6, "Two daemons in one network
   namespace"). In `/etc/torrentd/torrentd.toml`:

   ```toml
   http_listen         = "unix:/run/torrentd/api.sock"
   allow_unauthenticated = true          # or [auth]: §6
   network_kill_switch = true

   [[profile]]
   id                      = "acct_a"
   network                 = "vpn"
   vpn_type                = "wireguard"
   vpn_config              = "/etc/wireguard/wg-acct-a.conf"
   vpn_interface           = "wg-acct-a"
   listen_port             = 6891        # or port_forward = "natpmp": step 9
   identity                = "honest"    # or "custom": §5, Client identity
   allowed_tracker_domains = ["tracker.example.com"]
   ```

   beside the required keys of §5. The unix socket keeps the API to the
   socket's group (§6); a TCP `http_listen` works too, with `[auth]` on a
   shared host.
4. **Reverse-path filtering.** Write and load the `sysctl.d` file of §7, so
   `net.ipv4.conf.all.rp_filter` is `2` now and after a reboot.
5. **Validate the file as the unit runs the daemon.** As root it would judge
   uid 0 and refuse the kill switch, and under `sudo -u torrentd` it would
   lack the unit's `CAP_NET_ADMIN` and exit 78; this gives the daemon's user
   the unit's grant (§8):

   ```bash
   sudo systemd-run --pipe --wait -p User=torrentd \
     -p AmbientCapabilities=CAP_NET_ADMIN -p CapabilityBoundingSet=CAP_NET_ADMIN \
     /usr/bin/torrentd --config /etc/torrentd/torrentd.toml --check-config   # config OK
   ```

6. **Raise the tunnel once, by hand.** `--bring-up` raises it exactly as the
   daemon will, checks it, and lowers it again; it needs `CAP_NET_ADMIN`, so
   it runs under `sudo`, and `--as-uid` dry-runs the kill-switch ruleset for
   the daemon's uid rather than root's:

   ```bash
   sudo torrentd --config /etc/torrentd/torrentd.toml vpn check --profile acct_a \
        --bring-up --egress 1.1.1.1:53 --as-uid "$(id -u torrentd)"
   ```

   Exit `0` is a pass. The `kill_switch_uid` line reads `[?cap]` here by
   design ("Checking the VPN on its own" above). Anything that fails is
   fixed before the next step.
7. **Start the daemon**, and check the tunnel again as the daemon's user,
   against the link the daemon now holds. This form changes nothing and is
   the one to automate:

   ```bash
   sudo systemctl enable --now torrentd
   sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml vpn check \
        --profile acct_a --egress 1.1.1.1:53
   ```

8. **Confirm the switch is armed.** The table stands, named for the daemon's
   uid, with one accept line pairing the tunnel's address with its
   interface and a `udp sport` exemption for the tunnel's own transport
   (§11, drill 6):

   ```bash
   sudo nft list table inet "torrentd_ks_$(id -u torrentd)"
   curl -s --unix-socket /run/torrentd/api.sock http://localhost/metrics \
     | grep -E '^torrentd_kill_switch_(active|table_present) '
   ```

   Both gauges read `1`: `torrentd_kill_switch_active` says the daemon
   installed the table, and `torrentd_kill_switch_table_present` that the
   last 30-second check found it intact. Over TCP, `GET /metrics` takes a
   `metrics` token (§9). With the alert rules loaded (§9, "Monitoring"),
   `TorrentdKillSwitchGone` fires while the first reads `1` and the second
   `0`, and `TorrentdKillSwitchLost` for a loss the next check's reinstall
   repaired, which the first never sees. Then
   confirm the exit address is the provider's, not the host's:
   `curl --interface wg-acct-a -s https://api.ipify.org`.
9. **On Proton, with a forwarded port.** Generate the WireGuard config with
   *NAT-PMP (Port Forwarding)* on, for a P2P server, and set
   `port_forward = "natpmp"` with no `listen_port` (§5, "ProtonVPN"); the
   gateway defaults to Proton's `10.2.0.1`. Step 6's `vpn check` then also
   asks the gateway for a port. Every Proton WireGuard config gives the
   tunnel `10.2.0.2/32`, so a second Proton account goes in a daemon of its
   own, in its own network namespace, with a config for a different server.

Only then add torrents, or adopt a library into the profile
([`import.md`](import.md)).

## 10. Migrating a pool from another client

The full runbook, per client (qBittorrent, Deluge, Transmission, rTorrent),
with what each refusal means and what to keep afterwards, is
[`import.md`](import.md). The short version follows.

Point `library_dir` at the other client's state directory and scan. The
walkthrough — what qBittorrent's `BT_backup` holds, which sidecar hints are
read, and why you copy it somewhere scratch first — sits beside the key it
configures, in
[`deploy/torrentd.sample.toml`](../deploy/torrentd.sample.toml). Note that
`library_dir` may not sit inside a managed root — the daemon refuses that
config, because nothing in the library claims those files and a delete plan
would treat them as orphans.

```bash
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool scan      # index + match
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool status    # summarise
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool check     # what changed since
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool orphans   # unclaimed bytes
```

Run them as the daemon's user. Run as root, `pool scan` creates `pool.db`
(and `registry.db`, with `import_legacy_registry` set) owned by root, and the
daemon, which opens both at boot, then fails to start.

The CLI and the daemon share one SQLite file. `pool scan` holds its write lock
for the whole scan, which would fail every daemon write meanwhile, so it runs
only against a stopped daemon: beside a running one, scanning or idle, it
refuses with `… is open in another process`, and a daemon started during a
CLI scan fails to start, with `the pool index is locked by another process`,
until the scan ends. With the daemon up,
rescan through `POST /v1/pool/scan`. `pool status`, `pool check` and
`pool orphans` run beside the daemon. Then adopt, always dry-run first:

```bash
curl -sX POST localhost:8080/v1/pool/adoptions \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d '{"profile_id":"acct_a","dry_run":true,"selector":{"kind":"subtree","root_id":1,"path":"movies"}}'
```

`profile_id` is required: adoption hands every matched torrent to one
profile's session, and the daemon will not pick one for you. The selector may
instead name torrents directly, as
`{"kind":"infohashes","infohashes":["…"]}`.

Every adopt, dry run included, first runs the drift check over the torrents it
selected: it stats each file a `matched` or `shared` torrent claims and marks
the torrent `drifted` if any changed or vanished since the scan. The fast path
seeds on the previous client's word that the payload is complete, and the index
only rules out files that changed size; a file re-encoded or corrupted at the
same size since the scan would otherwise seed as complete and serve bad pieces.
A drifted torrent is queued for verification instead, so a dry run that moves
torrents from `fast_path` to `queued_for_verification` compared with an earlier
one is reporting payload that changed underneath it. You do not need to run
`pool check` first for this; it remains the way to check the whole pool,
adopted torrents included.

Set `dry_run` to `false` to adopt for real:

```bash
curl -sX POST localhost:8080/v1/pool/adoptions \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d '{"profile_id":"acct_a","dry_run":false,"selector":{"kind":"subtree","root_id":1,"path":"movies"}}'
```

On the compose stack, prefix this with `docker compose exec torrentd` or send
it through the proxy — §9 again.

## 11. Drills worth doing once, before you trust it

On a scratch pool, not your real one.

1. **Restart with resume data.** Start, add torrents, `systemctl restart`.
   They should come back seeding without re-hashing, and unpaused.
2. **`kill -9`.** Resume files are written temp → fsync → rename → fsync-dir, so
   the previous file survives a partial write. The fsync-dir step is best
   effort: on a filesystem that refuses to fsync a directory the write still
   succeeds, and the daemon logs `directory fsync failed` once per directory,
   until it next syncs, and counts every failure in
   `torrentd_dir_fsync_errors_total`. A `kill -9` does not depend on that step; a power loss
   does, and can revert such a directory's renamed files to their previous
   version or remove them. Each torrent's first resume
   file is written as soon as the session adds it; after that, changes are
   saved by the 30-minute sweep. On restart every torrent the session had
   added should come back, with nothing lost beyond its state at the last
   sweep. An adoption still waiting in the verify queue was never added; the
   queue is kept in `pool.db`, and the boot queues it again, so
   `torrentd_pool_verify_queue_depth` picks up where it was and the adoption
   is not counted in `torrentd_profile_unloaded_registry_torrents`.
3. **A delete is refused against a stale index.** Add a torrent through the API
   with a `save_path` inside a managed root, then try a `delete_orphans` plan
   over that path. It must refuse, naming the info-hash: claims are written
   by the matcher, so the index cannot prove anything about a torrent it has
   not placed. This is derived from what the daemon owns - every loaded
   torrent, every registry assignment and every queued adoption - so
   restarting the daemon does not clear it, and neither does a profile that
   failed to come up: its torrents are still owned while no session holds
   them. A rescan clears it only for a torrent whose `.torrent` is in the
   library; an API-added one needs its `.torrent` copied there first, its
   payload moved out of the root, or its removal. Add the same torrent with
   a `save_path` outside every root instead, and the plan applies: a
   torrent a session holds whose payload cannot reach the plan's root
   never blocks it.
4. **Mutations are off.** Without `allow_mutations = true`, `POST
   /v1/pool/plans` and `DELETE /v1/torrents/{infohash}?delete_files=true` both
   answer 403 `mutations-disabled`.
5. **Pull a tunnel down** (`ip link delete <iface>`). Within 30s the
   profile should pause its torrents, report `vpn_down`, and refuse adds and
   resumes with 409 until you bring the tunnel back and set the profile
   online ([Recovering a fenced
   profile](operations.md#recovering-a-fenced-profile)). It must not lift
   the fence itself.

   A poll on which `ip` itself cannot run — the daemon out of file
   descriptors, or `ip` stalled past its 10 s timeout — is not a lost
   address. The monitor logs `address probe unavailable` at warn with the
   error, sets `torrentd_profile_vpn_addr_probe_ok` to 0, and leaves the
   verdict to the handshake check (the route probe needs the address, so it
   is not asked either, and `torrentd_profile_vpn_route_probe_ok` reads 0).
   An `ip` killed by a signal, such as the OOM killer, counts as one that
   could not run. Setting a fenced profile online on such a poll keeps
   the fence: lifting it needs the bound address seen on the interface.
   One such poll fences nothing, but three in a row on which the address or
   route probe could not run, or the handshake probe while the profile has
   traffic to carry — or whose probes did not return within 20 s — fence the
   profile with reason `probe_unavailable`, since it is then seeding with no
   check in force. `GET /v1/profiles` reports it as the profile's
   `fence_reason`, as it does every fence's reason. Three kill-switch checks in a row
   that `nft` cannot answer fence every vpn profile the same way, until a
   check finds the table in force again. Each profile is probed at once with
   the others, so one hung `ip` delays no other profile's verdict.

   **Then take its route away and leave the tunnel up.** Each poll also asks
   the kernel where a packet from the tunnel address would go
   (`ip route get 1.1.1.1 from <tunnel address>`) and fences the profile
   when the answer is not `dev <iface>` — the state a firewall reload or
   another VPN client leaves when it flushes the rules, where the address and
   the handshake still look healthy. On a scratch host, with the daemon up:

   ```bash
   sudo deploy/drill/route-fence.sh <iface> <profile_id>
   ```

   `<profile_id>` is the id of the vpn profile `<iface>` belongs to (or set
   `PROFILE_ID`); the script reads only that profile's series. The script deletes only that tunnel's `from <address> lookup <table>`
   rules — not the whole rule list, which would take the host's own routing
   with it — waits up to one poll plus a grace, and exits 0 once
   that profile's `torrentd_profile_vpn_fenced_total{reason="route_mismatch"}` has risen (the
   log says `VPN tunnel unhealthy` with `reason=route_mismatch`). Set
   `METRICS_URL` and `METRICS_TOKEN` if `/metrics` is not on
   `127.0.0.1:8080` or needs the scrape token. Afterwards, restore the
   rules (or restart the tunnel) and set the profile online, as [Recovering
   a fenced profile](operations.md#recovering-a-fenced-profile) describes.

   What can leave by the physical interface before the fence trips depends
   on the socket and on whether the kernel lets the daemon bind a socket to a
   device (`SO_BINDTODEVICE`, which needs `CAP_NET_RAW` before Linux 5.7;
   the unit grants only `CAP_NET_ADMIN`). Outgoing TCP peer connections are
   bound to the tunnel device (`outgoing_interfaces`). Outgoing uTP and UDP
   tracker announces are sent from the listen sockets, and HTTP tracker
   connections are bound to their device; the session listens on the tunnel
   device (`<iface>:<port>`), on every address it holds, so those are bound
   to the tunnel device too. Where the device binding takes, that traffic
   keeps leaving by the tunnel. Where it is refused, libtorrent binds the
   socket to the address alone, for TCP as for the listen sockets. The
   traffic then follows the routing table. From the tunnel's IPv4 address it
   can leave by the physical interface, with that source address, until the
   next poll fences the profile. The route probe asks from each global IPv6
   address on the device as well, so a lost `ip -6 rule` fences the profile
   the same way, but a listen socket on an IPv6 address that is bound to no
   device still stops the daemon, as a wrong device does (below). On such a kernel, a tunnel that
   holds an IPv6 address runs only once the unit grants `CAP_NET_RAW` or the
   address is dropped from the tunnel's config. With
   `network_kill_switch = true` the kill switch drops this traffic.

   A socket bound to the **wrong** device is a different case. A device
   binding overrides policy routing, so its traffic leaves by that device
   whatever the rules say. The route probe asks the routing table
   (`ip route get … from <tunnel address>`), so it still answers
   `dev <iface>` and never fences. That is why the session names the device
   and not the address: libtorrent binds a socket named by address to the
   first interface whose network holds it. A LAN whose network covers the
   tunnel address (a `10.0.0.0/8` LAN beside Proton's `10.2.0.2/32`) would
   win, and `ss -tulnp` would show `10.2.0.2%eth0`. The daemon also checks
   every listen socket a vpn session opens against the kernel, as it comes
   up and after each NAT-PMP rebind. At boot that check runs before the
   scans load any torrent, and again every 256 torrents the scans load and
   at the end of each profile's scan, on each socket any vpn session
   reported since, whichever profile is being scanned: a socket on the
   wrong device fails the boot, and so does a vpn session that reports no
   listen outcome within 30 s of every profile being up. A socket bound to any device but the
   profile's `vpn_interface` stops the whole daemon, whatever other
   sessions are up. It logs `a listen socket is not held to the profile's
   tunnel device`, closes that profile's listen sockets and then pauses its
   session, so nothing more (its `stopped` announces included) leaves by
   that device during the shutdown drain, and exits non-zero. A socket on an
   IPv6 address bound to no device does the same. A socket on an IPv4
   address bound to no device is logged as a warning and left to the route
   probe. So is a listen endpoint at which the daemon finds no socket, which
   it logs as `found no socket of this process at a listen endpoint`. A check
   that cannot run (the daemon cannot read its own sockets) stops the daemon
   too.

   A WireGuard tunnel that comes up and **never handshakes** — a wrong key,
   a dead endpoint — is fenced with `reason=no_handshake` once it has gone
   `vpn_handshake_max_age_secs` with unpaused torrents in its profile and no
   handshake. The clock runs only while the profile has a torrent that is not
   paused (or stopped on an error): WireGuard handshakes on the first packet
   sent into the tunnel, and an empty or fully paused profile sends none. A
   poll whose handshake probe could not run leaves the clock where it was.

   A tunnel that has handshaked is fenced with `reason=handshake_stale` when
   its latest handshake is older than `vpn_handshake_max_age_secs` **and**
   it has sent something that nothing answered for longer than that: its
   profile has a torrent that can send, and since a poll that saw the link's
   sent bytes grow (`wg show <iface> transfer`) its received bytes have not.
   A healthy peer answers whatever the link sends, and on a session older
   than two minutes the first thing sent is a handshake, so on a working
   tunnel the received bytes grow within seconds. An empty, fully paused or
   offline profile's handshake ages without limit, because nothing is sent
   to renew it, and says nothing about the tunnel. Neither does a quiet
   one's: a seed in a swarm of seeds, with no peer connected and announces
   30 minutes apart, sends nothing between announces, and its handshake
   ages with its sent bytes flat, and an announce the tunnel answers stops
   the clock it starts at the next poll.

   A poll whose transfer probe could not run logs `wireguard transfer probe
   unavailable` at warn and sets `torrentd_profile_vpn_transfer_probe_ok`
   to 0, which `TorrentdTransferProbeUnavailable` alerts on after 5 minutes.
   One or two failed polls in a row are a grace: the clock reads as the last
   reading left it. From the third in a row the fence fails safe, whether or
   not an earlier poll read the counters: the threshold runs from the first
   poll that saw a torrent
   there that can send, capped at the handshake's age, as if every such
   profile sent, so a quiet seed may then be fenced `handshake_stale`. A
   later poll that reads the counters again judges on them as before.
   `PersistentKeepalive = 25` in
   the `[Peer]` section of the profile's WireGuard config keeps the
   handshake inside the default 180 s either way, at the cost of a packet
   every 25 s. The daemon applies the config as written (`wg setconf`) and
   adds no keepalive of its own.

   An OpenVPN tunnel whose server stops answering keeps its device, its
   address and its routes (`--persist-tun`) while `openvpn` reconnects, so
   the address and route checks still pass. Each poll the monitor also asks
   `openvpn` for its state over the management socket the daemon gives it,
   `<state dir>/openvpn-<iface>.mgmt`, and fences the profile with
   `reason=disconnected` once every poll for longer than
   `vpn_handshake_max_age_secs` has found it anything but `CONNECTED`. The
   state does not depend on traffic, so an idle profile is fenced as a busy
   one is. `openvpn` leaves `CONNECTED` only when its `ping-restart` timer
   fires, which needs the server to send pings: a provider config with
   `keepalive` on the server, or `ping` and `ping-restart` pushed, as
   commercial providers' are. Without one, `openvpn` never notices a dead
   server, and neither does the monitor. A dead tunnel is then fenced within
   `ping-restart` + `vpn_handshake_max_age_secs` + 60 s (two polls) + 20 s
   (the probe timeout): 320 s with a 60 s `ping-restart` and the default
   threshold. A poll that cannot reach the socket logs `openvpn state probe
   unavailable` at warn, and three in a row fence `probe_unavailable`. On
   recovery, see [operations](operations.md#recovering-a-fenced-profile).
6. **Kill switch.** With `network_kill_switch = true`, `nft list table inet
   torrentd_ks_<uid>` (`<uid>` is the daemon's, `id -u torrentd`) should show egress confined to loopback and the tunnel
   interfaces for the daemon's uid, one line per tunnel address pairing it
   with its own interface:
   `meta skuid <uid> ip saddr <tunnel address> oifname "<iface>" accept`.
   The addresses are read off the live link when the switch is installed,
   and again before each of its checks (below):
   its first IPv4 address, which a tunnel with none fails the install for,
   and each of its global IPv6 addresses, paired the same way with
   `ip6 saddr`. A session listens on its tunnel device, so it listens and
   announces on every address the device holds, IPv6 included. So a packet
   from one profile's address that the routing table sends out of another
   profile's tunnel — its per-source `ip rule` lost or shadowed by another
   tool — is dropped rather than leaving with the other account's exit
   address. The daemon's IPv6 egress from any other address, a link-local
   one included, is dropped. A link whose IPv6 addresses cannot be read is
   paired for IPv4 only, with a warning, and its IPv6 traffic dropped.
   Setting it with no `vpn` profile, or
   beside any `host` profile, is a startup error, not a warning: the ruleset
   matches the daemon's uid and cannot tell a host profile's traffic from a
   leak, so that profile would send nothing while reporting itself healthy.
   Run host profiles in a separate daemon without the switch. **So is running
   as root**: `meta skuid 0` would drop every root-owned socket on the host —
   the package manager, the NTP client, sshd's replies. The daemon refuses to
   install it rather than take the host off the network.

   **Two daemons in one network namespace need separate uids.** The layout
   above — a WireGuard daemon with the switch, and a host-profile or OpenVPN
   daemon without it — is two units, each with its own `User=`. The table is
   named for the uid it confines, `torrentd_ks_<uid>`, and every daemon
   removes only its own uid's: at a boot with the switch off, at shutdown,
   and in `net-cleanup` (run by root, `net-cleanup` acts for the owner of the
   state directory). So the daemon without the switch leaves the other's
   table standing however often it boots, restarts or stops. Two daemons
   under one uid would share one table, and the ruleset could not tell their
   traffic apart anyway: one's boot or stop would remove the other's switch.
   So the second is refused. Every daemon holds the abstract unix socket
   `@torrentd_ks_<uid>` for its life, taken at startup right after
   `torrentd.lock` and before anything touches the table, whatever its state
   directory and whether or not its switch is on; a second daemon of the same
   uid in the same network namespace finds it bound and exits `78` with
   `… holds the abstract unix socket @torrentd_ks_<uid>` and the holder's pid,
   which `RestartPreventExitStatus=78` does not restart. `net-cleanup` takes
   the same socket, so it refuses while a daemon of that uid runs (`ss -xap |
   grep torrentd_ks` shows the holder). The socket goes with the process,
   however it ends. Give each daemon its own user. A table an earlier
   build left under the shared
   name `torrentd_ks` is removed by the daemon whose uid its rules confine,
   and by no other.

   **The tunnel's own transport is exempted.** WireGuard encrypts a packet in
   place, so the encrypted UDP datagram to the provider still belongs to the
   daemon's socket and leaves by the physical interface — exactly what the
   drop is for. The ruleset therefore accepts, for the daemon's uid, UDP from
   each tunnel's listen port to each of its peer endpoints, read with
   `wg show <iface> listen-port` and `wg show <iface> endpoints`; the table
   shows it as `meta skuid <uid> ip daddr <endpoint> udp sport <port>
   udp dport <endpoint port> accept` (`ip6 daddr` for an IPv6 endpoint).
   While the link is up, nothing else the daemon opens can hold that port,
   because the WireGuard socket binds it on every address first. Once the
   link is gone the port is free, and a socket that then holds it reaches
   the provider's endpoint and nothing else (drill 8). A tunnel whose listen
   port or endpoint cannot be read fails the install, and the daemon does
   not start. (Handshakes carry no socket and pass either way, so a tunnel
   without the exemption handshakes and then carries nothing — a
   `latest-handshake` alone does not show it working.)

   **The exemption follows the link.** Every 30 s the daemon checks the
   table is still in force, and before each check it reads each tunnel's
   listen port, endpoints and IPv4 and IPv6 addresses again. A link
   re-raised on another port — a config with no `ListenPort` gets one the
   kernel picks — to another endpoint, or with other addresses gets the
   ruleset installed again with the live values, logged as `a tunnel's
   addresses or transport changed since the kill switch was installed;
   installing it again with the live ones`, so the tunnel carries again
   within one check rather than after a restart. A
   reinstall that does not take is a lost table, and fences every vpn
   profile as one does. A link that cannot be read (down) keeps the
   exemption last read.

   **A tunnel's address never leaves by another interface, whoever sends
   it.** Ahead of every uid rule, `ip saddr <tunnel address> oifname != {
   "lo", "<iface>" } drop` drops any packet carrying a tunnel's address out
   of any interface but that tunnel and loopback. The uid rules cannot judge
   a TCP reset or an ICMP error, which the kernel builds with no socket of
   the daemon's attached; with a tunnel's `from <address>` rule lost, its
   answer to a probe of the tunnel address arriving on the physical link
   used to leave by that link from the tunnel address (drill 8). Each global
   IPv6 address the link holds gets the same fence as `ip6 saddr <address>
   oifname != { … } drop`, and a link whose IPv6 addresses cannot be read
   when the switch is installed gets no IPv6 fence (the warning above).
   Before each of its 30 s checks the switch reads every tunnel's addresses
   again, as it reads its transport, and installs the ruleset again when
   they changed: an IPv6 address the link gains after start is paired and
   fenced from the next check, and one it loses is no longer paired. A read
   that fails keeps the addresses last read.

   What that leaves:

   - **OpenVPN profiles: not at all.** The daemon spawns `openvpn` under its
     own uid, so the provider connection is dropped. The config is refused at
     load (and by `--check-config`).
   - **WireGuard profiles: yes, with the daemon as its own user.** The daemon
     raises its links itself with `ip` and `wg`, which need only
     `CAP_NET_ADMIN`, and never runs `wg-quick` — as root either. A link root
     raised before the daemon started is still
     adopted when its key matches, and is exempted the same way. The daemon
     does not remove such a link at shutdown: it removes only links its
     `wireguard-<iface>.raised` record (§4) names, so a root-raised link — and
     its hooks' work — outlives the daemon, as it did before.

   **The deployment**, with the packaged unit (§4, §8):

   1. In `deploy/torrentd.service`, uncomment `AmbientCapabilities=CAP_NET_ADMIN`
      and `CapabilityBoundingSet=CAP_NET_ADMIN`. `User=torrentd` stays.
   2. Make each profile's config readable by the daemon, key included — the
      daemon reads it itself and feeds it to `wg setconf`:

      ```bash
      sudo chgrp torrentd /etc/wireguard /etc/wireguard/wg-acct-a.conf
      sudo chmod 0750 /etc/wireguard
      sudo chmod 0640 /etc/wireguard/wg-acct-a.conf
      ```

   3. Keep the config to what `ip` and `wg` can apply without root.
      `PreUp`/`PostUp`/`PreDown`/`PostDown` are refused, so the
      `PostUp = wg set %i private-key …` pattern does not work here: put
      `PrivateKey` in the file. `Table` may be `auto` or `off`; anything else
      is refused. `DNS` and `SaveConfig` are ignored with a warning. With
      `Table = off` the routing is yours: traffic *from* the tunnel address
      must still route by the tunnel, because the health monitor checks
      exactly that every poll (`ip route get 1.1.1.1 from <address>`, and
      `ip route get 2606:4700:4700::1111 from <address>` from each global
      IPv6 address) and fences the profile (`route_mismatch`) when it does
      not.

      The bring-up asks the same questions once the link is up, and **refuses
      a config whose answer would be fenced** rather than letting it come up
      and be fenced on the first poll: a `Table = off` link that nothing
      routes through the tunnel is taken down again — which is every link the
      daemon raises itself under `Table = off`, since a route naming the link
      can only be added once it exists, so raise a `Table = off` link with
      your own routing before the daemon starts and let the daemon adopt it —
      and a split `AllowedIPs`
      that does not cover `1.1.1.1` (with an IPv4 `Address`), or
      `2606:4700:4700::1111` (with an IPv6 `Address` that is not
      link-local, beside an IPv4 one), is refused before anything is
      created, because only `AllowedIPs` are routed through the tunnel and
      the probe's packet would leave by the main table. The profile is
      reported failed with the reason. Use `AllowedIPs = 0.0.0.0/0, ::/0`,
      or drop the IPv6 `Address` and use `AllowedIPs = 0.0.0.0/0`. The
      `Table = off` case, a link
      whose installed routing is outranked by another rule, and one whose
      routing could not be installed at all are reported as a routing
      failure; `vpn check --bring-up` reports each as a tunnel that came up
      and was taken down again.
   4. Set `network_kill_switch = true` and start the unit.

   How the daemon raises a link: `ip link add <iface> type wireguard`,
   `wg setconf`, each `Address`, `MTU` (default 1420, where `wg-quick` would
   derive it from the route; set `MTU` on a smaller path), and then — instead of
   `wg-quick`'s host-wide default route — **source-address routing**: each
   peer's `AllowedIPs` go into a routing table of the link's own, and an
   `ip rule` per `Address` sends traffic *from* that address to it. Every
   profile's sockets send from its tunnel's addresses (the listen sockets
   from each address the tunnel device holds, IPv6 included), so that is all
   the daemon needs, and nothing else on the host is rerouted. Shutdown removes the rules and
   the link it raised. `ip rule show` lists them as `from <address> lookup <table>`.
   This is the only way the daemon raises a WireGuard link, as root too: as
   root, `wg-quick`'s host-wide default route made a second full-tunnel
   profile reroute the first one's traffic. An **OpenVPN** profile gets the
   same table and rule: `openvpn` runs with `--route-noexec --pull-filter
   ignore redirect-gateway`, so it installs no routes and never takes the
   host's default route, and the daemon routes the tunnel (a routed `tun`
   device; a bridged `tap` profile is not supported) once it has its address,
   with a `from` rule for its IPv4 address and for each global IPv6 address
   on the device, a pushed `ifconfig-ipv6` address included. An IPv6 address
   openvpn assigns after that read gets its rule when startup reads the
   device's IPv6 addresses for the kill switch, and the profile is disabled
   if the rule will not add. It also runs
   with `--persist-tun`, because the table is keyed on the device's ifindex and its routes go with the device: a `ping-restart` or
   `SIGUSR1` reconnect keeps the device and its routing. A reconnect that
   recreates the device anyway — the server pushed different options — is
   fenced as a route mismatch or an address change, and routing is not
   re-installed behind the monitor's back.

   The ruleset is installed as **one `nft -f` transaction** that replaces
   whatever `torrentd_ks_<uid>` table is standing for the daemon's uid, so there is no instant between
   the old ruleset and the new one with neither in force, and an install that
   fails leaves the previous one armed.

   **Name resolution does not go through the tunnel on this path.** The
   daemon's lookups use the host's resolver, and under the kill switch only a
   resolver on loopback is reachable — `systemd-resolved`'s stub at
   `127.0.0.53` works, and a `/etc/resolv.conf` naming a remote server leaves
   every tracker hostname unresolvable. The resolver then asks upstream from
   the host's own address, so tracker hostnames are visible there even though
   no announce is. To keep them inside the tunnels, configure the resolver
   itself: §5, "Tracker lookups through a tunnel".

   To check a running deployment: `nft list table inet torrentd_ks_<uid>` shows a
   `udp sport` line with the port `wg show <iface> listen-port` prints, to
   the endpoint `wg show <iface> endpoints` prints, and
   `ip -s link show <iface>` shows transmitted *and* received packets growing.
   The same sequence runs as a test, unprivileged, in a private network
   namespace (ignored by default):

   ```bash
   cargo test -p torrentd --bin torrentd --no-run   # prints the binary's path
   unshare --user --map-user=998 --map-group=998 --net --keep-caps \
       target/debug/deps/torrentd-<hash> live_link --ignored
   ```

   The shipped container image runs the daemon as uid 1000 with no ambient
   capabilities, so it still cannot raise a link, and cannot run the kill
   switch with a working tunnel.
7. **A Proton port change reaches the tracker.** With a `natpmp` profile
   seeding a torrent on a private tracker (§5, "ProtonVPN"):
   1. Note `torrentd_profile_forwarded_port` and the port the tracker's peer
      list or client page shows for this client.
   2. Move the tunnel to a new UDP port as root, without lowering it:
      `wg set <iface> listen-port <unused port>`. The link, its addresses
      and the source-address routing the daemon installed stay as they are,
      and with the kill switch on the new port is exempted within one 30 s
      check (§11.6, "The exemption follows the link"). Do not lower and raise
      the link with `wg-quick`, which installs the host-wide default route
      the daemon avoids, and do not restart the daemon for this: it has no
      command that re-raises a running tunnel, and a restart maps a port for a
      new session rather than rebinding a live one, so it never reaches this
      path. Whether the gateway answers with a new port is its choice. If
      the profile is paused and fenced as in drill 5, that is the
      tunnel-loss path, not this one, and it stays so until it is set
      online. Repeat with another port until the log shows `NAT-PMP port
      changed; rebound live session, reannouncing its torrents` with the
      profile still `active`.
   3. The reannounce goes out 100 torrents a second, beside the renewals, and
      `reannounced the profile's torrents after the port change` is logged
      when the last batch is out; `torrentd_profile_port_change_reannounce_seconds`
      is that time. Within 60 seconds of it the tracker should show the new
      port.
   4. Across a slow boot — several profiles, a large resume directory —
      `torrentd_profile_port_forward_failures_total` should stay at `0`, and
      `torrentd_profile_port_forward_up` should not drop to `0`, with three
      exceptions. The first is a boot that outlasts a lease ("The boot" in
      [the margin](operations.md#the-nat-pmp-lease-margin)): the monitor
      starts that profile's gauge at `0`, counts no failure for it, and
      renews at once, which reads `1` again when it succeeds. In the other
      two the gateway hands out a new port, or a renewal answers the
      same port and finds the session not listening on it, before the alert
      loop has cleared its boot backlog (the alerts the resume and `.torrent`
      scans queue). The monitor cannot yet confirm a rebind promptly, so it
      leaves the session as it is, sets
      `torrentd_profile_port_forward_up` to `0`, logs `NAT-PMP renewed with
      a new port, or one the session does not listen on yet, before the
      alert loop cleared its boot backlog; the rebind waits until it can be
      confirmed` at info, and retries every 5 seconds. That drop is not
      counted as a failure, and it lasts until the alert loop has cleared
      its boot backlog and the retried rebind is confirmed. Nothing bounds
      that: on a boot slow enough that more than about 5 minutes pass
      between the first such renewal and the backlog clearing, the gauge
      stays at `0` long enough to fire `TorrentdPortForwardDown`.

   A fence that lands during a renewal is drill 8's `natpmp-fence.sh`.

   The ruleset also confines the daemon's **replies**: a request to
   `http_listen` that arrives on a physical interface — an API call, a Prometheus scrape of `/metrics` — connects and then hangs, because
   the response leaves from a socket the daemon's uid owns. Over loopback, or
   through a tunnel, it works. With the kill switch on, reach the API through
   a reverse proxy on the same host (§6a) or scrape from inside the tunnel.

   **In a cluster** neither is to hand: kubelet probes `/livez` and `/readyz`, Prometheus
   scrapes `/metrics` and Ingress reaches the API on the pod's `eth0`, and the
   pod's `/etc/resolv.conf` names the cluster resolver, also on `eth0`. Two
   restart-only keys carve exactly those out, and nothing else:

   ```toml
   network_kill_switch = true
   http_listen = "0.0.0.0:8080"
   kill_switch_api_interfaces = ["eth0"]   # meta skuid <uid> oifname "eth0" tcp sport 8080 accept
   kill_switch_dns_servers = ["10.43.0.10"]  # ip daddr 10.43.0.10 udp/tcp dport 53 accept
   ```

   The API carve-out lets out the daemon's TCP from the `http_listen` port
   by the named interfaces only; it is refused for a profile's
   `vpn_interface` and beside a `unix:` `http_listen`. The DNS carve-out lets
   the daemon's queries reach the named resolvers only; it is refused for an
   address inside a WireGuard profile's `Address` prefixes or named by its
   `DNS` line, which a tunnel reaches. Every peer and tracker connection,
   the API port by any other interface, and port 53 to any other address
   still meet the drop. **The cost of the DNS carve-out**: every tracker
   hostname the daemon looks up is visible to these resolvers and to
   whatever they forward to. The boot logs a WARN naming them,
   `torrentd_kill_switch_dns_exempt` is `1`, and `vpn check` and the
   `/healthz` body (`kill_switch_dns_exempt`) report it. `vpn check
   --as-uid` dry-runs both carve-outs in the ruleset it hands to `nft`.
   Where every `vpn` profile sets `tracker_dns = "tunnel"` (§5, "Tracker
   lookups through a tunnel"), the tracker lookups go through the tunnels
   and the DNS carve-out is not needed for them; leave
   `kill_switch_dns_servers` unset unless something else of the daemon's
   must resolve through the cluster.
8. **The kill switch's edges, and a fence during a renewal.** Four scripted
   drills, each in a private user, network and mount namespace that it
   creates and that disappears when it exits. None needs root, and none
   changes the host. Each needs `ip`, `nft`, `wg`, `unshare`, `nsenter` and
   `python3`, and a kernel that allows unprivileged user namespaces.
   `deploy/drill/netns.sh` builds the topology they share: a physical link
   to a peer namespace, with IPv4 and global IPv6 and the default routes, and
   a WireGuard tunnel routed the way the daemon routes the links it raises.
   Inside the namespace the drill is uid 0, so the kill switch it installs,
   the ruleset `killswitch::render_ruleset_with_transport` renders, matches
   every socket there. The drill does not carry a copy of that ruleset: it
   asks the daemon for it, through `torrentd vpn check`, so the first three
   need a built `torrentd`, `$TORRENTD` or by default `target/debug/torrentd`. Each drill exits 0 when it finds no gap, 1 when it
   finds one, and 2 when its topology could not be set up (`natpmp-fence.sh`
   also exits 3, below). It prints a line per check: `gap` fails the drill,
   while `ok` and `info` do not.

   ```bash
   cargo build -p torrentd
   deploy/drill/udp-transport.sh
   deploy/drill/listener-replies.sh
   deploy/drill/ipv6-egress.sh
   deploy/drill/natpmp-fence.sh target/debug/torrentd
   ```

   `natpmp-fence.sh` runs the real daemon, which raises the tunnel itself
   from a config under `/etc/wireguard`. The drill mounts a private tmpfs
   over that directory, so the directory has to exist. Its NAT-PMP gateway
   moves every renewal to a new port and answers only at the client's last
   retransmit, so a renewal spends most of its time on the wire. The drill
   fences the profile as `route-fence.sh` does and waits for the next poll.
   It judges only a fence that lands inside a renewal: after a miss it
   restores the rule, sets the profile online, and tries again (`ATTEMPTS`,
   default 4), and it exits 3 if no attempt lands.

   Results, run on Linux 7.2 (every drill exits 0):

   - **The transport exemption holds while the link is up.** A UDP socket
     of the daemon's uid cannot bind the tunnel's listen port: on the
     wildcard address, the tunnel address or the physical address, IPv4 or
     IPv6, with `SO_REUSEADDR` or `SO_REUSEPORT`, every bind fails with
     `EADDRINUSE`. The tunnel carries the uid's traffic under the ruleset.
   - **And once the link is gone.** With the link taken down (`wg-quick
     down` on an adopted link), a socket bound to the freed port, and an
     unbound one the kernel hands it as an ephemeral port (a resolver query,
     say), are refused with `EPERM`, and nothing reaches the physical link:
     the exemption reaches only the provider's endpoint.
   - **A link re-raised on another port carries again at the next check.**
     Re-raised without a `ListenPort`, the link gets a port the kernel picks
     (`33979` in the run recorded here), and under the ruleset read before
     it carries nothing: handshakes complete, so every health check passes.
     Installed again with the live port, as the watch's next check does, it
     carries.
   - **The daemon's listeners do not answer on the physical link.** A SYN to
     a wildcard listener (an `http_listen` off loopback) at the host's
     physical address gets no SYN-ACK. With the tunnel routed, every reply
     to a probe of the tunnel address across the physical link goes into
     the tunnel, from a listener or from the kernel. That includes a
     listener's SYN-ACK, a reset for a closed port, and an ICMP
     port-unreachable.
   - **The kernel answers probes of the host's own address**, with a reset
     for a closed TCP port and an ICMP port-unreachable for a closed UDP
     one, from the physical address. No `meta skuid` rule matches them: the
     kernel builds them with no socket of the daemon's attached. They name
     only the host, which the prober already addressed. Recorded, not a gap.
   - **With the tunnel's source rule lost, nothing carrying the tunnel
     address leaves by the physical link.** This is the state
     `route-fence.sh` makes, before the next poll fences the profile. The
     listener's SYN-ACK is dropped by the uid rules, and the kernel's reset
     and port-unreachable by the address fence; the prober's connect and
     datagram time out.
   - **IPv6 does not leave.** With a global IPv6 address and default route
     on the physical link, and a tunnel with only an IPv4 address, nothing
     the uid sends over IPv6 reaches the link: a datagram, unbound or bound
     to the global address (`EPERM`), a TCP connect (it times out), or a
     datagram to the peer's link-local address (`EPERM`). With no ruleset,
     each reached the peer. A WireGuard link has no IPv6 link-local address
     to send into the tunnel from.
   - **A fence during a renewal stops the rebind and the reannounce.**
     The fence landed inside a renewal on the wire, and the renewal logged
     `NAT-PMP renewed with a new port, or one the session does not listen
     on, after the profile was fenced or the daemon began stopping; not
     rebinding the session or reannouncing` and rebound nothing (exit 0).
     The status is checked once the gateway has answered, before the
     session is touched, and again before each reannounce batch. A fence
     that lands while the batches are going out stops the batches still
     to come.

## 12. Capturing a log

What a bug report needs ([`CONTRIBUTING.md`](../CONTRIBUTING.md#reporting-bugs)
asks for it) is the JSON log of the daemon that misbehaved, taken while it is
still running. Everything below keeps that daemon running.

**Where it is.** The daemon writes one JSON object per line to stdout, and the
unit of §8 sends stdout to the journal. Reading a system unit's journal needs
root or a journal-reader group (`systemd-journal` on most distributions), hence
the `sudo`.

```bash
# Follow it live.
sudo journalctl -u torrentd -f

# Capture a window for a report. `-o cat` drops journald's own prefix and
# leaves the raw JSON lines.
sudo journalctl -u torrentd -o cat --since '10 min ago' > torrentd.log
```

Take out tracker announce URLs (their passkeys identify your account) and any
API token before you paste the result anywhere.

**Raising the level without a restart.** `log_level` is reloadable, and the
unit's `ExecReload=` sends `SIGHUP`, which swaps the filter on the live daemon.
A restart would throw away the state you are trying to capture.

1. Set `log_level = "debug"` in `/etc/torrentd/torrentd.toml`.
2. `sudo systemctl reload torrentd`. The journal shows
   `SIGHUP: log level applied` with `new_log_level` set to `debug`.
3. Reproduce, and capture as above.
4. Set `log_level` back to what it was and reload again. The file is what the
   daemon reads at every start, so a level left at `debug` there survives the
   next restart too.

libtorrent's own log messages (target `torrentd_engine::handler::log`) are the
exception: a session posts them only if that target was at `debug` when the
daemon started, so a reload does not bring them. To capture them, start the
daemon with `log_level = "debug"`, or with
`log_filter = "torrentd_engine::handler::log=debug"` for them alone.

**One subsystem only.** `log_filter` takes `EnvFilter` directives laid over
`log_level`, and is reloadable the same way: `log_filter =
"torrentd::pool::apply=debug"` raises the pool's apply step to `debug` and
leaves everything else where `log_level` puts it. Delete the key and reload to
take it away again. A `log_filter` that does not parse fails the reload with
`SIGHUP: failed to apply log level; keeping the current log filter`, naming the
directive, and counts in `torrentd_config_reload_failures_total{stage="log_filter"}`;
the filter in place stays, `log_level` included.

The reload applies `log_level` and `log_filter` only when one differs from the
value the daemon last loaded. `RUST_LOG`, read once at startup, keeps priority
across every reload: where it is set it stands in for `log_level`, and its
directives win over `log_filter`'s on any target both name. Where there is no `systemctl` — the container in `deploy/` has no
unit, and its log is `docker compose logs torrentd` (or `podman logs`) rather
than the journal — edit the mounted `torrentd.toml` and call `POST /v1/config/reload`
(§8) instead: it does what `SIGHUP` does. §8's `curl localhost:8080/v1/config/reload`
does not work from the host here: `compose.yaml` does not publish the API. The
stack runs with `[auth]`, so the call needs a `write`-scoped token as in §8.
Make it from inside the container, or through the proxy:

```bash
docker compose exec torrentd curl -sS -X POST \
     -H "Authorization: Bearer $TOKEN" localhost:8080/v1/config/reload
curl -sS -X POST -H "Authorization: Bearer $TOKEN" https://your.host/v1/config/reload
```

A `202` means the reload was queued; its result is in the log. Edit that file
in place: `compose.yaml` mounts it as a single file, which keeps the inode it
was started with, so an editor that saves by writing a new file leaves the
container reading the old one.

`debug` is per-alert detail, and on a large pool it can exceed journald's
per-service rate limit. A `Suppressed N messages` line in the journal means
lines were dropped; say so in the report, and keep `debug` on only for the
reproduction itself.

**A second copy started by hand will not run beside the service.** A second
`torrentd --config …` against the same config finds the running daemon's
`torrentd.lock` (§4) and exits at once, naming its pid, before it touches the
kill switch, a tunnel or a state file — so it shows nothing of the running
daemon's behaviour; the journal above is where that is. The lock is per state
directory: a copy pointed at a different `resume_dir` is not stopped by it,
but run as the same user it is stopped by the kill-switch table lock, and
exits `78` naming the running daemon's pid, because its boot would replace or
remove the running daemon's `inet torrentd_ks_<uid>` table, which is the same
table for the same user (§11, drill 6). If you stop the service to
run it by hand instead, start the service again afterwards:
`Restart=on-failure` does not bring back a unit that was stopped.

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| Unit fails instantly, `Failed to set up mount namespacing` | A path in `ReadWritePaths=` does not exist (§4). |
| Container reports unhealthy forever | Stale image without `curl`; rebuild. |
| Container reports no health status at all | The image was built in podman's default OCI format, which drops the `HEALTHCHECK`; rebuild it with `mise run container` or `BUILDAH_FORMAT=docker` (§8, "On the compose stack"). |
| `/healthz` 503 `alert_loop_stalled` | The alert loop stopped advancing. A panic there exits the process non-zero so systemd restarts it; if the unit is still up, look for a wedge rather than a panic. `/livez` fails for it too, so a kubelet restarts the pod. |
| `/livez` 503 `batch_writer_dead` | A batch writer thread died by a panic, so resume data stops reaching the disk until a restart; `torrentd_batch_writer_deaths_total` counts it. systemd's watchdog and a kubelet's `livenessProbe` both restart the daemon; the panic's ERROR line says why it died. |
| `/healthz` 503 `all_profiles_fenced` | Every live profile is fenced — its tunnel is down — so the daemon is seeding nothing; `profiles_failed` counts any that never came up at boot. Check `GET /v1/profiles`, which lists both kinds, then recover each fenced profile as [Recovering a fenced profile](operations.md#recovering-a-fenced-profile) describes; fenced profiles do not resume themselves by design. A profile counted by `profiles_failed` (`status: "failed"`) never came up and has no session for `PATCH` to lift: bring its tunnel back, then restart. |
| Daemon refuses to start, "vpn_config must be /etc/wireguard/…" | A WireGuard profile's `vpn_config` is under the wrong name or the wrong directory (§5). It must be the file root's `wg-quick up <iface>` reads, so a link raised before the daemon starts is checked against the same key. Catchable before a restart with `--check-config`. |
| Daemon refuses to start, "requires a dedicated non-root user" | `network_kill_switch = true` as uid 0 (§11.6). Run it as `torrentd` with `CAP_NET_ADMIN`, which raises WireGuard links with `ip` and `wg` itself (§11.6). Otherwise unset `network_kill_switch`. |
| A WireGuard profile fails with "hooks are not run" or "Table = … is not supported" | The daemon raises every link with `ip` and `wg`, as root too, and runs no `wg-quick` hooks and honours no named table (§11.6). Either raise the link as root before the daemon starts — it is adopted by its key — or move the key into the config's `PrivateKey`, drop the hooks, and use `Table = auto` or `off`. |
| Kill switch on, handshakes fresh, nothing seeds | Check that `nft list table inet torrentd_ks_<uid>` carries a `udp sport` line with each tunnel's `wg show <iface> listen-port` to its `wg show <iface> endpoints`, and an `ip saddr` line pairing each tunnel's `ip -4 addr show <iface>` address with that interface. A link re-raised on a new port, endpoint or address gets them within 30 s (the log says `a tunnel's addresses or transport changed since the kill switch was installed; installing it again with the live ones`). Only a change of the address a profile's session is bound to needs a restart of the daemon ([operations](operations.md#recovering-a-fenced-profile)). If tracker hostnames do not resolve, the host resolver is not on loopback (§11.6). |
| Config refused or an OpenVPN profile fails, "`<directive>` is refused: it …" | The profile's `.ovpn` names a hook, a plugin, a management interface or another directive the daemon does not let it run (§5). Remove the line the error names. Catchable before a restart with `--check-config`. |
| Config refused, "cannot be used with an OpenVPN profile" | `network_kill_switch = true` beside a `vpn_type = "openvpn"` profile. `openvpn` runs under the daemon's uid, so the kill switch would drop its connection to the provider (§11.6). The kill switch is WireGuard-only. |
| One profile fenced at boot, log says "an interface of this name is already up and is not this profile's" | A link named by that profile's `vpn_interface` was standing when the profile tried to come up, and this boot did not adopt it. **The daemon leaves it completely alone either way** — nothing this attempt created may be removed by it — but the cause decides the remedy, and there are four. Three are links the daemon *could not establish as its own*: a different public key on the live link, a link that is not a WireGuard device, or a name another tunnel has taken. For those it leaves the link standing and does not tear it down, because it cannot vouch for it and removing it would take a stranger's routes and rules with it: find out whose it is (`wg show <iface>`, `ip -d link show <iface>`), and if it is yours, rename one of the two — which also means moving the WireGuard config, since the file's stem must equal the interface name (§5). The fourth is a link that **is** this profile's own and carries **no address** (`ip -4 addr show <iface>` is empty): there the daemon did establish ownership and still declined, because a tunnel with no address is nothing a profile can bind to and tearing it down is not this attempt's to do. For that one, and for a link that is simply stale from an earlier run, `wg-quick down <iface>` or `ip link delete <iface>` by hand and restart. The daemon discards the matching `wireguard-<iface>.raised` (§4) by itself — at the next startup and whenever it declines an adoption — so there is nothing to clean up after it. |
| Adds fail with 409 `profile-unavailable`, `profile_status: "vpn_down"` | The profile is fenced, and it does not lift the fence itself by design. Recover it as [Recovering a fenced profile](operations.md#recovering-a-fenced-profile) describes. |
| Delete plan refuses, "no claims in the index" | A torrent the daemon owns - loaded, assigned in the registry, or queued for verification - that the matcher has not placed, and that may hold a file under the plan's root: its session saves it under or above that root, one of its files resolves into it or is the same file (device and inode) as one the plan deletes, or no session can say where it is. One a session holds entirely outside the root never refuses. If its `.torrent` is in the library, run `pool scan` and rebuild the plan. If it was added through `POST /v1/torrents`, a scan never claims it: copy its `.torrent` into the library and rescan, move its payload out of the root, or remove it. A torrent whose profile is down keeps refusing until its profile loads it or it is removed. |
| Delete plan refuses, "saved somewhere other than where the index places them" | A torrent the daemon owns whose claims in the index sit at one copy of its files while its session saves it at another, and that may hold a file under the plan's root: typically one still downloading into this root while a complete copy of the same files lies under another root, which the matcher prefers. The files its session writes read as orphans. Either `DELETE /v1/torrents/<infohash>` without `delete_files` and add it again with `save_path` set to the placement the message names, so it seeds from that copy, or delete the copy you do not want by hand and run `pool scan`; then rebuild the plan. One whose session cannot be read refuses too. |
| Relocate step fails, "is not loaded, but the registry assigns it" | The torrent belongs to a profile that did not load it, so its resume data and save path name the source directory. Bring the profile up and apply the plan again. |
| Everything paused after a restart | Resume data records the paused flag, and the VPN monitor pauses a whole profile when its tunnel drops. Check `GET /v1/profiles`, then `POST /v1/profiles/<id>/resume-all`. |
