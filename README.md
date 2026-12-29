# torrentd

A headless, Linux-only **torrent seeding daemon** built on [libtorrent](https://github.com/arvidn/libtorrent), for
serving a large library from a server you already own. It is controlled by a
TOML file and a versioned HTTP API described by an OpenAPI 3.2 document, and
emits JSON logs and Prometheus metrics.

Its distinguishing feature is that it understands the *pool*, not just the
torrents: which bytes on disk a torrent protects, which nothing protects, and
which torrents point at data that moved or vanished.

## Features

- [x] **Seeds torrents whose payload already exists on disk**, at library
      scale: a million files under one root and 5,000 torrents over 5.2 TB
      of payload index in 14 s, match in 2.4 s and preview an adopt in 3.2 s
      (`mise run bench -- pool-scan`, `pool-match`, `pool-adopt-preview` on
      an 8-core desktop over NVMe; CI holds a tenth of that size to
      `crates/torrentd-bench/budgets.toml`)
- [x] **Seed-only unless a profile opts in.** Every torrent not added to
      download carries libtorrent's `upload_mode` — "will not make any piece
      requests" — so the guarantee survives magnets, hash failures and
      rechecks. Magnet *metadata* still arrives. A torrent adopted from the
      pool never downloads, in any profile.
- [x] **Downloads, per profile**, into the `download_dir` the profile names and
      nowhere else, and only a torrent added with `"download": true`. Once
      complete it only seeds. A marker file you create in the directory keeps
      an unmounted disk from being filled in its place
      ([docs/running.md §5](docs/running.md#5-configuration))
- [x] **Moves and deletes files inside the directories you give it**, planned,
      journaled and re-checked at apply time. Off unless you turn it on.
- [x] **Profiles**: one libtorrent session each, with its own network posture,
      identity and directories. No implicit profile, no default one.
- [x] **VPN-bound profiles** for multi-account private-tracker seeding —
      source-bound sockets, DHT/PEX/LSD off, tunnel health monitoring, an
      opt-in nftables kill switch, and NAT-PMP port forwarding
- [x] **Verifiable in isolation**: `torrentd --config … vpn check --profile …`
      exercises a real tunnel with no torrents, no tracker and no session
- [x] **Secure by default**: it will not start unauthenticated without being
      told to, and never at all on a routable address
- [x] **Reverse-proxy native**: never terminates TLS, reads forwarding headers
      only from the proxies you name
- [x] **A `/v1` HTTP API whose OpenAPI 3.2 document is derived from the code**
      that serves it, so the two cannot drift; JSON logs; Prometheus metrics
- [x] **`torrentctl`, a terminal operator client** on a client generated from
      the API document: torrents, profiles, the pool and its plans, updated live
- [x] **A Grafana dashboard and Prometheus alert rules** shipped in `deploy/`,
      each alert with a `promtool` fixture
- [ ] **A web client.** Deferred ([#40](https://github.com/d18580b/torrent/issues/40))
- [ ] **Sequential streaming, RSS, torrent creation, auto-discovery,
      multi-instance coordination.** Not planned. You tell it what to load.

Linux on x86-64 and arm64 (aarch64).

## Install

Each [release](https://github.com/d18580b/torrent/releases) carries:

| Asset | What it is |
| --- | --- |
| `torrent-X.Y.Z-x86_64-unknown-linux-gnu.tar.gz` | `torrentd` and `torrentctl`, the sample configs, the systemd unit, `LICENSE`, this README and `CHANGELOG.md` |
| `torrent-X.Y.Z-aarch64-unknown-linux-gnu.tar.gz` | the same, for arm64 |
| `torrentctl-X.Y.Z-x86_64-unknown-linux-musl.tar.gz` | a static `torrentctl`, for any x86_64 Linux, e.g. an operator's laptop |
| `torrentctl-X.Y.Z-aarch64-unknown-linux-musl.tar.gz` | a static `torrentctl`, for any arm64 Linux |
| `torrent-X.Y.Z.spdx.json` | the SPDX SBOM of the crates both binaries are built from |
| `SHA256SUMS` | the SHA-256 of each file above |
| `*.sigstore.json` | a Sigstore bundle signing each file above, `SHA256SUMS` included |
| `ghcr.io/d18580b/torrent:X.Y.Z` | the container image of [`deploy/Containerfile`](deploy/Containerfile) for `linux/amd64` and `linux/arm64`, also tagged `X.Y` and `latest` |
| `oci://ghcr.io/d18580b/charts/torrentd`, version `X.Y.Z` | the Helm chart of [`deploy/helm/torrentd`](deploy/helm/torrentd), whose version and `appVersion` are the release's, so it defaults to that release's image |

Each architecture is built on a machine of that architecture, never
emulated, and its `torrentd --version` is checked there before anything is
published. The image tag names a manifest list, so a pull fetches the
platform the host runs. The glibc tarballs are built on Ubuntu 24.04, against its glibc 2.39; a host
with an older glibc may refuse to load it. `torrentd` links OpenSSL 3
(`libssl.so.3`, `libcrypto.so.3`), the GCC C++ runtime (`libstdc++.so.6`)
and zlib dynamically, and shells out to the tools
[`docs/running.md` § *1. Packages*](docs/running.md#1-packages) lists;
`torrentctl` needs nothing past glibc. Architectures other than x86_64 and
aarch64 are not built: open an issue if you need one. Install the binary where the systemd unit
expects it, as [`docs/running.md` § *4*](docs/running.md#4-service-user-binary-directories)
shows, and follow that runbook from there.

**Verify before you run anything.** A release is cut only by merging the
release pull request on `master`: the workflow
[`release-plz.yml`](.github/workflows/release-plz.yml) creates the tag,
builds every asset and the image from the tagged commit, signs them with
[Sigstore](https://www.sigstore.dev) as itself, records a build-provenance
and an SBOM attestation for each, and only then publishes the release, which
GitHub then keeps immutable. No person holds a signing key. Check any of the
three below; the first needs only `gh`, the second only `cosign`:

```bash
v=X.Y.Z
f=torrent-$v-$(uname -m)-unknown-linux-gnu.tar.gz
gh release download "v$v" --repo d18580b/torrent

# The release workflow of this repository built it, from that tag's commit.
gh attestation verify "$f" --repo d18580b/torrent \
  --signer-workflow d18580b/torrent/.github/workflows/release-plz.yml

# The same workflow signed it.
cosign verify-blob "$f" --bundle "$f.sigstore.json" \
  --certificate-identity https://github.com/d18580b/torrent/.github/workflows/release-plz.yml@refs/heads/master \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# It is an unmodified asset of the immutable release, and matches SHA256SUMS.
gh release verify-asset "v$v" "$f" --repo d18580b/torrent
sha256sum --check --ignore-missing SHA256SUMS

# The tag is a lightweight tag on the merge commit GitHub signed: prints true.
gh api "repos/d18580b/torrent/commits/v$v" --jq .commit.verification.verified
```

The image is public: pulling and verifying it needs no registry login, and
no `imagePullSecret` in a cluster. The release workflow proves it on every
release, pulling each platform of the release tag as an anonymous client,
and does not publish the release when it cannot. Pull it, then verify it by
the same two routes:

```bash
docker pull ghcr.io/d18580b/torrent:X.Y.Z
gh attestation verify oci://ghcr.io/d18580b/torrent:X.Y.Z --repo d18580b/torrent \
  --signer-workflow d18580b/torrent/.github/workflows/release-plz.yml
cosign verify ghcr.io/d18580b/torrent:X.Y.Z \
  --certificate-identity https://github.com/d18580b/torrent/.github/workflows/release-plz.yml@refs/heads/master \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The chart is public the same way, signed and attested by the same workflow,
and pulled anonymously by it on every release before the release is
published. Verify it by the same two routes, then install it, or point
Flux's `OCIRepository` at the same URL with `verify.provider: cosign` and
that identity:

```bash
gh attestation verify oci://ghcr.io/d18580b/charts/torrentd:X.Y.Z --repo d18580b/torrent \
  --signer-workflow d18580b/torrent/.github/workflows/release-plz.yml
cosign verify ghcr.io/d18580b/charts/torrentd:X.Y.Z \
  --certificate-identity https://github.com/d18580b/torrent/.github/workflows/release-plz.yml@refs/heads/master \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
helm install torrentd oci://ghcr.io/d18580b/charts/torrentd --version X.Y.Z -f values.yaml
```

`torrentd --version` and `torrentctl --version` print the release's version,
and the release workflow refuses to publish binaries that print another.
Every change is in [`CHANGELOG.md`](CHANGELOG.md).

## Quick start

From source, for development or a build of your own:

```bash
mise install && mise run native                     # submodules + libtorrent, 5–15 min, once
cargo build --workspace --release
./target/release/torrentd --config /etc/torrentd/torrentd.toml
```

`mise run native` fetches the vendored submodules and builds Boost and
libtorrent into a content-addressed prefix outside `target/`, so you pay for
it once per pinned version rather than once per build directory.
[`CONTRIBUTING.md`](CONTRIBUTING.md) has the rest of the developer setup, and
§3 of [`docs/running.md`](docs/running.md#3-build) the build itself.

**For a real deployment, follow [`docs/running.md`](docs/running.md).** It has
the parts that are easy to get wrong: the service user, which directories must
pre-exist, the auth bootstrap order, ulimits, and drills worth running on a
scratch pool before you point this at anything you care about.

## Managed pool

Point `[pool] roots` at directories torrentd should know about and
`library_dir` at a directory of `.torrent` files. It indexes both, matches
them, and reports per path:

| State | Meaning |
| --- | --- |
| `adopted` | Loaded into a session and seeding. |
| `matched` | Every file resolved on disk; not yet loaded. |
| `partial` | Only some files present. Adoption is refused — seeding it would advertise pieces the daemon cannot serve. |
| `missing` | No payload found under any root. |
| `drifted` | A claimed file's size or mtime changed since the last scan. Stays so across rescans until a verification clears it. |
| `overlap` | Two torrents claim some of the same files, but not the same set. Blocks adoption and any mutation touching those bytes. |
| `shared` | Another torrent claims exactly the same files — a cross-seed. Adoptable, each into its own profile; never moved or deleted for one of them. |

Plus byte rollups per directory, so an unprotected subtree is visible without
reading a file listing.

Change detection is tiered, a cheap stat sweep routinely and libtorrent's own
piece hashing on drift and on adopt, as the
[`torrentd-pool` crate documentation](crates/torrentd-pool/src/lib.rs) sets out.

**Migrating from another client is just the first scan** — point
`library_dir` at its state directory (qBittorrent's `BT_backup`). Only a
client that keeps one `.fastresume` beside each `.torrent` (`foo.torrent` and
`foo.fastresume`, as qBittorrent does) gets the fast path: that sidecar
supplies the save path, renamed files and completion. Every other client gets
matching only, and every torrent is verified. That includes Deluge, whose
resume data is a single `torrents.fastresume` that pairs with no `.torrent`
and is not read. Each client's layout is in
[`docs/import.md`](docs/import.md#3-per-client), and the key you set is in
[`deploy/torrentd.sample.toml`](deploy/torrentd.sample.toml).

```bash
torrentd --config … pool scan      # index + match
torrentd --config … pool status    # summarise
torrentd --config … pool check     # what changed since the scan
torrentd --config … pool orphans   # unclaimed bytes, 40 entries per root
torrentd --config … pool orphans --limit 200   # more of them
```

The step-by-step migration is [`docs/import.md`](docs/import.md).

Adoption is tiered too: if the previous client's `.fastresume` says the
torrent was complete and every file still matches the index, it is added in
seed mode and seeds immediately; otherwise libtorrent hashes it first. A
torrent the previous client added with its hash check skipped (libtorrent's
`seed_mode`) never counts as complete, and is hashed.
Verifications are admitted a bounded number at a time so a bulk adopt cannot
starve what is already seeding.

### Reorganising

Requires `allow_mutations = true`. A mistake here destroys data, so:

- **Plan, then apply.** `POST /v1/pool/plans` computes the steps and touches
  nothing; you see the exact diff first.
- **Journaled.** Each step is written before it is attempted, so a crash
  leaves a step whose outcome is unknown rather than a half-applied
  reorganisation silently resumed. Startup re-drives what it safely can and
  parks the rest as `failed`, where you can inspect and discard it.
- **Adopted payload moves through libtorrent** (`move_storage`), and the step
  is not complete until libtorrent confirms it. Its peers stay connected, but
  libtorrent holds its reads while the files move, so it uploads nothing
  until the move ends: a rename within one filesystem pauses it for as long
  as the renames take, and a copy to another filesystem for the whole copy.
- **Hard refusals**, re-checked at apply time and not merely at plan time: a
  file two torrents claim, payload that changed since the scan, a destination
  that already exists, a directory holding anything but that torrent's own
  files, and any path that resolves outside its root once symlinks are
  followed.
- **Deletion targets only provably unclaimed files** — re-stat'd at the moment
  of deletion, refused outright if any torrent has been loaded that the
  matcher has not yet placed, and gated on echoing back a `confirm` token
  derived from the plan.

## HTTP API

Everything is served under `/v1/…`; `/healthz` and `/metrics` stay at the
root, where probes and scrapes conventionally look. Default bind
`127.0.0.1:8080`.

**Or a unix socket, and no TCP port.** `http_listen =
"unix:/run/torrentd/api.sock"` serves the same API on a socket whose
permission bits (`http_socket_mode`, default `0o660`) and group
(`http_socket_group`, default the daemon's own) decide who may call it, and
the kernel enforces that. Every local user can reach a loopback port, and can
take it over while the daemon is down; nobody else can create a file at the
socket's path. `torrentctl` uses that socket whenever it exists. Prometheus
cannot scrape a socket, and the three keys take a restart.
[docs/running.md §6](docs/running.md#6-authentication--required-one-way-or-the-other)
has the details.

The contract is **[`docs/api/openapi.json`](docs/api/openapi.json)**, an
OpenAPI 3.2 document the daemon derives from its own handlers and types
([kynos](https://github.com/getkono/kynos)). It is served at
`GET /v1/openapi.json`, and printed by `torrentd openapi` with no config
needed. CI regenerates it and fails when the committed copy is stale, so it
cannot drift from the code the way a hand-written table did.
[`docs/api/README.md`](docs/api/README.md) sets out the conventions every
operation follows: authentication and scopes, cursor pagination, RFC 9457
errors, and what may change within `v1`. Every error `type` resolves to a
heading in [`docs/api/problems.md`](docs/api/problems.md).

**Input is confined, not just size-capped.** A `.torrent` named by
`server_path` is read from the daemon's own filesystem, so it is restricted to
`torrent_dir` (and each profile's own `torrent_dir`), the pool library and the
managed roots, with a 64 MiB cap, no
symlink followed at the last component, and errors that do not disclose
whether a path exists. `save_path` must be inside `default_save_path` or a
managed root, or, for a torrent added to download, inside its profile's
`download_dir`, so an add cannot point libtorrent at any other directory the
daemon can write. Either path is refused outright if it carries a `..`
component or a leading `.`, and containment is judged with symlinks resolved.

**Configuration is not settable at runtime, deliberately.** Several keys are
reloadable — `log_level`, `log_filter`, `upload_rate_limit`, `connections_limit`,
`aio_threads`, `enable_lsd`, `max_concurrent_http_announces` — and every one
belongs to the TOML file. A reloadable key is not always handed to every
profile: `enable_lsd` is withheld from every `vpn` profile on reload, because
such a profile has local discovery forced off with no key to turn it on, and a
reload may not hand one back.
`POST /v1/config/reload` asks the daemon to re-read that file; nothing lets a client
set a value, because then the file and the running daemon could disagree with
nothing recording which had won.

`GET /v1/profiles` lists **live profiles in the order their `[[profile]]`
tables appear in the config file, then the profiles that failed to come up**,
in config order among themselves. That order is the contract; it is not a
substitute for reading `status`, since the first entry is an `active` profile
only when at least one came up. A client choosing a profile to act on filters
on `status == "active"` — a failed profile has no session, and every operation
that needs one answers `409 profile-unavailable` naming the failure reason.

## Operator client

`torrentctl` is a terminal UI for everything an operator does over the API:

- **Dashboard.** Torrent counts by phase, upload and download rates over
  time, each profile's health, and the daemon itself. `R` asks the daemon to
  reload its config file, after a confirmation.
- **Torrents.** Browse every torrent, cursor-paged and filterable by profile
  and phase. Pause, resume, recheck, reannounce or remove one, pause or resume
  them all, and open one for its files (with priorities), trackers and upload
  limit.
- **Adding.** Add a torrent from a magnet, a path on the server, or a local
  `.torrent` file: to seed what is there, or to download it, every file or
  those you choose before you start it.
- **Profiles.** See each profile's tunnel and port-forward health, with a
  fenced profile distinguished from one that never came up.
- **The pool.** Browse and scan it, check for drift, verify, adopt with a
  dry-run preview, and create, review and apply plans.

It refreshes on the daemon's change stream and polls while that stream is
down.

```bash
cargo run --release -p torrentctl -- --url http://127.0.0.1:8080
cargo run --release -p torrentctl -- --url unix:/run/torrentd/api.sock
```

**Where the daemon is.** `--url` takes the daemon's base URL, or
`unix:/path` for its socket. Without the flag, `TORRENTCTL_URL` decides, then
`url` in the config file; with none of the three it connects to
`unix:/run/torrentd/api.sock` when that socket exists, and to
`http://127.0.0.1:8080` otherwise.

**Authentication.** A static token comes from `--token`, `--token-file`,
`TORRENTCTL_TOKEN` or the config file's `token_file`, in that order. Prefer a
file or the environment variable: a token on the command line shows in the
process list. A token file must be private to its owner: no group or other
permission bit may be set (`0600` and `0400` pass), and one that grants
anyone else access is refused rather than used; its owner is not checked. A
relative `token_file`, from the flag or the config file, is resolved against
the current directory. `TORRENTCTL_TOKEN` and a token file are trimmed, and a
token from any source that is not visible ASCII (a space, a control or a
non-ASCII character) is refused at startup. With no token, it
asks for the operator password, or signs you in with the daemon's OpenID
Connect provider where it has one (`Ctrl-O` in a browser, `Ctrl-D` with a code
on another device), and holds the session token it gets in memory, revoking it
however the client exits: a quit, the terminal closing (`SIGHUP`), `SIGINT`
or `SIGTERM`, an error reading the terminal or drawing to it, the end of its
input, or a panic. A password or code already sent is waited for and its
token revoked too. Outside a quit, the revocation is given five
seconds and a second signal skips it (the same signal again within a second,
such as the second `SIGHUP` a closing terminal sends, does not); a token that
could not be revoked is reported once the terminal is restored, and stays
valid until it expires. An exit a signal caused reports 128 plus the signal's
number, as a shell does for a process the signal killed.

**Config file.** `$XDG_CONFIG_HOME/torrentctl/config.toml`, or the file
`--config` names, which must then exist. It takes `url` and `token_file`, and
an unknown key is an error:

```toml
url        = "unix:/run/torrentd/api.sock"
token_file = "/home/me/.config/torrentctl/token"
```

**Logs.** `$XDG_STATE_HOME/torrentctl/torrentctl.log`, never the terminal, at
`info`. `TORRENTCTL_LOG` takes a `tracing` filter
(`TORRENTCTL_LOG=debug`, or `torrentctl=debug`) for more, and
`TORRENTCTL_LOG_FORMAT=json` writes one JSON object per line. Past 10 MiB the
file rotates to `torrentctl.log.1`, keeping four rotated files. Every request
carries a fresh W3C `traceparent`, and its log line records that and the
daemon's `x-request-id`, which find it in the daemon's log and traces. A
panic is logged with its backtrace. Where the log cannot be opened, torrentctl
runs without one and says why on stderr as it exits.

**Keys.** `?` lists the keys on every screen, `1` to `n` (or `Tab`) switch
screens (Dashboard, Torrents, Profiles, then Pool, which appears only when the
daemon has `[pool]`), and `:`
opens a command line (`:dashboard`, `:torrents`, `:profiles`, `:pool`,
`:add`, `:reload`, `:help`, `:quit`).

**Colour.** Truecolor terminals get the full palette, others 256 colours, and
`NO_COLOR` none. Every state also carries a symbol, so nothing is carried by
colour alone.

**The API client is generated, not written.** It talks to the daemon only
through a client [spargen](https://github.com/getkono/spargen) generates at
build time from `docs/api/openapi.json`. It is therefore also a second,
independent consumer of that document: `mise run test-torrentctl` drives the
generated client against a real daemon.

## Profiles

One config file drives everything; unknown keys are a fatal error, inside
`[[profile]]` tables too. See
[`deploy/torrentd.sample.toml`](deploy/torrentd.sample.toml), which documents
every key, and
[`deploy/torrentd.multi-account.sample.toml`](deploy/torrentd.multi-account.sample.toml),
a complete two-account configuration with nothing commented out.

A **profile** is one libtorrent session with its own network posture, identity
and directories. At least one is required, and there is no default profile:
every profile states how it reaches the network, because the alternative —
the host's own interfaces with DHT enabled — is the least private posture the
daemon has, and it should not be what you get by writing nothing. `POST
/v1/torrents` therefore always requires `profile_id`.

```toml
[[profile]]
id                = "public"
network           = "host"          # binds this machine's interfaces
listen_interfaces = "eth0:6881"     # not 0.0.0.0 beside a vpn profile
dht               = true            # off unless written

[[profile]]
id                      = "acct_a"
network                 = "vpn"     # binds a tunnel; dht/pex/lsd forced off
vpn_type                = "wireguard"
vpn_config              = "/etc/wireguard/wg-acct-a.conf"
vpn_interface           = "wg-acct-a"
port_forward            = "natpmp"
identity                = "custom"    # required on vpn: "honest" or "custom"
peer_fingerprint        = "-qB5310-"  # custom only: 8-char peer-id prefix,
user_agent              = "qBittorrent/5.3.1"  # and the same client's agent
allowed_tracker_domains = ["tracker.example.com"]  # required on vpn
```

> **Client identity.** Every `vpn` profile states `identity`, with no default.
> `"honest"` announces the libtorrent the daemon runs on. `"custom"` announces
> the `peer_fingerprint` and `user_agent` written beside it, and changes those
> labels only: the extension handshake, the announces and the rest of the wire
> behaviour stay libtorrent's. **Some trackers prohibit a client that reports
> itself as another**, so check the tracker's rules before choosing it.
> Profiles may share an identity; it is not what keeps accounts apart.

> **Account isolation.** A `vpn` profile without `allowed_tracker_domains`, two
> profiles whose `allowed_tracker_domains` overlap unless both set
> `allowed_tracker_urls`, a host profile listening on `0.0.0.0` or `[::]`
> beside a `vpn` profile, and a custom `peer_fingerprint` starting `-LT` are
> refused at load. See
> [docs/running.md](docs/running.md#account-isolation) for what each means.

A `vpn` profile pins every socket to its tunnel address and disables DHT, PEX
and LSD unconditionally — there is no key that turns them back on. Its
listening port is either static or negotiated over NAT-PMP against the tunnel
gateway (ProtonVPN's ephemeral ports, renewed continuously, with the live
socket rebinding when it changes).

Verify a tunnel before trusting it, with no torrents, no session and no
tracker involved
([docs/running.md §9](docs/running.md#checking-the-vpn-on-its-own)):

```bash
torrentd --config … vpn check --profile acct_a   # --bring-up also raises it
```

## Security posture

Private trackers ban permanently for cross-contamination between accounts, so
a `vpn` profile's isolation is layered:

- **Tunnel binding** — listen and outgoing sockets are source-bound to the
  tunnel address, never `0.0.0.0`, and DHT, PEX and LSD are off with no key to
  turn them on, so seeding is tracker-only.
- **Health monitor** — every 30s it checks the tunnel address and, for
  WireGuard, the latest-handshake age, or, for OpenVPN, whether `openvpn` is
  connected to its server. On loss, change, a stale handshake, or an
  `openvpn` that stays disconnected it
  pauses that profile's torrents and **fences** it: no auto-restart, and
  `add`/`resume` return 409 until an operator lifts the fence
  ([docs/operations.md](docs/operations.md#recovering-a-fenced-profile)).
- **Online/offline** — an operator can hold one profile offline, or every
  profile with `POST /v1/profiles/offline-all`. Offline pauses the profile's
  whole libtorrent session, so torrents added to it later are held too, stops
  its DHT node where a host profile runs one, and refuses adds and adoptions
  into it. The choice is persisted in the state
  directory and applied at boot before any torrent is loaded.
- **Kill switch** (opt-in) — a fail-closed nftables table confining the
  daemon's egress to loopback and to each profile's own tunnel from that
  tunnel's address, so while the table stands a dropped tunnel fails closed at
  the kernel regardless of socket binds or poll timing, and one profile's
  traffic cannot leave by another's tunnel. A table flushed or replaced by
  another tool is caught on the next 30s check, which fences every `vpn`
  profile until it is intact again; until then the source binding is the only
  guard. It does not put DNS through the tunnel: tracker lookups go to the
  host's resolver, which must be on loopback and is visible upstream unless
  the resolver itself is routed through a tunnel. It is
  refused beside a `network = "host"` profile, whose egress it would drop, and
  beside an OpenVPN profile, whose own connection to the provider it would
  drop. Running as its own user, the daemon raises WireGuard links with `ip`
  and `wg` under `CAP_NET_ADMIN`, and the ruleset exempts each tunnel's own
  encrypted transport.

**Checking a tunnel without seeding anything** — its flags, verdicts, exit
status, and what a pass does and does not establish are in
[docs/running.md §9](docs/running.md#checking-the-vpn-on-its-own).

The eight rules this is built on, and why each exists, are documented on the
`torrentd-engine::profile` module — where the code that enforces them is. The
operational side of each knob, including what the kill switch costs and what
it needs, is in [`deploy/torrentd.sample.toml`](deploy/torrentd.sample.toml),
which is the file an operator actually edits.

`allowed_tracker_domains` is the tracker guard, and every `vpn` profile must
set it. A torrent enters a profile that sets it only when every tracker it
announces to is on one of those domains, and it announces to at least one — on
every add path: the API, pool adoption, and the startup reload of resume data
and `.torrent` files. It compares only the tracker's host, so it keeps apart
accounts on different trackers and cannot tell two accounts on one tracker
apart. For those, `allowed_tracker_urls` binds each profile to announce-URL
prefixes carrying its own passkey, held on the same add paths, and two
profiles whose domain lists overlap are refused at load unless both set it.
Together they keep one account's torrent, and its passkey, from being
announced from another account's tunnel; neither is an egress control. Public
content that wants DHT belongs in a `network = "host"` profile.

## Authentication

**Required, one way or the other.** The daemon refuses to start unless you
have either configured `[auth]` or written `allow_unauthenticated = true`;
[docs/running.md §6](docs/running.md#6-authentication--required-one-way-or-the-other)
says when running without `[auth]` is safe and which keys take a restart
rather than a `SIGHUP`.

Every credential is a **bearer token**, sent as `Authorization: Bearer …`, and
there are two kinds, hashed differently on purpose. The **operator password**
is human-chosen and therefore low-entropy, so it gets Argon2id at `m=19456,
t=2, p=1` — pinned in `crates/torrentd/src/auth.rs` and held by a test, rather
than inherited from the `argon2` crate's defaults so that a dependency bump
cannot quietly move it. It is verified once per `POST /v1/sessions`, which
exchanges it for a **session token** (`tds_…`) and is rate-limited per client
and daemon-wide. **Static tokens** (`tdp_…`) are 256 bits this daemon
generated, so there is nothing to guess and SHA-256 is correct; Argon2 on
every Prometheus scrape would burn ~50 ms of CPU per request by design.

```bash
torrentd --config … hash-password
torrentd --config … new-token --name prometheus --scopes metrics
```

A static token is printed once and never stored; only its hash goes in the
config. Session tokens are looked up server-side by their hash, so there is
nothing to forge, and `DELETE /v1/sessions/current` is a real revocation. They
live in memory: a restart signs everyone out. With no cookies there is no
cross-site request forgery to defend against.

Scopes are coarse on purpose. `read` covers every safe operation, and `write`
covers everything that changes state and implies `read`. `metrics` covers
`/metrics` **and nothing else**, so a scrape credential can never reach the
control plane. A session bought with the password carries `read` and `write`,
never `metrics`.

People can also sign in with an **OpenID Connect provider** (`[auth.oidc]`),
instead of the password or beside it; their session carries the scopes their
roles map to, and a person with no mapped role gets none
([docs/running.md §6b](docs/running.md#6b-sign-in-with-an-openid-connect-provider)).

Each operation declares the scope it needs in the document, and that same
declaration is what the daemon checks.

## Reverse proxy

torrentd does not terminate TLS and will not; `deploy/Caddyfile` and
`deploy/compose.yaml` are a working pair that does. Forwarding headers are
read only from peers listed in `trusted_proxies`, empty by default; which
headers, what they feed, and what your proxy must strip are
[docs/running.md §6a](docs/running.md#6a-reverse-proxy).

## Metrics

`GET /metrics`, Prometheus text format, everything namespaced `torrentd_*` and
gated behind its own `metrics` scope so a scrape credential can never reach the
control plane.

Per-session series carry a `profile_id` label. Per-*torrent* series are
deliberately absent — they are unusable at 10K+ torrents, and the HTTP API
serves per-torrent status on demand.

Every series, its labels, which instances carry it, when it first exists, and
what it means are in [`deploy/metrics.md`](deploy/metrics.md), the one
authoritative list; the alert rules in [`deploy/prometheus/`](deploy/prometheus)
and the Grafana dashboard in [`deploy/dashboard.json`](deploy/dashboard.json)
read only series it holds.

## Deployment

`deploy/` has a hardened systemd unit (`Type=notify`,
`RestartPreventExitStatus=78`, resource limits), a multi-stage `Containerfile`, and a
`compose.yaml`, which builds the image from source; each release publishes
the same image, signed, as `ghcr.io/d18580b/torrent` ([Install](#install)).
Run torrentd as its own user. Setup is
[`docs/running.md`](docs/running.md), whose §8 also brings up the compose
stack, and §9 has the day-one runbook for WireGuard behind the kill switch.

On Kubernetes, [`docs/kubernetes.md`](docs/kubernetes.md) lists what the
cluster must provide (kernel, Pod Security level, storage, network and
resources), then deploys the Helm chart of
[`deploy/helm/torrentd`](deploy/helm/torrentd) through FluxCD, with example
values for a host-only and a multi-account VPN deployment.

### The daemon's command line

`--config <PATH>` comes first and is required by everything but `openapi`.
With no subcommand, `torrentd` runs the daemon.

| Invocation | What it does |
| --- | --- |
| `torrentd --config … --check-config` | Validate the file and exit, `78` on a refusal, without starting anything. With `network_kill_switch = true` it also checks that `nft` runs and that it is not uid 0. With a `vpn` profile or the kill switch it also refuses a process without `CAP_NET_ADMIN` and prints the boot's VPN preflight. The uid and the capability are judged for the invoking process: plain `sudo` is uid 0, and `sudo -u torrentd` lacks the unit's `CAP_NET_ADMIN`, so for such a config [docs/running.md §8](docs/running.md#8-start-it) gives the `systemd-run` invocation that judges the daemon as the unit runs it. Without either, run it as the daemon's user: `sudo -u torrentd torrentd --config … --check-config`. |
| `torrentd --config … vpn check` | Check every `vpn` profile's tunnel without seeding anything. `--profile ID` checks one, `--json` prints JSON, `--egress IP:PORT` requires a reply from a socket bound to the tunnel, `--bring-up` raises a tunnel that is not up (needs `CAP_NET_ADMIN`), and `--as-uid UID` renders and dry-runs the kill-switch ruleset for that uid, the daemon's, rather than the invoker's. |
| `torrentd --config … pool scan \| status \| check \| orphans [--limit N]` | The managed pool ([Managed pool](#managed-pool)). |
| `torrentd --config … hash-password`, `new-token --name N --scopes S` | Generate `[auth]` values ([Authentication](#authentication)). |
| `torrentd --config … net-cleanup` | Remove what a daemon that did not exit cleanly left on the host: its uid's kill-switch table and the WireGuard links it raised, with their `ip rule`s. The packaged unit runs it as `ExecStopPost=` after every exit, so it is rarely typed. It needs `CAP_NET_ADMIN`, refuses while a daemon holds the state directory, and exits `1` when something it found would not go. |
| `torrentd openapi [--out PATH]` | Print the API's OpenAPI document. |

## Testing

Every command below lives in [`mise.toml`](mise.toml), and
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs each check as
that task rather than a second copy of the command; besides each job's setup,
it spells out nothing for itself. So do the field-name grep and the
unannotated-`let _ =` check (`mise run lint-tracing`), the source file-length gate
(`mise run size-check`), the container image build (`mise run container`),
the release-build feature check that `fault-injection` and `test-support`
resolve off (`mise run release-features`), the check that systemd accepts
`deploy/torrentd.service` and that its `ExecStopPost=` cleanup, exit-78
restart guard and empty capability set are still there
(`mise run unit-check`), and the `convco` check over a pull request's commit range
(`mise run commit-lint BASE..HEAD`). `RUSTFLAGS=-D warnings` comes from the
same file, so a local `mise run` denies warnings exactly as CI does. The two
builds on a moving nightly, `test-rust-asan` and `fuzz`, only print them.

```bash
mise run verify          # every CI check a dev machine can run (verify-all: the rest)
mise run check           # fmt + clippy, warnings denied
mise run test            # unit + in-memory; no libtorrent, no network
mise run test-fault-injection  # the same, in the alert drill's fault-injection build
mise run deny            # cargo-deny: advisories, licenses, bans, sources
mise run test-shim       # Layer 2: the C ABI boundary
mise run sanitizer-toolchain  # install the nightly test-rust-asan and fuzz build on (once)
mise run test-shim-asan  # the shim's buffer ownership under AddressSanitizer (needs clang and its ASan runtime)
mise run test-rust-asan  # the shim, unit and lifecycle suites under AddressSanitizer (needs clang and sanitizer-toolchain)
mise run test-lifecycle  # Layer 3: real libtorrent against real disk
mise run test-daemon     # Layer 3: spawns the binary, drives it over HTTP
mise run test-torrentctl # Layer 3: torrentctl's generated client against the daemon
mise run test-netns      # kill switch, WireGuard and the daemon in private network namespaces (host tools, kernel modules and /etc/wireguard it needs: CONTRIBUTING.md's test-netns row)
mise run openapi         # regenerate docs/api/openapi.json after an API change
mise run openapi-check   # fail if the committed document is stale
mise run unit-check      # systemd-analyze verify deploy/torrentd.service and its safety directives
mise run test-alerts     # promtool over deploy/prometheus (needs podman or docker)
mise run test-k8s        # the Helm chart on k3s in k3d, driven end to end (needs docker and the image `mise run container` builds: CONTRIBUTING.md's test-k8s row)
mise run fuzz            # every fuzz target for 30 s; `fuzz <target> <seconds>` for one (needs sanitizer-toolchain)
mise run test-all        # test and every test-* task above but test-k8s, in turn, then fuzz (so sanitizer-toolchain and test-netns's namespaces too); not check, deny or openapi-check
mise run bench -- memory-scaling --count 50000   # Layer 4: each subcommand fails on a breach of crates/torrentd-bench/budgets.toml
mise run bench -- pool-scan --size ci            # the pool at the size CI runs; the default, full, takes minutes
```

`mise run vpn-check <config> [-- <flags>]` runs `vpn check` (see
[Profiles](#profiles)) from a source checkout, against a real tunnel.

## Releasing

[`release-plz.yml`](.github/workflows/release-plz.yml) keeps one release
pull request open, from the branch `release-plz-next`, and refreshes it on
every push to `master`. Merging it cuts the release.

Each refresh dispatches the release pull request's checks, but they don't
start until someone approves them. The run waits on the `release-ci`
environment: open the `Release` run on `release-plz-next` (linked from the
pull request's checks) and choose *Review deployments*, then *Approve*. The
approved run runs CI and the dry run of the release builds, then reports
`release gate`. `master` requires that check, so the pull request merges only
once it's green. A waiting run takes no runner, and the next push to `master`
cancels it and dispatches a new one. Approve only the run you mean to merge.

Squash, rebase and
"Create a merge commit" all release. With a merge commit, release-plz tags
the pull request's head, and the workflow moves the tag to the merge commit
only when that head is one of its parents and both have the same tree. So
merge only once `release-plz-next` is up to date with `master`: after a
push to `master`, wait for the workflow's `release pull request` job to
refresh it.

When the `release-plz release` job fails, nothing is built or published, and
the tag and the draft release stay behind. The job's error says which case
it is:

- **GitHub did not verify the tagged commit, or an API call failed.** Re-run
  the failed run. It resumes the draft release, then moves and checks the tag
  again.
- **The tag names a commit the merge did not release** (`... neither the
  released commit ... nor a parent of it with the same tree`). A re-run fails
  the same way. Delete the tag and the draft:

  ```bash
  gh release delete vX.Y.Z --repo d18580b/torrent --cleanup-tag --yes
  ```

  Then release the version from a pull request of your own. Do not wait for
  the workflow to open one. `master` already holds version X.Y.Z, so
  `release-plz update` treats it as already bumped. It can find nothing to
  change, delete `release-plz-next`, and open no release pull request.
  `release-plz release` does not need one. It releases the version
  `Cargo.toml` holds when that version's tag is missing, on the merge of any
  pull request from a `release-plz-` branch of this repository. Use a name
  of your own: the workflow overwrites `release-plz-next` and deletes the
  timestamped `release-plz-<date>T<time>Z` branches. The branch must not
  change any version, and an empty commit is enough:

  ```bash
  git switch -c release-plz-retry-vX.Y.Z origin/master
  git commit --allow-empty -m "chore: release vX.Y.Z again"
  git push origin release-plz-retry-vX.Y.Z
  gh pr create --repo d18580b/torrent --base master \
    --head release-plz-retry-vX.Y.Z --title "chore: release vX.Y.Z" \
    --body "Releases vX.Y.Z, whose first tag was refused and deleted."
  gh workflow run release-plz.yml --repo d18580b/torrent \
    --ref release-plz-retry-vX.Y.Z
  ```

  Its own `release gate` check fails, because the check from the dispatched
  run is the one that counts. Approve that run, as for the release pull
  request, then squash-merge it once `release gate` is green. If the workflow did open a release pull request for
  vX.Y.Z after all, merging that one releases it the same way.

A published release is immutable. Neither path changes one.

When the `image manifest list (ghcr.io)` job fails at `Anyone can pull the release's
image, with no login`, the image is pushed, but anonymous clients cannot
pull it, and the release stays a draft. The usual cause is a private
package: set the `torrent` package's visibility to public (the package's
settings on GitHub, Danger Zone), then re-run the failed jobs.

The `helm chart (ghcr.io)` job fails the same way at `Anyone can pull the
release's chart, with no login`, and the release stays a draft. The first
release that pushes the chart creates its package, `charts/torrentd`, and
GitHub makes a new package private, so that release always stops here: set
the `charts/torrentd` package's visibility to public the same way, then
re-run the failed jobs. The job also refuses a chart whose `version` or
`appVersion` in `deploy/helm/torrentd/Chart.yaml` is not the release's;
the release pull request moves both, so that means the file was edited on
`release-plz-next` or after it was refreshed.

## Contributing & license

Development setup, coding standards and the commit convention are in
[`CONTRIBUTING.md`](CONTRIBUTING.md). Apache-2.0, see [`LICENSE`](LICENSE).
