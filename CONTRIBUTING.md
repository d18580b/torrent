# Contributing to torrentd

`torrentd` is a headless torrent seeding daemon for libraries already on disk; how large a
library it has been measured at is what `mise run bench` reports, against
[`crates/torrentd-bench/budgets.toml`](./crates/torrentd-bench/budgets.toml). It is seed-only
unless a profile names a `download_dir`, and even there only a torrent added with
`"download": true` fetches payload: a change must keep every other torrent, an adopted one
included, in upload mode. The full architecture and
non-goals are spelled out in [`README.md`](./README.md) and
[`docs/running.md`](./docs/running.md). Read them before starting.

## Development environment

### Supported host

Linux on x86_64 and arm64 (aarch64). Verified on:

- Fedora 43 (kernel 6.18+), GCC 14, x86_64
- Ubuntu 24.04, GCC 13, x86_64 and arm64 (CI's `arm64` job runs the tests and the shim, lifecycle, daemon and torrentctl suites there)

The binary is not supported on Windows or macOS.

### System prerequisites

You need a working C/C++ toolchain plus CMake to build the vendored libtorrent and Boost;
the package lists for Fedora and Ubuntu are in
[`docs/running.md` §1](docs/running.md#1-packages).

### Rust toolchain

The latest stable release, named by the `stable` channel in
[`rust-toolchain.toml`](./rust-toolchain.toml), which local builds, CI, and the container image
all use. It floats: nothing is bumped by hand, and anything a new release breaks (usually a new
clippy lint) is fixed in the tree when it lands. On first invocation `rustup` will fetch it
automatically (`rustup update` moves you to a newer release); if you don't have rustup yet:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

No older release is supported, and `Cargo.toml` declares no `rust-version`.

### Developer tooling (mise + hk)

Formatting, linting, and the git hooks are managed with [`mise`](https://mise.jdx.dev)
(at least the `min_version` in `mise.toml`, the release CI pins) and
[`hk`](https://hk.jdx.dev). `mise` provisions the pinned `hk` and `convco`, and every
fmt/lint/test command is defined once in [`mise.toml`](./mise.toml) so local runs and CI
stay in lock-step.

```bash
mise install     # provision hk + convco (from [tools] in mise.toml)
mise run setup    # install the nightly rustfmt toolchain and activate git hooks (once)
```

Everyday tasks:

| Command            | What it does                                             |
| ------------------ | -------------------------------------------------------- |
| `mise run fmt`     | Check formatting (nightly rustfmt)                       |
| `mise run fmt-fix` | Apply formatting                                         |
| `mise run lint`    | Clippy across the workspace, warnings denied             |
| `mise run lint-fix`| Clippy autofix                                           |
| `mise run test`    | Workspace unit tests (see Test, below)                   |
| `mise run check`   | fmt + lint                                               |
| `mise run size-check` | Fail on a source file over 2689 lines not in `.size-baseline` (see Style) |
| `mise run verify`  | Every CI check a stock dev machine can run, in CI's order — run before opening a PR |
| `mise run verify-all` | `verify` plus the CI jobs needing clang, netns, podman/docker, k3d or musl-gcc; its `test-k8s` needs rootful docker, a rootless runtime delegated `cpuset`, or KVM and qemu for the lima guest it then starts (see `test-k8s` below) |
| `mise run test-all`| every automated test layer, including the ignored ones (not `deny` or `bench`) |
| `mise run native`  | Provision the shared libtorrent prefix (see Build)       |
| `mise run native-clean` | Delete every cached native prefix                   |
| `mise run mutants <crate>` | Mutation testing, one crate (see Test, below)        |
| `mise run vpn-check <config> [-- <flags>]` | Verify a real VPN configuration (see below) |

Formatting requires **nightly rustfmt** (`imports_granularity`/`group_imports` are
unstable). It runs on the latest nightly, `RUSTFMT_TOOLCHAIN` in `mise.toml`, its only
definition: `mise run setup` installs it (rerun `mise run rustfmt-toolchain` to update it),
and the `fmt` tasks invoke `cargo +$RUSTFMT_TOOLCHAIN fmt`. Everything else
builds/lints/tests on the stable toolchain.

`vpn-check` is deliberately outside every `test` task: it needs a real host
with real tunnels and is meaningless in CI. It takes a config path, forwards
any trailing flags to `torrentd … vpn check`, and exits with that subcommand's
status, which [docs/running.md](docs/running.md#checking-the-vpn-on-its-own)
defines along with what a pass does and does not establish.

```bash
mise run vpn-check /etc/torrentd/torrentd.toml
mise run vpn-check /etc/torrentd/torrentd.toml -- --bring-up --json
```

### Git hooks

`mise run setup` runs `hk install`, wiring up the hooks defined in [`hk.pkl`](./hk.pkl):

- **pre-commit** — formats and clippy-fixes the *staged* snapshot and re-stages the result,
  so what you commit is already clean.
- **commit-msg** — enforces [Conventional Commits](https://www.conventionalcommits.org)
  via `convco` **at commit time**. `feat:`, `fix:`, `chore:`, `build:`, `ci:`, `docs:`,
  `refactor:`, `style:`, `perf:`, `test:` (optionally scoped, e.g. `feat(engine):`).
- **pre-push** — runs only the checks that compile nothing: `fmt`, `lint-tracing`, `size-check`,
  and, when their files changed, `lint-workflows`, `helm-lint`/`helm-test` and `release-features`.
  Clippy and the tests are left to `mise run verify` (and CI), so a push costs seconds.

### Submodules

Vendored C/C++ dependencies live under `vendor/` as git submodules, `vendor/libtorrent`
(arvidn/libtorrent) and `vendor/boost` (the boostorg/boost super-repo), declared in
[`.gitmodules`](./.gitmodules); `git submodule status` prints the commit each is pinned to.

After cloning the repo:

```bash
mise run native     # submodules, then the one-off libtorrent build
```

The Boost super-repo references ~150 sub-repos. With `--depth 1` (which `mise run native`
uses) the total clone is roughly 1.5 GB. Without it, over 4 GB.

The submodules are needed to *provision* the native prefix described below; once you have
one, building does not need them, which is how CI skips the clone when the prefix cache
hits. One exception: the shim FFI suite reads `.torrent` fixtures straight out of
`vendor/libtorrent/test/test_torrents`, so `cargo test -p libtorrent-sys --features
shim-tests` needs that submodule on disk regardless.

## Build

```bash
cargo build --workspace          # debug
cargo build --workspace --release
```

The system packages are under [System prerequisites](#system-prerequisites), and
[`docs/running.md` §3](docs/running.md#3-build) has the build itself.

### The shared native prefix

`libtorrent-sys` builds Boost and libtorrent into a content-addressed directory outside
`target/`:

```
${XDG_CACHE_HOME:-~/.cache}/torrentd/native/lt-<key>/      Boost headers + libtorrent.a
${XDG_CACHE_HOME:-~/.cache}/torrentd/native/shim-<key>/    the compiled C shim
```

The first build is **slow** (5–15 min depending on host). Every build after it — any cargo
profile, any feature set, any git worktree, and after any `cargo clean` — reuses the same
prefix and costs about a second. The key covers both submodule pins, your C++ compiler's
version and target, the OpenSSL version, and the contents of `build.rs` and the shim, so a
rebuild happens when, and only when, one of those actually changes.

| Task | Effect |
| --- | --- |
| `mise run native` | Fetch submodules and provision the prefix |
| `mise run native-clean` | Delete every cached prefix (~115 MB per pinned version) |

Two consequences worth knowing:

- **`cargo clean` no longer resets everything.** It clears `target/` but leaves the native
  prefix, which is the point. To force the native build too, use `mise run native-clean` or
  `LIBTORRENT_SYS_FORCE_REBUILD=1`.
- **Old prefixes are kept, not collected.** That is what makes reverting an edit instant, at
  roughly 115 MB per distinct key. `mise run native-clean` is the reaper.

| Variable | Effect |
| --- | --- |
| `LIBTORRENT_SYS_CACHE_DIR` | Relocate the prefix root |
| `LIBTORRENT_SYS_PREFIX` | Build the shim against an existing libtorrent + Boost install instead of the vendored one |
| `LIBTORRENT_SYS_FORCE_REBUILD` | Ignore both stamps and rebuild |
| `LIBTORRENT_SYS_LIBSTDCXX_RPATH=1` | Embed the compiler's libstdc++ directory as an rpath in `libtorrent-sys`'s own test binaries, for a GCC whose runtime the loader does not find (off by default; `torrentd` never gets one) |

Deleting the cache directory by hand is safe even with a warm `target/`: the build script
registers the stamp file with `rerun-if-changed`, so cargo treats its disappearance as a
reason to re-run and rebuild rather than linking against paths that no longer exist.

## Test

Every test command is a mise task, and CI runs the same tasks:

| Task | Layer |
| --- | --- |
| `mise run test` | unit + in-memory; no libtorrent, no network |
| `mise run test-fault-injection` | torrentd's unit tests again in the alert drill's `fault-injection` build, where `POST /v1/faults` and `FaultEngine` exist |
| `mise run deny` | not a test: `cargo deny check` against `deny.toml` (advisories, licenses, bans, sources) |
| `mise run release-features` | not a test: fails if the release build resolves `fault-injection` or `test-support` on for `torrentd` or `torrentd-engine`. Reads `cargo metadata`; builds nothing. |
| `mise run lint-workflows` | not a test: actionlint (with shellcheck) and zizmor over `.github/`. Reads files only. |
| `mise run test-shim` | Layer 2, the C ABI boundary. Needs the `vendor/libtorrent` submodule for its `.torrent` fixtures. |
| `mise run test-shim-asan` | Layer 2 under AddressSanitizer and LeakSanitizer: the shim's buffer ownership, in a C++ binary against a libtorrent built with ASan (its first run builds that libtorrent: 5-15 min). Needs clang with its ASan runtime. |
| `mise run test-rust-asan` | `test-shim`, the unit tests of every crate that links libtorrent, and `test-lifecycle`, built on nightly with `-Zsanitizer=address` against that same instrumented libtorrent and an instrumented shim. Needs what `test-shim-asan` and `test-shim` need, and `mise run sanitizer-toolchain`. [`rust.sh`](./crates/libtorrent-sys/tests/asan/rust.sh) says where LeakSanitizer is off, and why `torrentctl` is left out. |
| `mise run test-lifecycle` | Layer 3, real libtorrent against real disk. No network. Its failing-disk tests mount a FUSE filesystem in a user and mount namespace of their own, so they need `/dev/fuse` and what `test-daemon`'s mounting tests need, and skip, or fail under `TORRENTD_REQUIRE_USERNS=1`, as those do. |
| `mise run test-daemon` | Layer 3, spawns the built binary and drives it over HTTP. Needs `cc`, for the preloaded libraries its pool and relocate tests build, and `/dev/shm` on another filesystem than `TMPDIR`, to relocate a torrent across. `TMPDIR` must also keep a file's unwritten ranges as holes, and count every block of a file written in full as allocated: the relocate copy tells a sparse file by its allocated blocks, and the pool tests' cross-device setup fails where either does not hold. Its full-target relocate test and its tests on failing filesystems (full, erroring and unmounted ones) mount a small tmpfs or a FUSE filesystem in a user and mount namespace of their own, so they need `unshare` and `mount` (util-linux), `/dev/fuse` and a kernel that lets this user mount there. Where AppArmor restricts that (`kernel.apparmor_restrict_unprivileged_userns=1`, as on Ubuntu 24.04), `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` lifts it. Left in place, each of these passes without having run, printing a `SKIPPED` line, unless `TORRENTD_REQUIRE_USERNS=1`, which CI sets, makes that a failure. |
| `mise run test-torrentctl` | Layer 3, torrentctl's generated client against a spawned daemon (builds `torrentd` first) |
| `mise run test-upgrade` | Layer 3, state the v0.2.0 release made, booted by this build. Needs x86_64, the only machine v0.2.0 shipped `torrentd` for: elsewhere it says so and skips, and under CI (`CI` set) fails. The first run downloads that release with `curl`, checks it with `sha256sum` and unpacks it with `tar` under `target/upgrade-from`, where it is kept. Its overlayfs test mounts in a user and mount namespace of its own, so it needs `unshare` and `mount` and a kernel that lets this user mount overlayfs there, which AppArmor restricts as it does for `test-daemon`. Where no such namespace can be made the test passes without having run, unless `TORRENTD_REQUIRE_USERNS=1`, which CI sets. |
| `mise run test-netns` | the VPN in a real kernel: the kill switch's nft rules, WireGuard's live links, the listen device, and the daemon end to end over a real tunnel, WireGuard and OpenVPN, each in a private network namespace. Needs unprivileged user namespaces, `nft`, `wg`, `ip`, `unshare` and `nsenter` (util-linux 2.38 or later, for `unshare --map-user`), `openvpn` 2.6 or later and `openssl` for the OpenVPN test, an `/etc/wireguard` directory (`wireguard-tools` ships one), a `/dev/net/tun` anyone may open, and the `wireguard`, `nf_tables`, `veth` and `tun` modules loaded. It first runs `netns-tools`, which builds a pinned miniupnpd and natpmpc under `target/`: the first run downloads them, and needs `cc`, `make`, `pkg-config`, `curl`, `tar`, `gzip`, `xz`, `bzip2` and `sha256sum`. Its tests run `ss` (`iproute2`), and one runs `python3`. Last it runs `test-lifecycle`'s failing-disk tests again, with `TORRENTD_REQUIRE_USERNS=1`. |
| `mise run test-alerts` | `promtool` checks `deploy/prometheus`'s alert rules and runs their fixtures. Needs podman or docker. |
| `mise run test-k8s [image] [archive]` | the Helm chart installed on k3s, in a k3d cluster of its own that it deletes on exit: a `host` release seeding a fixture torrent to a second one, and a `vpn` release behind the kill switch whose WireGuard peer is another pod. Checks the probes, a metrics scrape with the metrics token, the seeding, tracker DNS through the carve-out, that nothing leaves the vpn pod outside the tunnel but the carve-outs, a clean `kubectl delete pod` restart, and a config Secret reloaded without one; [`deploy/k8s-test/run.sh`](./deploy/k8s-test/run.sh) lists each failure. Installs the image `mise run container` builds (`localhost/torrentd:dev`). Needs `python3` and a docker that k3s can run in, which needs the `cpuset` cgroup controller: one of (1) a rootful docker daemon, at `DOCKER_HOST` or `/var/run/docker.sock`; (2) a rootless runtime (rootless docker, or podman's docker-compatible socket through `DOCKER_HOST`) whose systemd user manager is delegated `cpuset`, which stock Fedora's is not; or (3) `/dev/kvm` readable and writable, `qemu-system-$(uname -m)` and `qemu-img`. For (1) and (2) the host's `wireguard` and `nf_tables` modules must be loaded. Where only (3) holds, the task starts a lima guest itself ([`deploy/k8s-test/lima.yaml`](./deploy/k8s-test/lima.yaml), `limactl` from mise) with a rootful docker inside, as the user, with no root, no edits under `/etc` and no new login; the first run downloads an Ubuntu cloud image and takes some minutes. `K8S_TEST_VM=1` forces the guest and `K8S_TEST_VM=0` forbids it; with no route open the task fails naming what is missing. The guest is stopped on exit and its disk kept in `${XDG_CACHE_HOME:-~/.cache}/torrentd-k8s-test` (`K8S_TEST_VM_HOME` moves it; name a directory that does not exist yet, which the task then makes and owns, since it never changes the modes of a directory it did not make or deletes an instance it did not create) for the next run; `LIMA_HOME=~/.cache/torrentd-k8s-test limactl delete --force k8s` deletes it, and `limactl prune` the cached image. A failure writes every pod's logs, description and events to `target/k8s-test`; `K8S_TEST_KEEP=1` leaves the cluster, and the guest, up. |
| `mise run test-all` | every row above except `deny`, `release-features` and `test-k8s`, in order, then `fuzz` (Fuzzing, below), so it needs what `test-shim`, `test-rust-asan`, `test-netns` and `test-alerts` need |
| `mise run bench -- <subcommand>` | Layer 4: alert throughput, memory per torrent, startup time, and the pool's scan, match and adopt preview over a synthetic pool. Each subcommand exits non-zero on a breach of [`crates/torrentd-bench/budgets.toml`](./crates/torrentd-bench/budgets.toml), or where the work it timed failed. CI's `bench` job runs the pool at `--size ci`; the default, `--size full` (a million files, 5,000 torrents), takes minutes and is where the README's figures come from. A budget may only tighten: raising one needs the measured run that shows why. |

Layers 2 and 3 are `#[ignore]`d or feature-gated so `mise run test` stays fast.
Layer 2 runs as its own CI job; the four Layer 3 suites share one, and
`test-netns` (the `vpn-netns` job), `test-alerts` and `test-k8s` (the `k8s`
job, on the image the `container` job built) each have their own.

### Mutation testing

[cargo-mutants](https://mutants.rs/) changes the code one mutant at a time and
reports each mutant no test fails on as `missed`: code the tests execute without
constraining. Run it through these tasks, never bare `cargo mutants`: each one
hands cargo-mutants' copies of the tree the cached native prefix, which a copy
cannot find for itself (mise.toml's mutants section says why). Results land in
`target/mutants.out`; `.cargo/mutants.toml` holds the settings every run shares.

| Task | Mutates |
| --- | --- |
| `mise run mutants <crate> [--file <glob>]... [-- <flags>]` | one crate, or the files in it each `--file` glob matches; flags after `--` go to cargo-mutants (`-- --list`, `-- --iterate`) |
| `mise run mutants-diff [base]` | the Rust lines changed since `base` (default `origin/master`), uncommitted edits included |
| `mise run mutants-shard <k/n>` | shard `k` (from 0) of `n` of every mutant in the workspace, less the suites' files |
| `mise run mutants-suite <suite> [-- <flags>]` | the files one ignored suite constrains, with its ignored tests included: `lifecycle`, `daemon`, `torrentctl`, `netns`, `tunnel` or `fault-injection`, each needing what its `test-` task needs (`tunnel` needs what `test-netns` needs) |

The files `mutants-suite` covers (mise.toml's `TORRENTD_MUTANTS_*` lists) are left
out of `mutants-diff` and `mutants-shard`, whose runs cannot reach their decisive
tests. In the `Mutants` workflow a missed mutant never fails a check, and an
unfinished nightly run always does: on a pull request it runs `mutants-diff`
against the base for as many mutants as fit in 12 minutes, inside a 28-minute job
that always ends green (a native-cache miss skips the run rather than fetching the
submodules), and nightly it runs `mutants-shard` in 80 shards and `mutants-suite`
beside them, each of which fails if it times out or cargo-mutants stops part-way.
Each job uploads its `mutants.out` as an artifact, and each nightly one lists its
survivors in its summary.

### Fuzzing

The parsers of input the daemon did not write (another client's `.fastresume`,
a magnet's info dict from a peer, a resolver's DNS answer, a NAT-PMP gateway's
datagram, a request's forwarding headers, a provider's `.ovpn` and WireGuard
`.conf`) have [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html)
targets in `fuzz/`, run by libFuzzer under AddressSanitizer with debug assertions
on. `fuzz/src/lib.rs` says what each target feeds its parser and asserts of the
answer; each compiles the daemon's own source file by path, so a parser has to
stay in a file that needs nothing but `std`, the fuzz crate's dependencies, and
what `fuzz/src/lib.rs` stands in for.

| Task | Runs |
| --- | --- |
| `mise run sanitizer-toolchain` | installs the nightly the targets build on (once) |
| `mise run fuzz [target] [seconds]` | every target, or one, for `seconds` each (default 30), from the corpus under `target/fuzz/corpus` and the committed inputs in `fuzz/seeds` |

A failure leaves its input in `target/fuzz/artifacts/<target>/`, and this replays
it (`--target`, because a prebuilt cargo-fuzz otherwise builds for musl, where
AddressSanitizer cannot link):

```sh
cargo +nightly fuzz run --target "$(rustc -vV | sed -n 's/^host: //p')" <target> <file>
```

Once the parser is fixed, commit the input to `fuzz/seeds/<target>/`, which every
run replays. CI's `fuzz` job runs every target for 30 seconds, and the `Fuzz`
workflow nightly for 20 minutes each, on a corpus it keeps between nights.

Deploying it for real — packages, submodules, the service user, directories,
config, auth bootstrap, ulimits, and the drills worth running once before you
trust it — is in [`docs/running.md`](docs/running.md).

## Style

- `mise run fmt` — formatting (nightly rustfmt; see Developer tooling above)
- `mise run lint` — clippy, warnings denied

The pre-commit hook applies both automatically to staged changes. Do not commit code with
`unwrap()` outside tests — return a `Result` or expect-with-context.

- `mise run lint-tracing` — log field names, and discarded values

A `let _ =` outside test code drops whatever it binds, and a dropped `Result` drops its error
without a trace. Handle the value, or say why discarding it is right with
`// ignore-result: <reason>` at the end of that line or in the comment lines directly above
it; the task fails on a `let _ =` with neither. Test code is exempt: files under `tests/`,
files named `tests.rs`, and items gated by `#[cfg(test)]`.
[`scripts/lint-let-underscore`](./scripts/lint-let-underscore) holds the rules.

- `mise run size-check` — file length

No tracked source file (`.rs`, `.c`, `.cc`, `.cpp`, `.h`, `.hpp`, `.py`, `.sh`) may exceed
2689 lines. The files that already did when the gate landed are listed in
[`.size-baseline`](./.size-baseline), and that list may only shrink: the check also fails on
an entry whose file is now within the limit or no longer exists, so the change that brings a
file under the limit deletes its line. Never add a line; split the file instead. CI and the
pre-push hook both run it.

## Logging conventions

Logs are JSON lines (`tracing` + `tracing-subscriber`), the daemon's on stdout and
an operator subcommand's on stderr (its stdout is its result), with an RFC3339
`timestamp`, `level`, `target` and `message` on every event. Domain fields have
**one** spelling each, because log queries depend on it:

| Field | Notes |
| --- | --- |
| `profile_id` | The `id` of a configured `[[profile]]`. Always present — every torrent belongs to exactly one profile, and there is no implicit one. **Never** `slot_id`, its name before profiles; CI fails on that spelling in any `.rs` file under `crates/`. |
| `infohash` | Lowercase hex, 40 chars. **Never** `info_hash` — CI fails on that spelling in any `.rs` file under `crates/`. |
| `op` | The operation the event belongs to. Not a closed list: the engine names its own in the `#[instrument(fields(op = …))]` on each `TorrentEngine` method of `RealEngine` in `crates/torrentd-engine/src/real.rs` (e.g. `add_torrent`, `save_resume_data`, `apply_settings`); other events set it where they are logged (e.g. `alert_loop`, `verify_queue`, a pool plan step's own op, libtorrent's `operation` on a listen failure). `grep -rn 'op = ' crates/` finds them all. |
| `alert_type` | Lowercase `AlertKind`, e.g. `add_torrent`. |
| `error.kind` / `error.code` / `error.cause` | Short identifier, OS or libtorrent code, human-readable cause. |
| `vpn_iface`, `tunnel_ip` | Tunnel networking, on `vpn` profiles. |
| `pending_resume_count` | Outstanding `save_resume_data` calls. |
| `span` | Object holding the current span's `name` and fields. Fields recorded on a span (e.g. `op`, `infohash` from `#[instrument]`) appear here, **not** at the top level; only the event's own fields are flat. Absent when the event is outside any span. |

`error.kind` cannot be the first field in an `error!` macro — the macro name and
the field path are ambiguous to the parser. Put another field first.

Levels: `error` needs an operator, `warn` is an anomaly the daemon handled,
`info` is lifecycle, `debug` is per-alert detail. `log_level` sets every crate
of the workspace, and the reloadable `log_filter` key lays `EnvFilter`
directives over it, e.g. `log_filter = "torrentd_engine::handler::resume=debug"`.
`RUST_LOG`, where set, stands in for `log_level` and wins over `log_filter` on
any target both name, e.g. `RUST_LOG=info,torrentd_engine::handler::resume=debug`;
its directives are kept across every reload.

## Releasing

Nobody tags or uploads a release by hand. Every push to `master` runs
[`release-plz.yml`](.github/workflows/release-plz.yml), which keeps one pull
request open that moves every crate to the next version (one version for the
workspace, from the Conventional Commits since the last tag) and adds those
commits to [`CHANGELOG.md`](CHANGELOG.md), grouped by
[`cliff.toml`](cliff.toml). Its CI, which is full CI plus a dry run of the release
builds, waits for a maintainer to approve the run. The pull request merges
only once the resulting `release gate` check is green
([README.md § *Releasing*](README.md#releasing)). Merging it is the release: the workflow tags `vX.Y.Z`, builds the tarballs and the
image, signs and attests them, and publishes the release.
[`release-plz.toml`](release-plz.toml) holds the settings, and
[README.md § *Install*](README.md#install) what a release carries.

`mise run dist` and `mise run dist-musl` build the same tarballs locally into
`target/dist/`, with the same checks: each binary's `--version` is the
workspace version, the shipped `torrentd` serves exactly the committed
OpenAPI document (which a `fault-injection` build does not), and the musl
`torrentctl` is static.

## Reporting bugs

Open a GitHub issue with: kernel version, libtorrent submodule SHA, `cargo --version`
(for a release, `torrentd --version` in place of both),
and the JSON log output, at `debug` if it reproduces.
[`docs/running.md` §12](docs/running.md#12-capturing-a-log) says how to take it
from the running service and raise the level with `log_level`, or one
subsystem's with `log_filter`, and a reload rather than a restart. `RUST_LOG`
is read only at startup, so it applies to a
daemon you are starting anyway, such as one under `cargo run`; do not start a
second copy beside a running service to get a log.

The daemon redacts tracker credentials from its own JSON log before writing
it, at every level, logging a credential-carrying URL as its scheme and host
plus a marker such as `https://tracker.example/[redacted:1a2b3c4d]`; which
URLs count is set out in the
[`tracing_init` module documentation](crates/torrentd/src/tracing_init.rs).
What remains yours to check before pasting:

- tracker hostnames, which are logged as-is and still say which private
  trackers you use;
- credentials in any other shape, such as a secret in a parameter the module
  does not list or one that is not in a URL at all;
- anything that did not come from the JSON log on stdout: your config file,
  shell history, or anything the daemon printed to stderr, such as a panic
  or a startup error.
