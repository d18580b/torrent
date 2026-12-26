#!/usr/bin/env bash
# The Rust suites under AddressSanitizer: the shim FFI suite (test-shim), the
# unit and in-memory tests (test) of every crate that links libtorrent, and
# the lifecycle suite's real sessions (test-lifecycle), with every crate, the
# shim and libtorrent instrumented.
#
#   crates/libtorrent-sys/tests/asan/rust.sh     (or: mise run test-rust-asan)
#
# Stable rustc cannot link instrumented C++ (run.sh says why). Nightly's
# `-Zsanitizer=address` links rustc's own ASan runtime, and that runtime
# resolves the `__asan_*` calls of an instrumented shim and libtorrent as
# well as those of the Rust code:
#
#   1. prefix.sh provisions the instrumented libtorrent run.sh links, so one
#      build serves both;
#   2. its libtorrent and Boost are linked side by side under
#      target/rust-asan/prefix, the one-directory layout LIBTORRENT_SYS_PREFIX
#      takes;
#   3. cargo builds for the host target named explicitly, so build scripts
#      and proc macros, which the compiler runs, stay uninstrumented. The
#      shim is compiled by clang with CXXFLAGS=-fsanitize=address into a
#      cache of its own under target/rust-asan, and everything else into
#      target/rust-asan/target, apart from the stable builds;
#   4. the suites run, each whatever the ones before it said. An ASan report
#      aborts the test binary that made it.
#
# LeakSanitizer is on for every suite but torrentd's own (and
# torrentd-bench's, beside it). torrentd's tests give each test thread its
# own metric vectors and log counters through Box::leak
# (metrics_sink/external_commands.rs, tracing_init.rs), which LSan reports
# once the thread has ended; ASan's other checks still run there.
#
# torrentctl is left out. It links no libtorrent, and its end-to-end tests
# run its binary with a cleared environment, where no ASAN_OPTIONS reaches
# it, and LeakSanitizer reports the terminal its hang-up path forgets on
# purpose (main.rs, `hand_back`).
#
# Environment: as run.sh documents, and SANITIZER_TOOLCHAIN (mise.toml),
# the nightly to build on. Needs what run.sh needs, that nightly
# (`mise run sanitizer-toolchain`), and the vendor/libtorrent submodule for
# test-shim's .torrent fixtures.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
workspace=$(cd "$here/../../../.." && pwd)
cc=${LIBTORRENT_SYS_ASAN_CC:-clang}
cxx=${LIBTORRENT_SYS_ASAN_CXX:-clang++}
toolchain=${SANITIZER_TOOLCHAIN:-nightly}
out=$workspace/target/rust-asan

die() {
  echo "::error::rust-asan: $*" >&2
  exit 1
}

command -v "$cxx" >/dev/null || die "$cxx is not on PATH"
[ -f "$workspace/vendor/libtorrent/test/test_torrents/base.torrent" ] ||
  die "vendor/libtorrent is not checked out, and test-shim reads its fixtures (mise run native-fetch)"
host=$(rustc "+$toolchain" -vV | sed -n 's/^host: //p')
[ -n "$host" ] || die "rustc +$toolchain names no host (mise run sanitizer-toolchain)"

# Before LIBTORRENT_SYS_CACHE_DIR is pointed elsewhere below: prefix.sh
# finds, or builds, the instrumented prefix under the shared cache root.
prefix=$("$here/prefix.sh" | tail -1)
libdir=lib
if [ -d "$prefix/libtorrent/lib64" ]; then
  libdir=lib64
fi
rm -rf "$out/prefix"
mkdir -p "$out/prefix/include"
ln -s "$prefix/libtorrent/include/libtorrent" "$out/prefix/include/libtorrent"
ln -s "$prefix/boost/include/boost" "$out/prefix/include/boost"
ln -s "$prefix/libtorrent/$libdir" "$out/prefix/$libdir"

export LIBTORRENT_SYS_PREFIX=$out/prefix
# build.rs keys its shim cache on CXXFLAGS, so the instrumented shim could
# share the root with the plain ones; kept apart all the same, so that
# native-clean is not the only way to drop it.
export LIBTORRENT_SYS_CACHE_DIR=$out/cache
export CC=$cc CXX=$cxx
export CXXFLAGS="-fsanitize=address -fno-omit-frame-pointer"
# Appended to mise.toml's `-D warnings`.
export RUSTFLAGS="${RUSTFLAGS:-} -Zsanitizer=address"

# A report without a symbolizer is bare addresses; run.sh says where it is.
if [ -z "${ASAN_SYMBOLIZER_PATH:-}" ]; then
  symbolizer=$(command -v llvm-symbolizer || "$cxx" -print-prog-name=llvm-symbolizer || true)
  if [ -x "$symbolizer" ]; then
    export ASAN_SYMBOLIZER_PATH=$symbolizer
  fi
fi
checks=halt_on_error=1:abort_on_error=1

failed=()
suite() {
  local name=$1 leaks=$2
  shift 2
  echo "rust-asan: $name"
  if ! ASAN_OPTIONS="detect_leaks=$leaks:$checks" \
    cargo "+$toolchain" test --target "$host" --target-dir "$out/target" "$@"; then
    failed+=("$name")
  fi
}

suite test-shim 1 -p libtorrent-sys --features shim-tests
suite test 1 -p libtorrent-safe -p torrentd-engine -p torrentd-pool
suite test-lifecycle 1 -p torrentd-engine --test lifecycle -- --ignored
suite "test (torrentd)" 0 -p torrentd -p torrentd-bench

if [ "${#failed[@]}" -gt 0 ]; then
  die "failed under ASan: ${failed[*]}"
fi
