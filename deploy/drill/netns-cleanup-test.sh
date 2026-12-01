#!/usr/bin/env bash
# The drills' cleanup (`drill_cleanup` in netns.sh) held to what they rest on:
# a drill exits with its own verdict, whichever of its background processes
# has already gone, and leaves none of them running. No namespace, no root.
#
#   deploy/drill/netns-cleanup-test.sh
#
# Exits 0 when every case holds, 1 when any does not (each is printed).
set -euo pipefail

# One drill, as `netns-cleanup-test.sh <case> <verdict>` runs it below: the
# state `drill_topology` sets up, then what the case does to it. Prints the
# pids it started, which hold none of its stdout open.
if (($# == 2)); then
  source "$(dirname "$0")/netns.sh"
  trap drill_cleanup EXIT
  sleep 300 >/dev/null &
  peer_pid=$!
  # A child inherits an ignored signal: `deaf` starts a job that SIGTERM does
  # not end. Its 20 s is how long a cleanup that only waits for it takes.
  [[ $1 != deaf ]] || trap '' TERM
  sleep 20 >/dev/null &
  other=$!
  trap - TERM
  # shellcheck disable=SC2034  # netns.sh's
  cleanup_grace=1
  echo "$peer_pid $other"
  # Killed and reaped: the shell holds no job for it any more.
  gone() { builtin kill -KILL "$1"; wait "$1" 2>/dev/null || true; }
  case $1 in
    running | deaf) ;;
    peer-gone) gone "$peer_pid" ;;
    other-gone) gone "$other" ;;
    both-gone) gone "$other"; gone "$peer_pid" ;;
    # Gone between the cleanup listing its jobs and killing them.
    peer-going) kill() { unset -f kill; gone "$peer_pid"; builtin kill "$@"; } ;;
    other-going) kill() { unset -f kill; gone "$other"; builtin kill "$@"; } ;;
    # A kill returns only once every job is gone, as one the shell reaped
    # between the cleanup's kills is. SIGKILL, which no job can miss.
    reaped)
      kill() {
        builtin kill "$@"
        builtin kill -KILL "$peer_pid" "$other" 2>/dev/null || true
        wait "$peer_pid" "$other" 2>/dev/null || true
      }
      ;;
    *) exit 64 ;;
  esac
  exit "$2"
fi

failed=0
for case in running peer-gone other-gone both-gone peer-going other-going reaped deaf; do
  # no gap, a gap, a setup that failed, no fence judged (natpmp-fence.sh).
  for verdict in 0 1 2 3; do
    status=0
    began=$SECONDS
    out=$(bash "$0" "$case" "$verdict") || status=$?
    if ((SECONDS - began >= 15)); then
      echo "$case: the cleanup waited a job out rather than ending it"
      failed=1
    fi
    read -r -a started <<<"$out"
    if ((status != verdict)); then
      echo "$case: a drill that exits $verdict exited $status"
      failed=1
    fi
    if ((${#started[@]} != 2)); then
      echo "$case: the drill named ${#started[@]} processes, not 2: $out"
      failed=1
      continue
    fi
    for pid in "${started[@]}"; do
      if kill -0 "$pid" 2>/dev/null; then
        echo "$case: a drill that exits $verdict left $pid running"
        kill "$pid" 2>/dev/null || true
        failed=1
      fi
    done
  done
done
((failed == 0)) || exit 1
echo "netns-cleanup-test: ok"
