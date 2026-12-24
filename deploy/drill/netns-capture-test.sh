#!/usr/bin/env bash
# The drills that judge a capture (udp-transport.sh, listener-replies.sh and
# ipv6-egress.sh) held to the capture they rest on. Each reads an empty
# capture as nothing on the physical link, so one whose capture never became
# ready, or ended before `capture_stop`, must exit 2, and never 0 or 1.
#
# Each drill is run as it is, once per fault, with capture-fault/python3 first
# on its PATH: that breaks every capture the drill starts under its kill
# switch (the file says how), and hands everything else to the real python3.
# A drill that exits 2 for some other reason, a setup the fault broke, fails
# this test too: its error must name the capture.
#
# Needs what the drills need (netns.sh), and a built torrentd.
#
#   deploy/drill/netns-capture-test.sh
#
# Exits 0 when every drill exits 2 for its capture under every fault, 1 when
# any does not (each is printed).
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
real=$(python3 -I -c 'import sys; print(sys.executable)')
[[ -x $real ]] || { echo "netns-capture-test: no python3 to hand the probes to"; exit 1; }

failed=0
for drill in udp-transport listener-replies ipv6-egress; do
  for fault in exits hangs dies; do
    status=0
    out=$(CAPTURE_FAULT=$fault REAL_PYTHON3=$real PATH="$dir/capture-fault:$PATH" \
      "$dir/$drill.sh" 2>&1) || status=$?
    if ((status != 2)); then
      echo "$drill, a capture that $fault: the drill exited $status, not 2:"
      failed=1
    elif [[ $out != *"$drill: setup: the capture on "* ]]; then
      echo "$drill, a capture that $fault: the drill exited 2, not for its capture:"
      failed=1
    else
      echo "$drill, a capture that $fault: $(tail -n 1 <<<"$out")"
      continue
    fi
    sed 's/^/  /' <<<"$out"
  done
done
((failed == 0)) || exit 1
echo "netns-capture-test: ok"
