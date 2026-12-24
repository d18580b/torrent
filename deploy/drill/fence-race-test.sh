#!/usr/bin/env bash
# The natpmp-fence drill's judge (`probe.py fence-race`) held to fixed logs.
# The drill reaches each verdict only when its race happens to land that way,
# so each is written out here: a daemon log and a gateway log, and the line
# the judge must print for them. No namespace, no root.
#
#   deploy/drill/fence-race-test.sh
#
# Exits 0 when every case holds, 1 when any does not (each is printed).
set -euo pipefail
probe="$(cd "$(dirname "$0")" && pwd)/probe.py"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

FENCE="VPN tunnel unhealthy"
REBOUND="NAT-PMP port changed; rebound live session"
REANNOUNCED="reannounced the profile's torrents after the port change"
HELD="NAT-PMP renewed with a new port, or one the session does not listen on, after the profile was fenced"

# `at T MESSAGE`: a daemon log line at T seconds past the epoch.
at() {
  python3 -I -c 'import datetime, json, sys
t = datetime.datetime.fromtimestamp(float(sys.argv[1]), datetime.timezone.utc)
print(json.dumps({"timestamp": t.isoformat().replace("+00:00", "Z"), "level": "WARN", "message": sys.argv[2]}))' "$1" "$2"
}

# `exchange BEGIN END`: a gateway log line for a renewal sent at BEGIN and
# answered at END.
exchange() { echo "exchange $1 $2 40000"; }

failed=0
# `judge NAME SKIP WANT`, with the daemon log in $daemon and the gateway's in
# $gateway.
judge() {
  printf '%s' "$daemon" >"$work/daemon.log"
  printf '%s' "$gateway" >"$work/gateway.log"
  local got
  got=$(python3 -I "$probe" fence-race "$work/daemon.log" "$work/gateway.log" "$2")
  if [[ $got == "$3" ]]; then
    echo "$1: $got"
  else
    echo "$1: printed '$got', not '$3'"
    failed=1
  fi
}

# No fence after the skipped lines: the one before them is not this attempt's.
daemon="$(at 90 "$FENCE")
$(at 100.5 "$REBOUND")
"
gateway="$(exchange 100 101)
"
judge "a fence only in the skipped lines" 1 "nofence"

# The fence lands inside an exchange, and the session rebinds once it is
# answered: the gap the drill exists to find.
daemon="$(at 101 "$FENCE")
$(at 102.5 "$REBOUND")
$(at 102.6 "$REANNOUNCED")
"
gateway="$(exchange 100 102)
"
judge "a renewal on the wire at the fence, then a rebind" 0 \
  "hit rebound fence=101.000 exchange=100.000-102.000"

# The fence lands inside an exchange, and its answer is held.
daemon="$(at 101 "$FENCE")
$(at 102.5 "$HELD")
"
judge "a renewal on the wire at the fence, then held" 0 \
  "hit held fence=101.000 exchange=100.000-102.000"

# The fence lands before an exchange is sent; that exchange's answer rebinds.
daemon="$(at 99 "$FENCE")
$(at 101.5 "$REBOUND")
"
gateway="$(exchange 100 101)
"
judge "a renewal sent after the fence, then a rebind" 0 "miss rebound fence=99.000"

# The fence lands after an exchange was answered, while that answer's rebind
# was still under way: the rebind is not the fence's to stop (#864).
daemon="$(at 101.2 "$FENCE")
$(at 101.5 "$REBOUND")
$(at 101.6 "$REANNOUNCED")
"
judge "a renewal answered before the fence, rebound after it" 0 \
  "miss prior-rebound fence=101.200 answered=101.000"

# As above, and a later renewal is answered after the rebind and does nothing:
# a rebind is tied to the exchanges answered before it, not to every one.
gateway="$(exchange 100 101)
$(exchange 110 111)
"
judge "a rebind before the only renewal answered after the fence" 0 \
  "miss prior-rebound fence=101.200 answered=101.000"

# A renewal answered after the fence, then a rebind: still a gap, whatever
# was answered before the fence.
daemon="$(at 101.2 "$FENCE")
$(at 101.5 "$REBOUND")
$(at 111.5 "$REBOUND")
"
judge "a rebind before and one after a renewal answered after the fence" 0 \
  "miss rebound fence=101.200"

# Nothing follows the fence.
daemon="$(at 50 "$FENCE")
"
judge "a fence and nothing after it" 0 "miss none fence=50.000"

((failed == 0)) || exit 1
echo "fence-race-test: ok"
