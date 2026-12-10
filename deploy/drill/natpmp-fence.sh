#!/usr/bin/env bash
# NAT-PMP fence drill: a fence that lands while a renewal is on the wire must
# not be followed by a rebind, or a reannounce, for the fenced profile.
#
# Runs the real daemon, in a private namespace (see netns.sh), against a
# NAT-PMP gateway in the peer namespace that moves every renewal to a new
# port and answers it only at its client's last retransmit, so each renewal
# spends most of its time on the wire (probe.py natpmp-gateway). It answers
# only Proton's request, external port 1 and internal port 0. The daemon
# raises the tunnel itself from a config under /etc/wireguard, which the
# drill mounts a private tmpfs over. Then, as route-fence.sh does, the drill
# deletes the tunnel's `from <address>` rule and waits for the VPN monitor's
# next poll to fence the profile (`route_mismatch`).
#
# The fence lands inside a renewal's exchange, wherever the 30-second poll
# falls: the daemon runs the host's `ip` through a wrapper that holds the
# poll's route lookup until the gateway sees the next renewal begin, then
# gives the kernel's own answer. The drill reads what the renewal did once the
# gateway answered: rebound the session and reannounced (a gap), or logged
# that it held the new port because the profile was fenced (a pass). Where
# the fence lands between two renewals all the same there is nothing to
# judge, so the drill restores the rule, sets the profile online again, and
# tries again, up to ATTEMPTS times.
#
#   deploy/drill/natpmp-fence.sh [path/to/torrentd]   # default target/debug/torrentd
#
# Environment:
#   ATTEMPTS       fences to try for one that lands inside a renewal (default 4)
#   HOLD_ATTEMPTS  the client attempt the gateway answers (default 4, the last
#                  of the renewal client's four; 1 answers at once, so no fence
#                  lands inside a renewal: the drill's own negative control,
#                  which exits 3)
#   DIE_IN_RENEWAL 1 to kill the daemon inside the renewal the fence landed
#                  in, once the gateway has answered it (default 0). The
#                  answer is dropped on the daemon's side of the tunnel, so
#                  the daemon logs neither a rebind nor a hold for it: the
#                  drill's own negative control for `hit none`, which exits 1
#
# A rebind, and its reannounce, is logged only once the session listens on
# the new port, after the gateway answered. So a renewal answered just before
# the fence can log its rebind just after it: with HOLD_ATTEMPTS=1, half of the
# runs that were measured did so, the gateway having answered tens of
# milliseconds before the fence. The drill ties each rebind to the exchanges
# answered before it is logged, so that race reads `prior-rebound` and counts
# as a miss, never as a gap; only a rebind preceded by an exchange answered
# after the fence is `rebound`.
#
# Exits 0 when a fence landed inside a renewal and the daemon logged that it
# held the renewal's answer (`hit held`), 1 when a renewal answered after the
# fence rebound the fenced profile, or when a fence landed inside a renewal and
# the daemon logged neither a rebind nor a hold for its answer (`hit none`, or
# `hit prior-rebound`: a renewal client that gave up, or a daemon that died
# after the fence), 2 when the drill could not be set up, and 3 when no fence
# landed inside a renewal.
set -euo pipefail
source "$(dirname "$0")/netns.sh"
daemon=$(realpath "${1:-target/debug/torrentd}")
attempts=${ATTEMPTS:-4}
hold=${HOLD_ATTEMPTS:-4}
die_in_renewal=${DIE_IN_RENEWAL:-0}
drill_enter "$@"
[[ -x $daemon ]] || fail_setup "no daemon binary at $daemon (cargo build -p torrentd)"
[[ -d /etc/wireguard ]] || fail_setup "/etc/wireguard does not exist to mount a private tmpfs over"
drill_topology no-tunnel
mount -t tmpfs drill /etc/wireguard

gateway_log=$work/gateway.log
: >"$gateway_log"
in_peer_bg "${PROBE[@]}" natpmp-gateway "$WG_PEER_ADDR" "$gateway_log" 40000 "$hold"
for _ in $(seq 50); do
  [[ -s $gateway_log ]] && break
  sleep 0.1
done

cat >"/etc/wireguard/$WG_IF.conf" <<EOF
[Interface]
PrivateKey = $(cat "$work/host.key")
Address = $WG_ADDR/32
ListenPort = $WG_PORT

[Peer]
PublicKey = $peer_pub
Endpoint = $PEER_V4:$WG_PEER_PORT
AllowedIPs = 0.0.0.0/0
EOF
mkdir -p "$work/state/resume" "$work/state/torrents" "$work/data"
cat >"$work/torrentd.toml" <<EOF
default_save_path = "$work/data"
resume_dir = "$work/state/resume"
torrent_dir = "$work/state/torrents"
http_listen = "127.0.0.1:8080"
allow_unauthenticated = true

[[profile]]
id = "drill"
network = "vpn"
vpn_type = "wireguard"
vpn_config = "/etc/wireguard/$WG_IF.conf"
vpn_interface = "$WG_IF"
port_forward = "natpmp"
port_forward_gateway = "$WG_PEER_ADDR"
identity = "custom"
peer_fingerprint = "-qB5310-"
user_agent = "qBittorrent/5.3.1"
allowed_tracker_domains = ["tracker.example.com"]
EOF

# The daemon's `ip`. While $armed exists, a route lookup waits for a renewal to
# begin after it did: 9 s by the clock, as the daemon gives each `ip` 10 s, and
# renewals come closer together than that. Every other call, and an unarmed
# one, is the host's `ip` at once.
armed=$work/armed
mkdir "$work/bin"
cat >"$work/bin/ip" <<EOF
#!/usr/bin/env bash
begun() { grep -c '^begin ' "$gateway_log"; }
if [[ -e $armed && "\$1 \$2" == "route get" ]]; then
  before=\$(begun)
  # Microseconds, whatever the locale's decimal point.
  end=\$((\${EPOCHREALTIME//[!0-9]/} + 9000000))
  while ((\$(begun) <= before && \${EPOCHREALTIME//[!0-9]/} < end)); do
    sleep 0.02
  done
fi
exec $(command -v ip) "\$@"
EOF
chmod 0700 "$work/bin/ip"

daemon_log=$work/daemon.log
PATH="$work/bin:$PATH" "$daemon" --config "$work/torrentd.toml" >"$daemon_log" 2>&1 &
daemon_pid=$!

exchanges() { grep -c '^exchange ' "$gateway_log" || true; }
# Renewals moving the port: the daemon is up and the gateway is holding them.
for _ in $(seq 600); do
  (($(exchanges) >= 2)) && break
  kill -0 "$daemon_pid" 2>/dev/null || fail_setup "the daemon exited: $(tail -n 5 "$daemon_log")"
  sleep 0.1
done
(($(exchanges) >= 2)) || fail_setup "no renewal reached the gateway within 60s: $(tail -n 5 "$daemon_log")"
say "renewals are moving the port every $(awk '/^exchange/ {n++; if (n == 2) {print int($2 - p)} p = $2}' "$gateway_log")s or so"

table=$(ip -4 rule show | awk -v a="$WG_ADDR" '$2 == "from" && $3 == a && !n++ { print $NF }')
[[ -n $table ]] || fail_setup "the daemon installed no 'from $WG_ADDR' rule"

for attempt in $(seq "$attempts"); do
  skip=$(wc -l <"$daemon_log")
  # Armed a second before the rule goes, so a lookup that was already past the
  # wrapper has had its answer, and no fence is read off one that did not wait.
  touch "$armed"
  sleep 1
  ip -4 rule del from "$WG_ADDR" lookup "$table"
  verdict=nofence
  for _ in $(seq 450); do
    verdict=$("${PROBE[@]}" fence-race "$daemon_log" "$gateway_log" "$skip")
    [[ $verdict != nofence ]] && break
    sleep 0.1
  done
  rm "$armed"
  [[ $verdict != nofence ]] || fail_setup "no fence within 45s of deleting the rule"
  if ((die_in_renewal)); then
    # The renewal the fence landed in maps TCP and then UDP, and the gateway
    # logs it as answered when it answers the UDP request, at that request's
    # last attempt: seconds after the fence, so this is in place before it.
    # Only that answer is dropped (opcode 129, the payload's second byte): a
    # dropped TCP answer would leave the UDP request unsent, and nothing for
    # the gateway to log. The daemon, waiting out its last attempt, is killed
    # once the gateway has answered; heard, the TCP answer alone is held.
    before=$(exchanges)
    nft -f - <<EOF || fail_setup "could not install the rule dropping the gateway's UDP answers"
table inet drill_drop_answers {
  chain input {
    type filter hook input priority -300; policy accept;
    ip saddr $WG_PEER_ADDR udp sport 5351 @th,72,8 0x81 drop
  }
}
EOF
    for _ in $(seq 500); do
      (($(exchanges) > before)) && break
      sleep 0.02
    done
    (($(exchanges) > before)) || fail_setup "the gateway answered no renewal within 10s of the fence"
    kill -KILL "$daemon_pid"
  fi
  # Long enough for an exchange in flight to finish and its rebind to be
  # confirmed or refused: the retransmit budget twice, and the listen wait.
  sleep 21
  verdict=$("${PROBE[@]}" fence-race "$daemon_log" "$gateway_log" "$skip")
  say "attempt $attempt: $verdict"
  case $verdict in
    "hit rebound"*)
      result gap fence "a renewal on the wire when the profile was fenced rebound it: $verdict"
      drill_exit ;;
    "hit held"*)
      result ok fence "a renewal on the wire when the profile was fenced was held: $verdict"
      drill_exit ;;
    "hit "*)
      # Nothing says the answer was refused: the renewal client may have given
      # up, or the daemon died after the fence.
      alive=running
      kill -0 "$daemon_pid" 2>/dev/null || alive=exited
      result gap fence "a renewal on the wire when the profile was fenced was neither held nor rebound (daemon $alive): $verdict"
      drill_exit ;;
    "miss rebound"*)
      result gap fence "a renewal answered after the fence rebound the profile: $verdict"
      drill_exit ;;
  esac
  # A miss: nothing rebound, or only a renewal answered before the fence
  # (`prior-rebound`), whose rebind was already under way when it landed.
  # Between renewals: put the routing back, lift the fence, try again.
  ip -4 rule add from "$WG_ADDR" lookup "$table"
  python3 -I -c 'import sys, urllib.request as u
u.urlopen(u.Request(sys.argv[1], data=b"{\"state\":\"online\"}", method="PATCH",
    headers={"content-type": "application/json"}), timeout=10)' \
    http://127.0.0.1:8080/v1/profiles/drill ||
    fail_setup "the profile could not be set online again"
  before=$(exchanges)
  for _ in $(seq 300); do
    (($(exchanges) > before)) && break
    sleep 0.1
  done
done

say "no fence of $attempts landed inside a renewal"
exit 3
