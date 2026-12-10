# Shared setup for the network-namespace drills (udp-transport.sh,
# listener-replies.sh, ipv6-egress.sh, natpmp-fence.sh). Sourced, not run.
#
# Each drill re-executes itself in a private user, network and mount
# namespace, so it needs no root and changes nothing on the host: every link,
# address, route, rule and nftables table it makes lives and dies with the
# namespace. Inside it the drill is uid 0, so the kill-switch ruleset it
# installs matches `meta skuid 0` — every socket in the namespace, which is
# the point: everything the drill opens stands in for the daemon.
#
# The topology, built by `drill_topology`:
#
#   this namespace ("host")                 the peer namespace ("upstream")
#   phys0  192.0.2.1/24  2001:db8::1/64 --- peer0  192.0.2.2/24  2001:db8::2/64
#   wg-drill 10.200.0.1/32  listen 51821    wg-peer 10.200.0.2/24  listen 51820
#
# phys0 is the host's physical interface, with the default routes. wg-drill
# is a profile's tunnel, routed the way the daemon routes the links it raises:
# its AllowedIPs in a table of its own (51), and `from 10.200.0.1 lookup 51`.
# Anything that arrives on peer0 left the host by its physical interface, so
# the drills capture there.
#
# Needs bash, ip, nft, wg, unshare, nsenter and python3, and a kernel that
# lets an unprivileged user create user namespaces. Run as root it works the
# same way. A drill that installs the kill switch (`ks_install`) also needs a
# built torrentd, which renders it.

DRILL_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PROBE=(python3 -I "$DRILL_DIR/probe.py")

HOST_IF=phys0
PEER_IF=peer0
HOST_V4=192.0.2.1
PEER_V4=192.0.2.2
HOST_V6=2001:db8::1
PEER_V6=2001:db8::2
WG_IF=wg-drill
WG_PEER_IF=wg-peer
WG_ADDR=10.200.0.1
WG_PEER_ADDR=10.200.0.2
WG_PORT=51821
WG_PEER_PORT=51820
WG_TABLE=51

drill_name=$(basename "${BASH_SOURCE[1]}" .sh)
gaps=0

say() { echo "$drill_name: $*"; }
fail_setup() { echo "$drill_name: setup: $*" >&2; exit 2; }

# One outcome line. `gap` marks the drill failed; `ok` and `info` do not.
result() {
  local verdict=$1 check=$2; shift 2
  printf '%-4s %-28s %s\n' "$verdict" "$check" "$*"
  [[ $verdict == gap ]] && gaps=$((gaps + 1))
  return 0
}

drill_exit() {
  if ((gaps > 0)); then
    say "$gaps gap(s)"
    exit 1
  fi
  say "no gap"
  exit 0
}

# Re-run the calling script inside a private user, network and mount
# namespace, once.
drill_enter() {
  [[ -n ${DRILL_IN_NS:-} ]] && return 0
  for tool in ip nft wg unshare nsenter python3; do
    command -v "$tool" >/dev/null || fail_setup "$tool is not installed"
  done
  DRILL_IN_NS=1 exec unshare --user --map-root-user --net --mount -- \
    bash "${BASH_SOURCE[1]}" "$@"
}

# The peer namespace: a process sleeping in a network namespace of its own,
# which this one owns, entered with nsenter.
peer_pid=
in_peer() { nsenter -t "$peer_pid" -n -- "$@"; }
# `in_peer` for a process left running: started directly, so the drill's
# cleanup can kill it.
in_peer_bg() { nsenter -t "$peer_pid" -n -- "$@" & }

# The drill's EXIT trap: end every process it left running, the peer's among
# them, and keep the drill's own status. `set -e` holds in a trap, so a kill
# that fails because a process has already gone must not decide it
# (netns-cleanup-test.sh). Only running jobs are killed: a pid the shell has
# reaped may be another process's. One that SIGTERM has not ended within
# $cleanup_grace seconds is sent SIGKILL: waited on instead, the peer would
# hold the drill for the hour it sleeps.
cleanup_grace=10
drill_cleanup() {
  local pids
  pids=$(jobs -pr)
  [[ -z $pids ]] || kill $pids 2>/dev/null || true
  for _ in $(seq $((cleanup_grace * 20))); do
    pids=$(jobs -pr)
    [[ -n $pids ]] || break
    sleep 0.05
  done
  [[ -z $pids ]] || kill -KILL $pids 2>/dev/null || true
  wait 2>/dev/null || true
}

drill_topology() {
  trap drill_cleanup EXIT
  ip link set lo up
  unshare --net sleep 3600 &
  peer_pid=$!
  local own
  own=$(readlink /proc/self/ns/net)
  for _ in $(seq 100); do
    [[ $(readlink "/proc/$peer_pid/ns/net" 2>/dev/null) != "$own" ]] && break
    sleep 0.05
  done
  [[ $(readlink "/proc/$peer_pid/ns/net") != "$own" ]] || fail_setup "the peer namespace never appeared"

  ip link add "$HOST_IF" type veth peer name "$PEER_IF" netns "$peer_pid"
  ip addr add "$HOST_V4/24" dev "$HOST_IF"
  ip -6 addr add "$HOST_V6/64" dev "$HOST_IF" nodad
  ip link set "$HOST_IF" up
  ip route add default via "$PEER_V4"
  ip -6 route add default via "$PEER_V6"
  in_peer ip link set lo up
  in_peer ip addr add "$PEER_V4/24" dev "$PEER_IF"
  in_peer ip -6 addr add "$PEER_V6/64" dev "$PEER_IF" nodad
  in_peer ip link set "$PEER_IF" up

  wg_keys
  in_peer ip link add "$WG_PEER_IF" type wireguard
  in_peer wg set "$WG_PEER_IF" private-key "$work/peer.key" listen-port "$WG_PEER_PORT" \
    peer "$host_pub" allowed-ips "$WG_ADDR/32"
  in_peer ip addr add "$WG_PEER_ADDR/24" dev "$WG_PEER_IF"
  in_peer ip link set "$WG_PEER_IF" up
  # `no-tunnel` leaves wg-drill for the daemon to raise from a config.
  [[ ${1:-} == no-tunnel ]] || wg_raise "$WG_PORT"
}

# Keys for both ends, in a private directory under the mount namespace's
# own /tmp, which nothing outside it sees.
wg_keys() {
  mount -t tmpfs drill /tmp
  work=/tmp
  umask 077
  wg genkey >"$work/host.key"
  wg genkey >"$work/peer.key"
  host_pub=$(wg pubkey <"$work/host.key")
  peer_pub=$(wg pubkey <"$work/peer.key")
}

# Raise wg-drill on listen port $1 (0 for one the kernel picks), routed as
# the daemon routes a link it raises.
wg_raise() {
  ip link add "$WG_IF" type wireguard
  wg set "$WG_IF" private-key "$work/host.key" listen-port "$1" \
    peer "$peer_pub" endpoint "$PEER_V4:$WG_PEER_PORT" allowed-ips 0.0.0.0/0,::/0
  ip addr add "$WG_ADDR/32" dev "$WG_IF"
  ip link set "$WG_IF" up
  ip route add default dev "$WG_IF" table "$WG_TABLE"
  ip rule add from "$WG_ADDR" lookup "$WG_TABLE"
}

wg_lower() {
  ip rule del from "$WG_ADDR" lookup "$WG_TABLE" 2>/dev/null || true
  ip link del "$WG_IF"
}

wg_listen_port() { wg show "$WG_IF" listen-port; }

# Packets the peer's end of the tunnel has decrypted and delivered.
tunnel_delivered() {
  in_peer ip -s -j link show dev "$WG_PEER_IF" |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["rx"]["packets"])'
}

# Send one datagram into the tunnel from its address, and say whether the
# peer's end delivered it within $1 seconds.
#
# Over a session that is already up. A datagram sent while the handshake is
# pending is queued and leaves once it completes, and that one passes even a
# ruleset that drops the transport; so a link with no session is first sent
# a datagram, and given up to $1 seconds to handshake, before the one that
# counts.
tunnel_carries() {
  local before
  if [[ $(wg show "$WG_IF" latest-handshakes | awk '{print $2}') == 0 ]]; then
    "${PROBE[@]}" send-udp "$WG_ADDR" 0 "$WG_PEER_ADDR" 9 >/dev/null
    for _ in $(seq $(($1 * 10))); do
      [[ $(wg show "$WG_IF" latest-handshakes | awk '{print $2}') != 0 ]] && break
      sleep 0.1
    done
    sleep 0.5
  fi
  before=$(tunnel_delivered)
  # Held open while the tunnel encrypts it: a datagram whose socket has
  # closed has no uid left to match, and passes any ruleset.
  "${PROBE[@]}" send-udp "$WG_ADDR" 0 "$WG_PEER_ADDR" 9 1 >/dev/null
  for _ in $(seq $(($1 * 10))); do
    (($(tunnel_delivered) > before)) && return 0
    sleep 0.1
  done
  return 1
}

# The kill switch exactly as the daemon would install it over wg-drill, from
# the daemon itself: `torrentd vpn check` renders, through
# `killswitch::install_script` (`killswitch::render_ruleset_with_transport`
# behind the replace that `enable` installs), the script boot hands `nft -f`
# for this uid over the live link, reading its address, listen port and
# endpoint off it as boot does, and prints it. The drills used to carry a
# copy of that ruleset, which nothing kept in step with the renderer.
#
# The binary is $TORRENTD, by default target/debug/torrentd under the
# directory the drill was started from (`cargo build -p torrentd`).
#
# `vpn check` exits 1 here whatever the ruleset: it is uid 0, which the kill
# switch refuses, and the link has no route the daemon set up. Only its
# `kill_switch_ruleset` check is read, and it has to have passed `nft
# --check`.
ks_render() {
  local bin=${TORRENTD:-target/debug/torrentd} report
  [[ -x $bin ]] || fail_setup "no daemon binary at $bin (cargo build -p torrentd, or set TORRENTD)"
  cat >"$work/ks.toml" <<EOF
default_save_path = "$work"
resume_dir = "$work/resume"
torrent_dir = "$work/torrents"
allow_unauthenticated = true
network_kill_switch = true

[[profile]]
id = "drill"
network = "vpn"
vpn_type = "wireguard"
vpn_config = "/etc/wireguard/$WG_IF.conf"
vpn_interface = "$WG_IF"
listen_port = 6881
identity = "custom"
peer_fingerprint = "-qB5310-"
user_agent = "qBittorrent/5.3.1"
allowed_tracker_domains = ["tracker.example"]
EOF
  # Its stderr holds its log lines and a summary of the failures that are
  # expected here; kept aside, and shown when no report came of the run.
  report=$("$bin" --config "$work/ks.toml" vpn check --json --profile drill --as-uid "$(id -u)" \
    2>"$work/ks.err") || true
  [[ -n $report ]] || { cat "$work/ks.err" >&2; return 1; }
  python3 -I -c '
import json, sys
check = next(c for c in json.load(sys.stdin)["host"] if c["name"] == "kill_switch_ruleset")
if check["verdict"] != "pass":
    sys.exit("kill_switch_ruleset is %s: %s" % (check["verdict"], check["detail"]))
sys.stdout.write(check["detail"].split("\n", 1)[1])
' <<<"$report"
}

# Install it. $1 is the listen port the drill expects the exemption to name,
# as `wg show <iface> listen-port` reads it; the daemon reads its own off the
# link, so a mismatch is a drill that set up something other than it meant.
ks_install() {
  local script
  script=$(ks_render) || fail_setup "torrentd did not render a kill switch"
  [[ $script == *"udp sport $1 udp dport $WG_PEER_PORT accept"* ]] ||
    fail_setup "the rendered kill switch does not exempt listen port $1: $script"
  nft -f - <<<"$script"
}

ks_remove() { nft delete table inet "torrentd_ks_$(id -u)" 2>/dev/null || true; }

# Capture what arrives on the peer's end of the physical link, from now until
# `capture_stop`, and print it with `captured` then. Each line: proto src
# sport dst dport [tcp flags | icmp type].
#
# A drill reads an empty capture as nothing on the link, so a capture that
# never became ready, or ended before `capture_stop` ended it, would turn a
# leak into `ok`: either one exits the drill with 2. Both functions run in
# the drill's own shell, never in a subshell (a pipeline's, a command or
# process substitution's): only the shell that started the capture can tell
# whether it is still running and how it ended, since a subshell's `jobs`
# lists none of it and its `wait` cannot wait on it; and only that shell's
# exit is the drill's.
capture_file=
capture_pid=
capture_start() {
  capture_file=$work/capture.$RANDOM
  : >"$capture_file"
  # nsenter itself, not `in_peer`: a function sent to the background runs in
  # a subshell, and $! would name the subshell rather than the capture.
  nsenter -t "$peer_pid" -n -- "${PROBE[@]}" capture "$PEER_IF" "$capture_file" &
  capture_pid=$!
  # The socket is bound once the file says so. One that has ended never will.
  for _ in $(seq 50); do
    [[ -s $capture_file ]] && break
    capture_running || break
    sleep 0.05
  done
  [[ -s $capture_file ]] || fail_setup "the capture on $PEER_IF never said it was ready"
  sleep 0.2
}

# Whether the capture is still one of this shell's running jobs. Only a job
# is asked after: once the shell has reaped it, its pid may be another
# process's.
capture_running() {
  local pid
  for pid in $(jobs -pr); do
    [[ $pid == "$capture_pid" ]] && return 0
  done
  return 1
}

# End the capture, $1 seconds (0.5 by default) after the last of what it is
# to see was sent. It must be running until then, and end by the SIGTERM
# sent here (status 143); one that ended any other way missed some of it.
capture_stop() {
  local status=0
  sleep "${1:-0.5}"
  if ! capture_running; then
    wait "$capture_pid" 2>/dev/null || status=$?
    fail_setup "the capture on $PEER_IF ended before capture_stop (status $status)"
  fi
  kill "$capture_pid" 2>/dev/null || true
  wait "$capture_pid" 2>/dev/null || status=$?
  ((status == 143)) ||
    fail_setup "the capture on $PEER_IF ended before capture_stop (status $status)"
}

# What the capture saw, once `capture_stop` has ended it.
captured() { grep -v '^ready$' "$capture_file" || true; }

# The capture without the tunnel's own transport: the encrypted datagrams
# between the two WireGuard ports, which are the tunnel working.
outside_tunnel() {
  grep -v "^udp $HOST_V4 [0-9]* $PEER_V4 $WG_PEER_PORT\$" || true
}
