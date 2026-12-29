#!/usr/bin/env bash
# Install deploy/helm/torrentd on k3s (in k3d) and drive it end to end.
#
#   deploy/k8s-test/run.sh [IMAGE] [ARCHIVE]
#
# IMAGE defaults to localhost/torrentd:dev, which `mise run container` builds,
# and is loaded into the cluster from ARCHIVE (a `podman save` or `docker
# save` tarball) where one is given, else from podman's or docker's store on
# the host, which is saved to an archive first where the cluster runs in the
# lima guest below.
# Run as `mise run test-k8s`; CI's k8s job runs it on the image the container
# job built.
#
# Needs k3d, kubectl and helm (mise provides all three), python3, and a
# docker k3s can run in. k3s refuses to start without the cpu, cpuset and
# memory cgroup controllers, so that is one of:
#   - a rootful docker daemon, at DOCKER_HOST or /var/run/docker.sock;
#   - a rootless runtime (rootless docker, or podman's docker-compatible
#     socket through DOCKER_HOST) whose systemd user manager is delegated
#     cpuset, which stock Fedora's is not;
#   - /dev/kvm, readable and writable, with qemu-system-$(uname -m) and
#     qemu-img, for a lima guest (lima.yaml) running a rootful docker, which
#     this script starts by itself, as the user, when neither of the others
#     answers. limactl comes from mise.
# On the first two the host kernel's wireguard and nf_tables modules must be
# loaded (`modprobe -a wireguard nf_tables`): no pod can load a module. The
# guest loads its own.
#
# Where the cluster runs is decided before anything is created. The endpoint
# k3d would use is used unless no docker answers there, or it reports itself
# rootless and the user manager's cgroup lacks cpuset; then the lima guest
# is used. K8S_TEST_VM=1 forces the guest and K8S_TEST_VM=0 forbids it. With
# neither route open it fails naming what is missing.
#
# The guest lives in $K8S_TEST_VM_HOME (default
# ${XDG_CACHE_HOME:-~/.cache}/torrentd-k8s-test), as lima instance `k8s`; it
# is created on first use, which downloads a cloud image and takes some
# minutes, and recreated when lima.yaml changes, unless it is running, when
# the run fails asking for it to be stopped. Only a directory this script made
# has its mode and ACLs set, and an instance `k8s` it did not create is never
# deleted: the run fails naming it. A guest this run started is stopped on
# exit, unless K8S_TEST_KEEP=1; its disk stays for the next run.
# Delete it with
#   LIMA_HOME=${XDG_CACHE_HOME:-~/.cache}/torrentd-k8s-test limactl delete --force k8s
# and the cloud image lima cached with `limactl prune`.
#
# It creates its own cluster, $K8S_TEST_CLUSTER (default torrentd-e2e), and
# refuses to run where one of that name exists; it deletes it on exit unless
# K8S_TEST_KEEP=1. The cluster's kubeconfig is a temporary file, never
# ~/.kube/config. On a failure every pod's description, logs and events are
# written to $K8S_TEST_ARTIFACTS (default target/k8s-test) and printed.
#
# Two releases in the torrentd-e2e namespace: `seed`, a `host` profile
# (values/host.yaml), and `vpn`, a WireGuard profile behind the kill switch
# (values/vpn.yaml) whose peer is the wg-peer pod. The test peer `seed` seeds
# to is leech.py, run here and reaching seed's peer port through `kubectl
# port-forward`: neither release's profile names a download_dir, so neither
# daemon can be one. Fails when:
#   - a torrentd pod's startup probe never passes, it is not Ready, it has
#     restarted, or its liveness or readiness probe has failed;
#   - a scrape of /metrics from the monitoring namespace with the metrics
#     token fails, or one without it is not refused 401;
#   - the fixture torrent, seeded by `seed`, does not download to leech.py
#     with every piece's hash intact, or seed does not count the upload;
#   - the vpn profile's announce to a tracker only the cluster resolver can
#     name does not resolve through the DNS carve-out and reach the peer
#     through the tunnel;
#   - the sniffer in the vpn pod sees the daemon's uid send anything by eth0
#     other than the tunnel's transport, the API's replies and DNS to the
#     cluster resolver;
#   - after `kubectl delete pod`, the old pod did not exit cleanly, or the
#     next boot logs an error or reports unsaved resume data, a kill switch
#     left standing, or a stale lock;
#   - an edited config Secret (`helm upgrade` changing log_level) is not
#     applied by POST /v1/config/reload, or the pod restarts for it.
set -euo pipefail

image=${1:-localhost/torrentd:dev}
archive=${2:-}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
chart=$root/deploy/helm/torrentd
cluster=${K8S_TEST_CLUSTER:-torrentd-e2e}
artifacts=${K8S_TEST_ARTIFACTS:-$root/target/k8s-test}
# values/vpn.yaml's tracker domain names this namespace.
ns=torrentd-e2e
# k3s's defaults, which the chart's cluster.* defaults also are.
dns_ip=10.43.0.10

die() {
  echo "::error::test-k8s: $*" >&2
  exit 1
}
step() {
  echo "--- $*"
}

for tool in k3d kubectl helm python3 sha256sum od; do
  command -v "$tool" >/dev/null || die "$tool is not installed"
done

# ---- where the cluster runs -----------------------------------------------
vm_mode=${K8S_TEST_VM:-}
case $vm_mode in
  '' | 0 | 1) ;;
  *) die "K8S_TEST_VM is 1 (use the lima guest), 0 (never use it) or unset (decide), not '$vm_mode'" ;;
esac
# Absolute, but with symlinks kept: resolving one can only lengthen the
# socket paths checked below.
vm_home=$(realpath -ms "${K8S_TEST_VM_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/torrentd-k8s-test}")
vm=k8s
endpoint=${DOCKER_HOST:-unix:///var/run/docker.sock}
conditions="test-k8s runs where one of these holds: a rootful docker daemon answers at DOCKER_HOST or /var/run/docker.sock; a rootless runtime's systemd user manager is delegated cpuset (Delegate=cpu cpuset io memory pids on user@.service, then a new login); or /dev/kvm is readable and writable and qemu-system-$(uname -m) and qemu-img are installed, for the lima guest this script starts itself (deploy/k8s-test/lima.yaml)"

# docker_kind ENDPOINT: `rootless` or `rootful` from the SecurityOptions of
# the daemon's GET /info, `down: REASON` where nothing answers, or `unknown`
# for an endpoint this probe cannot speak to (ssh://, tls), which is then
# used as it always was.
docker_kind() {
  python3 -I -c '
import json, os, socket, sys
from urllib.parse import urlsplit
u = urlsplit(sys.argv[1])
if sys.argv[1].startswith("unix://"):
    s = socket.socket(socket.AF_UNIX)
    addr = sys.argv[1][len("unix://"):]
elif u.scheme == "tcp" and u.hostname and not os.environ.get("DOCKER_TLS_VERIFY") and not os.environ.get("DOCKER_CERT_PATH"):
    s = socket.socket(socket.AF_INET6 if ":" in u.hostname else socket.AF_INET)
    addr = (u.hostname, u.port or 2375)
else:
    print("unknown")
    sys.exit()
s.settimeout(10)
try:
    s.connect(addr)
    s.sendall(b"GET /info HTTP/1.0\r\nHost: docker\r\n\r\n")
    data = b""
    while chunk := s.recv(65536):
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].decode(errors="replace")
    if " 200 " not in status + " ":
        print("down: GET /info answered " + status)
        sys.exit()
    opts = json.loads(body).get("SecurityOptions") or []
except (OSError, ValueError) as e:
    print("down: " + str(e))
    sys.exit()
print("rootless" if "name=rootless" in opts else "rootful")
' "$1"
}
# The cgroup controllers a rootless runtime's containers can have: those its
# systemd user manager was delegated, else those of this shell's cgroup.
user_controllers() {
  local uid f
  uid=$(id -u)
  f=/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service/cgroup.controllers
  [ -r "$f" ] || f=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)/cgroup.controllers
  cat "$f" 2>/dev/null || true
}
# What the lima guest lacks on this host, `; `-separated, or nothing.
vm_missing() {
  local missing=() arch sock
  arch=$(uname -m)
  command -v limactl >/dev/null || missing+=("limactl is not installed (run: mise install)")
  if ! [ -r /dev/kvm ] || ! [ -w /dev/kvm ]; then
    missing+=("/dev/kvm is not readable and writable")
  fi
  command -v "qemu-system-$arch" >/dev/null || missing+=("qemu-system-$arch is not installed")
  command -v qemu-img >/dev/null || missing+=("qemu-img is not installed")
  # A UNIX socket path holds 107 bytes. lima's longest is ssh's control
  # socket while ssh creates it, ssh.sock and a 17-character suffix.
  sock=$vm_home/$vm/ssh.sock.0123456789abcdef
  [ "${#sock}" -le 107 ] ||
    missing+=("lima's socket paths under $vm_home would be ${#sock} bytes, over the 107 a UNIX socket path holds: set K8S_TEST_VM_HOME to a shorter path that does not exist yet, which this script makes for itself")
  local IFS=';'
  printf '%s' "${missing[*]}" | sed 's/;/; /g'
}

use_vm=""
host_problem=""
if [ "$vm_mode" != 1 ]; then
  kind=$(docker_kind "$endpoint")
  case $kind in
    down:*)
      host_problem="no docker daemon answers at $endpoint (${kind#down: })"
      ;;
    rootless)
      controllers=$(user_controllers)
      if ! grep -qw cpuset <<<"$controllers"; then
        host_problem="the docker at $endpoint is rootless and its user manager's cgroup has only the controllers '$controllers': k3s needs cpuset, and stops with \"failed to find cpuset cgroup (v2)\""
      fi
      ;;
  esac
fi
case $vm_mode in
  1) use_vm=1 ;;
  0) [ -z "$host_problem" ] || die "$host_problem, and K8S_TEST_VM=0 forbids the lima guest. $conditions" ;;
  *) [ -z "$host_problem" ] || use_vm=1 ;;
esac
if [ -n "$use_vm" ]; then
  vm_lacks=$(vm_missing)
  [ -z "$vm_lacks" ] || die "${host_problem:+$host_problem, and }the lima guest cannot start: $vm_lacks. $conditions"
  echo "${host_problem:-K8S_TEST_VM=1}: the cluster runs in the lima guest $vm under $vm_home" >&2
else
  for m in wireguard nf_tables; do
    [ -d "/sys/module/$m" ] || die "the host kernel has no $m module loaded; run: sudo modprobe -a wireguard nf_tables"
  done
fi

# The chart's image.repository and image.tag. A digest reference is not
# supported: k3d imports by tag.
last=${image##*/}
if [[ $last == *:* ]]; then
  repository=${image%:*}
  tag=${image##*:}
else
  repository=$image
  tag=latest
fi

tmp=$(mktemp -d)
created=""
forwarder=""
vm_started=""
export KUBECONFIG=$tmp/kubeconfig
rm -rf "$artifacts"
mkdir -p "$artifacts"

# Every pod's description, logs (the previous container's too) and events,
# into $artifacts and onto stderr.
collect() {
  local n pod name f
  kubectl get all,pvc,secrets,networkpolicies -A -o wide >"$artifacts/resources.txt" 2>&1 || true
  kubectl get events -A --sort-by=.lastTimestamp >"$artifacts/events.txt" 2>&1 || true
  for n in "$ns" monitoring; do
    for pod in $(kubectl -n "$n" get pods -o name 2>/dev/null); do
      name=$n.${pod#pod/}
      kubectl -n "$n" describe "$pod" >"$artifacts/$name.describe.txt" 2>&1 || true
      kubectl -n "$n" logs "$pod" --all-containers --prefix >"$artifacts/$name.log" 2>&1 || true
      kubectl -n "$n" logs "$pod" --all-containers --prefix --previous >"$artifacts/$name.previous.log" 2>&1 || true
    done
  done
  for f in "$artifacts"/*; do
    echo "::group::$(basename "$f")" >&2
    cat "$f" >&2
    echo "::endgroup::" >&2
  done
}
cleanup() {
  local status=$?
  if [ -n "$forwarder" ]; then
    kill "$forwarder" 2>/dev/null || true
  fi
  if [ "$status" != 0 ] && [ -s "$KUBECONFIG" ]; then
    collect
  fi
  if [ -n "$created" ] && [ "${K8S_TEST_KEEP:-}" != 1 ]; then
    k3d cluster delete "$cluster" >/dev/null 2>&1 || true
  elif [ -n "$created" ]; then
    k3d kubeconfig get "$cluster" >"$artifacts/kubeconfig" 2>/dev/null || true
    echo "K8S_TEST_KEEP=1: the cluster stays; KUBECONFIG=$artifacts/kubeconfig" >&2
  fi
  if [ -n "$vm_started" ] && [ "${K8S_TEST_KEEP:-}" != 1 ]; then
    limactl stop "$vm" >/dev/null 2>&1 || limactl stop --force "$vm" >/dev/null 2>&1 || true
  elif [ -n "$vm_started" ]; then
    echo "K8S_TEST_KEEP=1: the lima guest stays up; DOCKER_HOST=unix://$vm_home/$vm/sock/docker.sock; stop it with: LIMA_HOME=$vm_home limactl stop $vm" >&2
  fi
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT

# ---- the lima guest -------------------------------------------------------
if [ -n "$use_vm" ]; then
  export LIMA_HOME=$vm_home
  # The directory is this script's own when it made it, which the marker
  # records for later runs. Only then are its mode and ACLs changed: one
  # K8S_TEST_VM_HOME names that already existed (an existing lima home, or
  # $HOME) may be shared, and is used as it is.
  marker=$vm_home/.torrentd-k8s-test
  if [ ! -e "$vm_home" ]; then
    mkdir -p "$vm_home"
    printf 'made by deploy/k8s-test/run.sh for its lima guest\n' >"$marker"
  fi
  if [ -e "$marker" ]; then
    chmod 700 "$vm_home"
    # A default ACL inherited from a parent directory overrides the modes
    # lima creates files with: its ssh key would come out group-readable,
    # and ssh refuses such a key. Strip every ACL under the guest's directory.
    if command -v getfacl >/dev/null && [ -n "$(getfacl -Rsp "$vm_home" 2>/dev/null)" ]; then
      command -v setfacl >/dev/null || die "$vm_home carries ACLs and setfacl is not installed to remove them"
      setfacl -Rbk "$vm_home"
    fi
    [ ! -e "$vm_home/_config/user" ] || chmod 600 "$vm_home/_config/user"
  elif command -v getfacl >/dev/null && [ -n "$(getfacl -sp "$vm_home" 2>/dev/null)" ]; then
    die "K8S_TEST_VM_HOME=$vm_home was not made by this script and carries ACLs, which would leave lima's ssh key group-readable; name a directory that does not exist yet, which this script makes for itself"
  fi
  # The guest is recreated when lima.yaml changes: lima reads a template only
  # when it creates an instance. Only a guest this script created (the digest
  # file records it) and that is not running is deleted: a running one may
  # hold a cluster K8S_TEST_KEEP=1 kept, and one without the file is not ours.
  want=$(sha256sum <"$here/lima.yaml" | cut -d' ' -f1)
  digest_file=$vm_home/$vm.lima.yaml.sha256
  have=$(cat "$digest_file" 2>/dev/null || true)
  state=$(limactl list "$vm" --format '{{.Status}}' 2>/dev/null || true)
  if [ -n "$state" ] && [ ! -e "$digest_file" ]; then
    die "a lima instance $vm exists under $vm_home that this script did not create (no $digest_file); set K8S_TEST_VM_HOME to a directory that does not exist yet, or delete it with: LIMA_HOME=$vm_home limactl delete --force $vm"
  fi
  if [ -n "$state" ] && [ "$want" != "$have" ]; then
    [ "$state" != Running ] ||
      die "lima.yaml changed since the lima guest $vm was created, and it is running (K8S_TEST_KEEP=1 leaves it up, with its cluster); stop it to have it recreated: LIMA_HOME=$vm_home limactl stop $vm"
    echo "lima.yaml changed since the guest was created: deleting it" >&2
    limactl delete --force "$vm"
    state=""
  fi
  if [ -z "$state" ]; then
    set_bios=()
    # x86_64 boots the cloud image by BIOS, so no UEFI firmware is needed.
    [ "$(uname -m)" != x86_64 ] || set_bios=(--set '.firmware.legacyBIOS = true')
    # Written first, so an instance a failed create leaves behind still
    # reads as this script's own on the next run.
    printf '%s\n' "$want" >"$digest_file"
    limactl create --tty=false --name="$vm" "${set_bios[@]}" "$here/lima.yaml"
  fi
  if [ "$state" != Running ]; then
    step "start the lima guest $vm"
    vm_started=1
    limactl start --tty=false --timeout=20m "$vm"
  fi
  # The host's own docker, whose store may hold the image.
  host_docker_host=${DOCKER_HOST:-}
  export DOCKER_HOST=unix://$vm_home/$vm/sock/docker.sock
  # A DOCKER_SOCK set for the host's runtime names nothing in the guest.
  unset DOCKER_SOCK
  for m in wireguard nf_tables; do
    limactl shell --workdir / "$vm" test -d "/sys/module/$m" || die "the lima guest's kernel has no $m module loaded"
  done
fi

if ! reach=$(k3d cluster list 2>&1); then
  die "k3d cannot reach a docker daemon (or podman's docker-compatible socket, through DOCKER_HOST): $reach"
fi
if k3d cluster get "$cluster" >/dev/null 2>&1; then
  die "a k3d cluster named $cluster already exists; delete it with: k3d cluster delete $cluster"
fi

k() {
  kubectl -n "$ns" "$@"
}

# poll SECONDS WHAT COMMAND...: run COMMAND every 2 s until it succeeds, or
# fail naming WHAT once SECONDS have passed, with whatever COMMAND last left
# in $last_seen.
#
# Every check below reads a command's output into a variable before grep
# reads it: under pipefail, `kubectl logs | grep -q` fails whenever grep
# stops reading before kubectl stops writing.
last_seen=""
poll() {
  local deadline=$((SECONDS + $1)) what=$2
  shift 2
  last_seen=""
  until "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || die "timed out waiting for $what${last_seen:+; last seen: $last_seen}"
    sleep 2
  done
}

# json FIELD...: the field of the JSON document on stdin, a list index where
# the value is a list; booleans as true/false, null and absent as "".
json() {
  python3 -I -c '
import json, sys
v = json.load(sys.stdin)
for k in sys.argv[1:]:
    v = v[int(k)] if isinstance(v, list) else (v or {}).get(k)
if isinstance(v, bool):
    print(str(v).lower())
elif v is None:
    print("")
elif isinstance(v, (dict, list)):
    print(json.dumps(v))
else:
    print(v)
' "$@"
}

# api TOKEN POD METHOD PATH [CURL ARGS...]: call the daemon's API from inside
# its own container, over loopback, which the kill switch leaves open. Prints
# the body, then the status on a line of its own.
api() {
  local token=$1 pod=$2 method=$3 path=$4
  shift 4
  k exec -i "$pod" -c torrentd -- curl -sS --max-time 20 -X "$method" \
    -H "Authorization: Bearer $token" -H 'content-type: application/json' \
    -w '\n%{http_code}' "$@" "http://127.0.0.1:8080$path"
}
# get POD PATH: the body of a GET that must answer 200.
get() {
  local resp
  resp=$(api "$write_token" "$1" GET "$2" </dev/null) || return 1
  [ "${resp##*$'\n'}" = 200 ] || return 1
  printf '%s\n' "${resp%$'\n'*}"
}

pod_uid() {
  k get pod "$1" -o jsonpath='{.metadata.uid}' 2>/dev/null
}
container() {
  k get pod "$1" -o jsonpath="{.status.containerStatuses[?(@.name==\"torrentd\")].$2}"
}

# The startup probe has passed, the pod is Ready, it never restarted, and no
# liveness or readiness probe failed. The startup probe's own failures are
# the boot before the API listens, which it exists to wait out.
check_probes() {
  local pod=$1 uid failures
  [ "$(container "$pod" started)" = true ] || die "$pod: the startup probe has not passed"
  [ "$(container "$pod" ready)" = true ] || die "$pod: not Ready"
  [ "$(container "$pod" restartCount)" = 0 ] || die "$pod: restarted $(container "$pod" restartCount) times"
  uid=$(pod_uid "$pod")
  failures=$(k get events --field-selector "involvedObject.uid=$uid,reason=Unhealthy" \
    -o jsonpath='{range .items[*]}{.message}{"\n"}{end}' | grep -v '^Startup probe failed' || true)
  [ -z "$failures" ] || die "$pod: a probe failed after the boot: $failures"
  echo "probes ok: $pod"
}

# ---- the cluster ----------------------------------------------------------
step "create the k3d cluster $cluster"
created=1
k3d cluster create "$cluster" --config "$here/k3d.yaml"
k3d kubeconfig get "$cluster" >"$KUBECONFIG"
# k3s's addon controller creates these Deployments from its manifests some
# time after the API answers, and `rollout status` fails NotFound at once on
# one that does not exist yet: wait for each to exist, then for its rollout.
system_deployment() {
  kubectl -n kube-system get "deployment/$1" >/dev/null 2>&1
}
for addon in coredns local-path-provisioner; do
  poll 120 "k3s to create deployment/$addon" system_deployment "$addon"
  kubectl -n kube-system rollout status "deployment/$addon" --timeout=180s
done

step "load $image"
if [ -n "$archive" ]; then
  k3d image import "$archive" -c "$cluster"
elif command -v podman >/dev/null && podman image exists "$image"; then
  podman save --format docker-archive -o "$tmp/image.tar" "$image"
  k3d image import "$tmp/image.tar" -c "$cluster"
elif [ -z "$use_vm" ]; then
  k3d image import "$image" -c "$cluster"
else
  # k3d would look for the image in the guest's docker, which holds none:
  # take it from the host's docker store, as k3d does where it runs there.
  host_docker() {
    if [ -n "$host_docker_host" ]; then
      DOCKER_HOST=$host_docker_host docker "$@"
    else
      env -u DOCKER_HOST docker "$@"
    fi
  }
  if ! command -v docker >/dev/null || ! host_docker image inspect "$image" >/dev/null 2>&1; then
    die "$image is in neither podman's store nor the host's docker store, and the lima guest's docker holds no images of its own; build it with: mise run container, or pass a \`podman save\` or \`docker save\` archive as the second argument"
  fi
  host_docker save -o "$tmp/image.tar" "$image"
  k3d image import "$tmp/image.tar" -c "$cluster"
fi

kubectl create namespace "$ns"
kubectl create namespace monitoring
k apply -f "$here/claims.yaml"

# ---- credentials ----------------------------------------------------------
# Static tokens as `torrentd new-token` mints them: tdp_ and 32 random bytes
# in hex, configured by the SHA-256 of the whole string. No password is ever
# used: the hash is a valid PHC string nobody holds the password for.
mint() {
  printf 'tdp_%s' "$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
}
digest() {
  printf '%s' "$1" | sha256sum | cut -d' ' -f1
}
write_token=$(mint)
metrics_token=$(mint)
cat >"$tmp/auth.yaml" <<EOF
config:
  settings:
    auth:
      password_hash: "\$argon2id\$v=19\$m=19456,t=2,p=1\$c2FsdHNhbHQ\$aGFzaGhhc2hoYXNo"
      token:
        - name: e2e
          sha256: "$(digest "$write_token")"
          scopes: [write]
        - name: prometheus
          sha256: "$(digest "$metrics_token")"
          scopes: [metrics]
EOF
kubectl -n monitoring create secret generic torrentd-metrics-token --from-literal=token="$metrics_token"

# ---- the WireGuard peer ---------------------------------------------------
step "start the WireGuard peer"
sed "s|@IMAGE@|$image|g" "$here/wg-peer.yaml" | k apply -f -
k wait --for=condition=Ready pod/wg-peer --timeout=120s
peer_ip=$(k get pod wg-peer -o jsonpath='{.status.podIP}')
peer_pub=$(k exec wg-peer -- wg show wg0 public-key)
daemon_key=$(k exec wg-peer -- wg genkey)
daemon_pub=$(printf '%s\n' "$daemon_key" | k exec -i wg-peer -- wg pubkey)
k exec wg-peer -- wg set wg0 peer "$daemon_pub" allowed-ips 10.201.0.1/32
k exec wg-peer -- ip route add 10.201.0.1/32 dev wg0
cat >"$tmp/wg-e2e.conf" <<EOF
[Interface]
PrivateKey = $daemon_key
Address = 10.201.0.1/32

[Peer]
PublicKey = $peer_pub
Endpoint = $peer_ip:51820
AllowedIPs = 0.0.0.0/0
EOF
k create secret generic vpn-wireguard --from-file=wg-e2e.conf="$tmp/wg-e2e.conf"

# ---- the releases ---------------------------------------------------------
install() {
  local release=$1 values=$2
  helm install "$release" "$chart" -n "$ns" \
    -f "$here/values/$values.yaml" -f "$tmp/auth.yaml" \
    --set image.repository="$repository" --set image.tag="$tag" --set image.pullPolicy=Never \
    --set-json "payloadVolumes=[{\"name\":\"torrents\",\"mountPath\":\"/data/torrents\",\"existingClaim\":\"torrents-$release\"}]"
}
step "install the seed and vpn releases"
install seed host
install vpn vpn
for release in seed vpn; do
  k rollout status "statefulset/$release-torrentd" --timeout=300s
done
for release in seed vpn; do
  check_probes "$release-torrentd-0"
done

ready=$(k exec vpn-torrentd-0 -c torrentd -- curl -sS --max-time 10 http://127.0.0.1:8080/readyz)
[ "$(json profiles_failed <<<"$ready")" = 0 ] || die "the vpn profile failed: $ready"
[ "$(json kill_switch_dns_exempt <<<"$ready")" = true ] || die "the DNS carve-out is not in force: $ready"

# ---- seeding --------------------------------------------------------------
step "seed the fixture from seed to leech.py"
read -r infohash size < <(python3 -I "$here/fixture.py" "$tmp/fixture")
k exec -i seed-torrentd-0 -c torrentd -- sh -c 'cat > /data/torrents/k8s-e2e.bin' <"$tmp/fixture/k8s-e2e.bin"
python3 -I -c '
import base64, json, sys
data = base64.b64encode(open(sys.argv[1], "rb").read()).decode()
print(json.dumps({"profile_id": "public", "source": {"kind": "metainfo", "data": data}}))
' "$tmp/fixture/k8s-e2e.torrent" >"$tmp/add-seed.json"
resp=$(api "$write_token" seed-torrentd-0 POST /v1/torrents --data-binary @- <"$tmp/add-seed.json")
[ "${resp##*$'\n'}" = 201 ] || die "seed refused the fixture: $resp"

is_seeding() {
  local t
  t=$(get "$1" "/v1/torrents/$infohash") || return 1
  last_seen=$t
  [ "$(json is_seeding <<<"$t")" = true ]
}
poll 120 "seed to check the fixture and seed it" is_seeding seed-torrentd-0

# seed's peer port on a local port the API server picks; the forward reaches
# it on the pod's loopback, where the profile's 0.0.0.0 listen also answers.
kubectl -n "$ns" port-forward pod/seed-torrentd-0 :6881 >"$tmp/port-forward.log" 2>&1 &
forwarder=$!
forwarded() {
  last_seen=$(cat "$tmp/port-forward.log")
  peer_port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) -> 6881$/\1/p' <<<"$last_seen")
  [ -n "$peer_port" ]
}
poll 30 "kubectl port-forward to seed's peer port" forwarded
leeched=$(python3 -I "$here/leech.py" 127.0.0.1 "$peer_port" "$tmp/fixture/k8s-e2e.torrent" "$tmp/leeched.bin" 2>&1) ||
  die "leech.py did not download the fixture from seed: $leeched"
echo "$leeched"
cmp -s "$tmp/leeched.bin" "$tmp/fixture/k8s-e2e.bin" || die "leech.py's download differs from the fixture"
kill "$forwarder" 2>/dev/null || true
wait "$forwarder" 2>/dev/null || true
forwarder=""
# The daemon serves torrent status from a cache refreshed every 2 s, so
# seed's counter can trail the download: poll it rather than read it once.
has_uploaded() {
  local t
  t=$(get seed-torrentd-0 "/v1/torrents/$infohash") || return 1
  uploaded=$(json total_payload_uploaded <<<"$t")
  last_seen="total_payload_uploaded=${uploaded:-none}, want >= $size"
  [ "${uploaded:-0}" -ge "$size" ]
}
poll 30 "seed to report uploading the fixture's $size bytes" has_uploaded
echo "seeded: $infohash, $uploaded bytes from seed to leech.py"

# ---- the metrics scrape ---------------------------------------------------
scrape() {
  local release=$1 pod=scrape-$1 out
  sed -e "s|@IMAGE@|$image|g" -e "s|@RELEASE@|$release|g" -e "s|@NAMESPACE@|$ns|g" \
    "$here/scrape.yaml" | kubectl -n monitoring apply -f -
  kubectl -n monitoring wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$pod" --timeout=120s ||
    die "the metrics scrape of $release failed: $(kubectl -n monitoring logs "$pod" 2>&1)"
  out=$(kubectl -n monitoring logs "$pod")
  grep -qx 'unauthenticated 401' <<<"$out" || die "$release: a scrape without the token was not refused 401: $(head -n1 <<<"$out")"
  grep -q '^torrentd_build_info{' <<<"$out" || die "$release: the scrape holds no torrentd_build_info"
  printf '%s\n' "$out"
}
step "scrape /metrics from the monitoring namespace"
scraped=$(scrape seed)
grep -qx 'torrentd_kill_switch_dns_exempt 0' <<<"$scraped" || die "seed's scrape lacks torrentd_kill_switch_dns_exempt 0"
# The vpn pod's API answers off-pod only through the kill switch's API
# carve-out, so this scrape is that carve-out's check too.
scraped=$(scrape vpn)
grep -qx 'torrentd_kill_switch_dns_exempt 1' <<<"$scraped" || die "vpn's scrape lacks torrentd_kill_switch_dns_exempt 1"

# ---- tracker DNS and egress, behind the kill switch -----------------------
step "attach the egress sniffer to the vpn pod"
python3 -I -c '
import json, sys
print(json.dumps({
    "securityContext": {
        "runAsUser": 0,
        "runAsGroup": 0,
        "runAsNonRoot": False,
        "capabilities": {"add": ["NET_ADMIN"]},
    },
    "env": [
        {"name": "RULES", "value": open(sys.argv[1]).read()},
        {"name": "PEER", "value": sys.argv[2]},
        {"name": "DNS", "value": sys.argv[3]},
    ],
}))
' "$here/sniffer.nft" "$peer_ip" "$dns_ip" >"$tmp/sniffer.json"
# shellcheck disable=SC2016 # expanded by the container's bash, from its env.
k debug vpn-torrentd-0 --container=sniffer --image="$image" --image-pull-policy=Never \
  --profile=netadmin --custom="$tmp/sniffer.json" -- \
  bash -c 'printf "%s\n" "$RULES" | nft -D peer="$PEER" -D dns="$DNS" -f - && exec sleep infinity'
sniffing() {
  k exec vpn-torrentd-0 -c sniffer -- nft list table inet k8s_e2e_sniff >/dev/null 2>&1
}
poll 60 "the sniffer's ruleset" sniffing
packets() {
  k exec vpn-torrentd-0 -c sniffer -- nft list counter inet k8s_e2e_sniff "$1" |
    sed -n 's/.*packets \([0-9]*\).*/\1/p'
}

step "announce from the vpn profile to a tracker only the cluster resolver names"
tracker=wg-peer.$ns.svc.cluster.local
vpn_ih=$(printf 'e%.0s' {1..40})
printf '{"profile_id":"tunnel","source":{"kind":"magnet","uri":"magnet:?xt=urn:btih:%s&dn=k8s-e2e&tr=http%%3A%%2F%%2F%s%%3A6969%%2Fannounce"}}' \
  "$vpn_ih" "$tracker" >"$tmp/add-vpn.json"
resp=$(api "$write_token" vpn-torrentd-0 POST /v1/torrents --data-binary @- <"$tmp/add-vpn.json")
[ "${resp##*$'\n'}" = 201 ] || die "vpn refused the magnet: $resp"
# Nothing listens at the tracker's port: "connection refused" can only come
# back once the name has resolved, through the DNS carve-out, and the connect
# has reached the peer and its reset come back, through the tunnel. A lookup
# that failed reads "host not found"; a tunnel that carried nothing, a timeout.
refused() {
  local trackers
  trackers=$(get vpn-torrentd-0 "/v1/torrents/$vpn_ih/trackers") || return 1
  last_seen=$trackers
  grep -qi 'refused' <<<"$(json items 0 message <<<"$trackers")"
}
poll 120 "the vpn profile's announce to be refused by the peer" refused
echo "tracker: $last_seen"

leak=$(packets daemon_leak)
dns=$(packets dns_query)
transport=$(packets wg_transport)
echo "sniffer: wg_transport=$transport api_reply=$(packets api_reply) dns_query=$dns other=$(packets other) daemon_leak=$leak"
if [ "$leak" != 0 ]; then
  die "the daemon sent $leak packets by eth0 outside the tunnel and the carve-outs: $(k exec vpn-torrentd-0 -c sniffer -- nft list set inet k8s_e2e_sniff leak4) $(k exec vpn-torrentd-0 -c sniffer -- nft list set inet k8s_e2e_sniff leak6)"
fi
[ "$dns" -gt 0 ] || die "no lookup reached the cluster resolver through the DNS carve-out"
[ "$transport" -gt 0 ] || die "the tunnel sent nothing to its endpoint"

# ---- config reload --------------------------------------------------------
step "edit seed's config Secret and reload it without a restart"
uid=$(pod_uid seed-torrentd-0)
helm upgrade seed "$chart" -n "$ns" --reuse-values --set config.settings.log_level=debug
mounted() {
  last_seen=$(k exec seed-torrentd-0 -c torrentd -- cat /etc/torrentd/torrentd.toml) || return 1
  grep -qx 'log_level = "debug"' <<<"$last_seen"
}
# The kubelet refreshes a Secret volume on its sync period, about a minute.
poll 180 "the edited Secret in seed's /etc/torrentd" mounted
resp=$(api "$write_token" seed-torrentd-0 POST /v1/config/reload </dev/null)
[ "${resp##*$'\n'}" = 202 ] || die "POST /v1/config/reload answered: $resp"
applied() {
  local log
  log=$(k logs seed-torrentd-0 -c torrentd) || return 1
  log=$(grep 'SIGHUP: log level applied' <<<"$log" || true)
  grep -q '"new_log_level":"debug"' <<<"$log"
}
poll 60 "seed to apply log_level debug" applied
[ "$(pod_uid seed-torrentd-0)" = "$uid" ] || die "seed's pod was replaced for a config change"
check_probes seed-torrentd-0

# ---- restart cleanliness --------------------------------------------------
# restart RELEASE: delete the pod, as a node drain or `kubectl delete pod`
# does, and judge both the stop and the boot that follows.
restart() {
  local release=$1 pod=$1-torrentd-0 uid before shutdown boot bad
  uid=$(pod_uid "$pod")
  before=$(k logs "$pod" -c torrentd | wc -l)
  # The log stream ends when the container exits; the delete's own timeout
  # bounds it, and so does this one.
  timeout 300 kubectl -n "$ns" logs -f "$pod" -c torrentd >"$artifacts/$release.stop.log" 2>&1 &
  local follower=$!
  k delete pod "$pod" --wait=true --timeout=240s
  wait "$follower" || true
  shutdown=$(tail -n +"$((before + 1))" "$artifacts/$release.stop.log")
  grep -q '"torrentd: clean exit"' <<<"$shutdown" || die "$pod did not exit cleanly; its last lines: $(tail -n 20 <<<"$shutdown")"
  bad=$(grep '"level":"ERROR"' <<<"$shutdown" || true)
  [ -z "$bad" ] || die "$pod logged errors while stopping: $bad"

  replaced() {
    local now
    now=$(pod_uid "$pod") && [ -n "$now" ] && [ "$now" != "$uid" ]
  }
  poll 120 "a new $pod" replaced
  k wait --for=condition=Ready "pod/$pod" --timeout=300s
  boot=$(k logs "$pod" -c torrentd)
  printf '%s\n' "$boot" >"$artifacts/$release.boot.log"
  # Every error, and each line a boot logs only after an unclean stop: resume
  # saves left unsaved, a kill switch left standing, a tunnel or a lock left
  # behind. None is expected after a clean one. A stale kill-switch table is
  # matched by the warning that removes one, not by "left by an earlier run":
  # a pod without CAP_NET_ADMIN logs that phrase at info on every boot, clean
  # or not, because it cannot list nftables tables at all.
  bad=$(grep -E '"level":"ERROR"|left resume data unsaved|could not remove the network kill switch|removed a stale network kill-switch table|unclean shutdown|single-instance lock' <<<"$boot" || true)
  [ -z "$bad" ] || die "$pod's next boot was not clean: $bad"
  metrics=$(api "$metrics_token" "$pod" GET /metrics </dev/null)
  grep -qx 'torrentd_last_shutdown_unsaved_resumes 0' <<<"$metrics" || die "$pod: the last shutdown left resume data unsaved"
  grep -qx 'torrentd_last_shutdown_kill_switch_removal_failed 0' <<<"$metrics" || die "$pod: the last shutdown left the kill switch standing"
  check_probes "$pod"
}
step "delete seed's pod and judge the restart"
restart seed
poll 120 "seed to resume seeding the fixture after its restart" is_seeding seed-torrentd-0
step "delete vpn's pod and judge the restart"
restart vpn
ready=$(k exec vpn-torrentd-0 -c torrentd -- curl -sS --max-time 10 http://127.0.0.1:8080/readyz)
[ "$(json profiles_failed <<<"$ready")" = 0 ] || die "the vpn profile failed after the restart: $ready"

for release in seed vpn; do
  check_probes "$release-torrentd-0"
done
echo "test-k8s: the chart installs on k3s and the daemon passes every check"
