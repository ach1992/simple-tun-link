#!/usr/bin/env bash
# SECURITY: privileged kernel WireGuard acceptance in two fresh isolated
# namespaces on an explicitly approved disposable test host ONLY.
# Never execute this runner on the network namespace of the SSH/MCP agent.
set -Eeuo pipefail
umask 077

if [[ "${STL_E2E_DISPOSABLE_HOST:-}" != approved ]]; then
  echo 'REFUSED: explicit disposable-host approval required (STL_E2E_DISPOSABLE_HOST=approved)' >&2
  exit 2
fi
if (( EUID != 0 )); then
  echo 'REFUSED: isolated network acceptance requires disposable-host root' >&2
  exit 2
fi
for tool in wg ip iptables ping mktemp sha256sum python3 sysctl; do
  command -v "$tool" >/dev/null || { echo "MISSING_E2E_PREREQUISITE=$tool" >&2; exit 2; }
done
source_root="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
cd "$source_root"
[[ -f go.mod ]] || { echo 'REFUSED: Go source is unavailable' >&2; exit 2; }
# The disconnected cross-backend CI guest gets an exact-commit test binary,
# not a writable checkout or Go toolchain. Require its pinned SHA256 identity.
if [[ -n "${STL_E2E_PREBUILT_TEST:-}" ]]; then
  [[ "${STL_E2E_SOURCE_SHA:-}" =~ ^[0-9a-f]{40}$ &&
     "${STL_E2E_PREBUILT_SHA256:-}" =~ ^[0-9a-f]{64}$ &&
     -f "$STL_E2E_PREBUILT_TEST" && -x "$STL_E2E_PREBUILT_TEST" ]] || {
    echo 'REFUSED: unverified prebuilt WG E2E binary/source' >&2; exit 2;
  }
  [[ "$(sha256sum "$STL_E2E_PREBUILT_TEST" | awk '{print $1}')" == "$STL_E2E_PREBUILT_SHA256" ]] || {
    echo 'REFUSED: prebuilt WG E2E binary hash mismatch' >&2; exit 2;
  }
  source_sha="$STL_E2E_SOURCE_SHA"
else
  for tool in go git; do
    command -v "$tool" >/dev/null || { echo "MISSING_E2E_PREREQUISITE=$tool" >&2; exit 2; }
  done
  [[ -z "$(git status --porcelain)" ]] || { echo 'REFUSED: test source must be committed and clean' >&2; exit 2; }
  source_sha="$(git rev-parse HEAD)"
fi

workdir="$(mktemp -d /tmp/stl-wg-e2e.XXXXXXXX)"
suffix="${workdir##*.}"
ns_a="stlw${suffix}a"
ns_b="stlw${suffix}b"
created_a=0
created_b=0
host_default_before="$(ip -4 route show default)"
cleanup() {
  local status="$1"
  trap - EXIT INT TERM
  set +e
  if (( created_b )); then
    ip netns delete "$ns_b" || { echo 'FAILED_TO_CLEAN_NAMESPACE_B' >&2; status=1; }
  fi
  if (( created_a )); then
    ip netns delete "$ns_a" || { echo 'FAILED_TO_CLEAN_NAMESPACE_A' >&2; status=1; }
  fi
  if [[ "$(ip -4 route show default)" != "$host_default_before" ]]; then
    echo 'HOST_DEFAULT_ROUTE_CHANGED: investigate, never auto-restore' >&2
    status=1
  fi
  if [[ "$workdir" == /tmp/stl-wg-e2e.* && -d "$workdir" ]]; then
    rm -rf -- "$workdir" || status=1
  fi
  printf 'WG_ISOLATED_E2E_CLEANUP_EXIT=%s\n' "$status"
  exit "$status"
}
trap 'cleanup "$?"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if ip netns list | awk '{print $1}' | grep -Fxe "$ns_a" -e "$ns_b" >/dev/null; then
  echo 'REFUSED: generated netns identity already in use' >&2
  exit 2
fi
mkdir -m 0700 "$workdir/a" "$workdir/b"

printf 'WG_E2E_SOURCE_SHA=%s\n' "$source_sha"
printf 'WG_E2E_KERNEL=%s\n' "$(uname -r)"
# No module installation/modprobe, host interfaces, host firewall changes,
# root state-root, external peers, public credentials, or broad cleanups.
if [[ -n "${STL_E2E_PREBUILT_TEST:-}" ]]; then
  cp -- "$STL_E2E_PREBUILT_TEST" "$workdir/wg-e2e.test"
  chmod 0700 "$workdir/wg-e2e.test"
else
  GOTOOLCHAIN=local go test -c -o "$workdir/wg-e2e.test" ./cmd/stl
fi
printf 'WG_E2E_BIN_SHA256=%s\n' "$(sha256sum "$workdir/wg-e2e.test" | awk '{print $1}')"
ip netns add "$ns_a"
created_a=1
ip netns add "$ns_b"
created_b=1
ip -n "$ns_a" link add stlula type veth peer name stlulb
ip -n "$ns_a" link set stlulb netns "$ns_b"
ip -n "$ns_a" address add 192.0.2.10/31 dev stlula
ip -n "$ns_b" address add 192.0.2.11/31 dev stlulb
for ns in "$ns_a" "$ns_b"; do
  ip -n "$ns" link set lo up
done
ip -n "$ns_a" link set stlula up
ip -n "$ns_b" link set stlulb up
ip netns exec "$ns_a" ping -n -c 1 -W 3 -I 192.0.2.10 192.0.2.11 >/dev/null
ip netns exec "$ns_b" ping -n -c 1 -W 3 -I 192.0.2.11 192.0.2.10 >/dev/null
echo 'WG_SYNTHETIC_UNDERLAY_BIDIRECTIONAL=PASS'

run_side() {
  local side="$1" action="$2" routed="${3:-0}" ns root
  if [[ "$side" == a ]]; then
    ns="$ns_a"; root="$workdir/a"
  else
    ns="$ns_b"; root="$workdir/b"
  fi
  ip netns exec "$ns" env \
    STL_WG_NETNS_E2E=1 \
    STL_WG_E2E_ACTION="$action" \
    STL_WG_ROUTED_E2E="$routed" \
    STL_WG_E2E_STATE_ROOT="$root" \
    "$workdir/wg-e2e.test" -test.run '^TestWireGuardNetnsE2E$' -test.v
}

owned_firewall_count() {
  local ns="$1" observed
  observed="$(ip netns exec "$ns" iptables -w 5 -S INPUT)" || return 1
  grep -Fc 'stl:lnk_88888888888888888888888888888888:' <<< "$observed" || true
}
assert_owned_rule_count() {
  local side="$1" expected="$2" ns
  if [[ "$side" == a ]]; then ns="$ns_a"; else ns="$ns_b"; fi
  local count
  count="$(owned_firewall_count "$ns")" || return 1
  if [[ "$count" != "$expected" ]]; then
    echo "FAIL: expected $expected verified STL-owned INPUT rules in $side, found $count" >&2
    exit 1
  fi
}

run_side a create
run_side b import
run_side a resume
assert_owned_rule_count a 1
assert_owned_rule_count b 1
# The entire test traffic stays in the 10.83.10.0/31 addresses inside veth
# isolated namespaces and requires the authenticated WireGuard session.
ip netns exec "$ns_a" ping -n -c 3 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
ip netns exec "$ns_b" ping -n -c 3 -W 3 -I 10.83.10.1 10.83.10.0 >/dev/null
echo 'WG_REAL_BIDIRECTIONAL_PEER_TRAFFIC=PASS'
run_side a status
run_side b status

# Native routed provider: keep the original default WG Link in service.
# Add another Link with the same underlay pair and disjoint native identity.
run_side a create 1
run_side b import 1
run_side a resume 1
run_side a routed-gre-create 1
run_side b routed-gre-create 1
wg_iface=stlwg9999999999
gre_iface=stl777777777777
# Linux uses max(conf.all, conf.<ingress>). Strict mode (1) is
# incompatible with asymmetric FIB choices; disabled (0) or loose (2)
# is sufficient. Observe first: a read-only /proc/sys in a disconnected
# guest must not be written when the existing policy already suffices.
# Only the two newly created fixture interfaces can be adjusted, never
# the host or other Links; loose mode retains source-route validation.
qualify_asymmetric_ingress() {
  local ns="$1" dev="$2" all per effective
  all="$(ip netns exec "$ns" sysctl -n net.ipv4.conf.all.rp_filter)"
  per="$(ip netns exec "$ns" sysctl -n "net.ipv4.conf.$dev.rp_filter")"
  [[ "$all" =~ ^[012]$ && "$per" =~ ^[012]$ ]] || return 1
  effective=$((all > per ? all : per))
  if (( effective == 1 )); then
    ip netns exec "$ns" sysctl -q -w "net.ipv4.conf.$dev.rp_filter=2"
    per="$(ip netns exec "$ns" sysctl -n "net.ipv4.conf.$dev.rp_filter")"
    [[ "$per" == 2 ]] || return 1
  fi
  printf 'ROUTED_FIXTURE_RPF ns=%s dev=%s all=%s interface=%s\n' "$ns" "$dev" "$all" "$per"
}
for ns in "$ns_a" "$ns_b"; do
  # These are consumer-owned logical addresses and routes, not STL effects.
  # No private-prefix route may be manufactured during STL create/import.
  [[ -z "$(ip -n "$ns" route show exact 198.18.31.1/32)" &&
     -z "$(ip -n "$ns" route show exact 198.18.31.2/32)" ]]
  for dev in "$wg_iface" "$gre_iface"; do
    qualify_asymmetric_ingress "$ns" "$dev"
  done
done
ip -n "$ns_a" addr add 198.18.31.1/32 dev lo
ip -n "$ns_b" addr add 198.18.31.2/32 dev lo
ip -n "$ns_a" addr add 198.18.32.1/32 dev lo
ip -n "$ns_b" addr add 198.18.32.2/32 dev lo
# Validate exact native AllowedIPs on both sides. No wg set outside STL.
for side in a b; do
  if [[ $side == a ]]; then ns="$ns_a"; peer=2; overlay=10.83.11.1; else ns="$ns_b"; peer=1; overlay=10.83.11.0; fi
  ip netns exec "$ns" wg show "$wg_iface" allowed-ips | python3 -c '
import sys
parts=sys.stdin.read().split()
expected={sys.argv[2]+"/32","198.18.31."+sys.argv[1]+"/32","198.18.32."+sys.argv[1]+"/32"}
assert len(parts)==4 and set(parts[1:])==expected, "native AllowedIPs differ from explicit policy"
' "$peer" "$overlay"
done

# Exact source-bound application exchange. Each receiver checks source,
# destination and complete payload; UDP also checks a returned datagram.
# TCP acknowledgment/reply traffic exercises the selected reverse route.
cat > "$workdir/routed-app.py" <<'PYAPP'
import socket, sys
from pathlib import Path
role, proto, local, peer, ready = sys.argv[1:]
kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
payload = b"stl-provider-routed-evidence" * 16
reply = b"verified-receiver:" + payload
port = 28291 if proto == "tcp" else 28292
def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size-len(data))
        if not chunk:
            raise RuntimeError("premature EOF")
        data.extend(chunk)
    return bytes(data)
with socket.socket(socket.AF_INET, kind) as s:
    s.settimeout(8)
    if role == "server":
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind((local,port))
        if proto == "tcp": s.listen(1)
        Path(ready).touch()
        if proto == "tcp":
            conn, addr = s.accept()
            with conn:
                conn.settimeout(8)
                assert addr[0] == peer and conn.getsockname()[0] == local
                assert recv_exact(conn,len(payload)) == payload
                conn.sendall(reply)
        else:
            data, addr = s.recvfrom(4096)
            assert addr[0] == peer and data == payload
            s.sendto(reply,addr)
        print("ROUTED_"+proto.upper()+"_RECEIVER_BYTES="+str(len(payload)),flush=True)
    else:
        s.bind((local,0))
        if proto == "tcp":
            s.connect((peer,port))
            s.sendall(payload)
            assert recv_exact(s,len(reply)) == reply
        else:
            s.sendto(payload,(peer,port))
            data, addr = s.recvfrom(4096)
            assert addr == (peer,port) and data == reply
        print("ROUTED_"+proto.upper()+"_CLIENT_REPLY_BYTES="+str(len(reply)),flush=True)
PYAPP
route_pair() {
  local dev_a="$1" dev_b="$2"
  ip -n "$ns_a" route replace 198.18.31.2/32 dev "$dev_a" src 198.18.31.1
  ip -n "$ns_b" route replace 198.18.31.1/32 dev "$dev_b" src 198.18.31.2
  ip -n "$ns_a" -j route get 198.18.31.2 from 198.18.31.1 | python3 -c 'import json,sys; assert json.load(sys.stdin)[0]["dev"] == sys.argv[1]' "$dev_a"
  ip -n "$ns_b" -j route get 198.18.31.1 from 198.18.31.2 | python3 -c 'import json,sys; assert json.load(sys.stdin)[0]["dev"] == sys.argv[1]' "$dev_b"
}
link_counter() {
  ip -n "$1" -j -s link show dev "$2" | python3 -c '
import json,sys
link=json.load(sys.stdin)[0]
stats=link.get("stats64") or link["stats"]
print(stats[sys.argv[1]]["bytes"])
' "$3"
}
app_exchange() {
  local src_ns="$1" dst_ns="$2" src="$3" dst="$4" proto="$5" pid
  local ready="$workdir/app-ready"
  rm -f -- "$ready"
  ip netns exec "$dst_ns" python3 "$workdir/routed-app.py" server "$proto" "$dst" "$src" "$ready" &
  pid=$!
  for i in {1..100}; do
    [[ -f "$ready" ]] && break
    if ! kill -0 "$pid" 2>/dev/null; then wait "$pid"; return 1; fi
    sleep .05
  done
  if [[ ! -f "$ready" ]] || ! ip netns exec "$src_ns" python3 "$workdir/routed-app.py" client "$proto" "$src" "$dst" "$ready"; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
    return 1
  fi
  wait "$pid"
}
exchange_both() {
  local dev_a="$1" dev_b="$2" atx arx btx brx
  atx="$(link_counter "$ns_a" "$dev_a" tx)"
  brx="$(link_counter "$ns_b" "$dev_a" rx)"
  btx="$(link_counter "$ns_b" "$dev_b" tx)"
  arx="$(link_counter "$ns_a" "$dev_b" rx)"
  for proto in tcp udp; do
    app_exchange "$ns_a" "$ns_b" 198.18.31.1 198.18.31.2 "$proto"
    app_exchange "$ns_b" "$ns_a" 198.18.31.2 198.18.31.1 "$proto"
  done
  (( $(link_counter "$ns_a" "$dev_a" tx) > atx ))
  (( $(link_counter "$ns_b" "$dev_a" rx) > brx ))
  (( $(link_counter "$ns_b" "$dev_b" tx) > btx ))
  (( $(link_counter "$ns_a" "$dev_b" rx) > arx ))
  echo "ROUTED_DIRECTIONAL_INTERFACE_COUNTERS=PASS forward=$dev_a reverse=$dev_b"
}
# Establish default, then both independently selected directed combinations.
route_pair "$wg_iface" "$wg_iface"
exchange_both "$wg_iface" "$wg_iface"
echo 'ROUTED_WG_LOGICAL_TCP_UDP_BIDIRECTIONAL=PASS'
route_pair "$gre_iface" "$wg_iface"
exchange_both "$gre_iface" "$wg_iface"
echo 'ROUTED_GRE_FORWARD_WG_REVERSE_TCP_UDP=PASS'
route_pair "$wg_iface" "$gre_iface"
exchange_both "$wg_iface" "$gre_iface"
echo 'ROUTED_WG_FORWARD_GRE_REVERSE_TCP_UDP=PASS'
run_side a status 1
run_side b status 1
# Revision changes on pause/resume; stale Remove must not touch this Link.
run_side a routed-guard 1
# Deliberate loss of the selected fixture's interface; real protected
# Repair must recreate the original peer policy without rekey or sibling
# effects. Consumer reinstalls its route because it owns that policy.
ip -n "$ns_a" link delete "$wg_iface"
run_side a routed-repair 1
qualify_asymmetric_ingress "$ns_a" "$wg_iface"
route_pair "$wg_iface" "$wg_iface"
exchange_both "$wg_iface" "$wg_iface"
echo 'ROUTED_WG_GUARD_AND_SCOPED_REPAIR=PASS'
ip -n "$ns_a" route del 198.18.31.2/32
ip -n "$ns_b" route del 198.18.31.1/32
run_side a remove 1
run_side b remove 1
run_side a retire 1
run_side b retire 1
run_side a routed-gre-remove 1
run_side b routed-gre-remove 1
# Original same-peer default Link survives the full independent lifecycle.
ip netns exec "$ns_a" ping -n -c 2 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
ip netns exec "$ns_b" ping -n -c 2 -W 3 -I 10.83.10.1 10.83.10.0 >/dev/null
echo 'ROUTED_PROVIDER_PARALLEL_DEFAULT_WG_SURVIVES=PASS'
# Reproduce the Owner field defect: a nested WireGuard Link's parent
# Underlay disappeared BEFORE the child was removed. In these disposable
# namespaces, the veth is the exact owned parent-like underlay; deleting it
# withdraws the route on BOTH peers while leaving the WG interfaces and
# their original STL-marked INPUT firewall entries intact.
assert_owned_rule_count a 1
assert_owned_rule_count b 1
ip -n "$ns_a" link delete stlula
if ip -n "$ns_a" route get 192.0.2.11 >/dev/null 2>&1 ||
   ip -n "$ns_b" route get 192.0.2.10 >/dev/null 2>&1; then
  echo 'FAIL: original WireGuard underlay route was not withdrawn on both peers' >&2
  exit 1
fi
run_side a remove
run_side b remove
echo 'WG_REMOVE_AFTER_PARENT_UNDERLAY_DISAPPEARED=PASS'
assert_owned_rule_count a 0
assert_owned_rule_count b 0
run_side a retire
run_side b retire
run_side a list
run_side b list
for ns in "$ns_a" "$ns_b"; do
  if ip -n "$ns" -details link show | grep -F 'alias stl:lnk_88888888888888888888888888888888'; then
    echo 'FAIL: WireGuard STL-owned link survived cleanup' >&2
    exit 1
  fi
  if ip netns exec "$ns" wg show interfaces | grep -F 'stlwg8888888888'; then
    echo 'FAIL: WireGuard test peer identity survived cleanup' >&2
    exit 1
  fi
done
echo 'WG_TWO_PEER_HANDSHAKE_TRAFFIC_STATUS_REMOVE_RETIRE=PASS'
