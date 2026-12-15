#!/usr/bin/env bash
# Real Linux missing-module fault acceptance. Only a disposable VM, not a
# container (module autoload/unload and file mounts affect its entire kernel).
# Reuse the canonical production CLI/Engine netns tests; never fake a result.
set -Eeuo pipefail
umask 077
[[ "${STL_E2E_DISPOSABLE_HOST:-}" == approved && "${EUID}" == 0 ]] || {
  echo 'REFUSED: explicitly approved disposable VM required' >&2; exit 2; }
systemd-detect-virt --vm --quiet || { echo 'REFUSED: independent VM kernel required' >&2; exit 2; }
for tool in ip iptables iptables-save iptables-restore modinfo modprobe mount umount findmnt python3 wg sha256sum; do
  command -v "$tool" >/dev/null || { echo "Missing fixture tool: $tool" >&2; exit 2; }
done
[[ -z "$(ip netns list)" ]] || { echo 'REFUSED: existing namespaces' >&2; exit 2; }
for module in ip_gre ipip fou wireguard; do
  [[ ! -d /sys/module/$module ]] || { echo "REFUSED: initially loaded family $module" >&2; exit 2; }
done
source_sha=${STL_E2E_SOURCE_SHA:?exact source SHA required}
binary=${STL_E2E_PREBUILT_TEST:?exact prebuilt cmd/stl test binary required}
digest=${STL_E2E_PREBUILT_SHA256:?binary digest required}
[[ $source_sha =~ ^[0-9a-f]{40}$ && $digest =~ ^[0-9a-f]{64}$ && -x "$binary" &&
   $(sha256sum "$binary" | awk '{print $1}') == "$digest" ]] || {
  echo 'REFUSED: unverified test binary' >&2; exit 2; }
printf 'NATIVE_COLD_SOURCE=%s BINARY=%s KERNEL=%s\n' "$source_sha" "$digest" "$(uname -r)"

work=
ns_a=
ns_b=
created_a=0
created_b=0
mounted=()
host_routes=$(ip -4 route show default)
cleanup_case() {
  local rc=0 path
  if (( created_a )); then ip netns del "$ns_a" || rc=1; created_a=0; fi
  if (( created_b )); then ip netns del "$ns_b" || rc=1; created_b=0; fi
  for ((i=${#mounted[@]}-1;i>=0;i--)); do
    path=${mounted[i]}
    umount "$path" || rc=1
  done
  mounted=()
  # Keep the protected fixture on failure for diagnosis; no production data.
  if [[ -n $work && ${1:-1} == 0 && $rc == 0 ]]; then
    case "$work" in /tmp/stl-gre-e2e.*|/tmp/stl-wg-e2e.*) rm -rf -- "$work";; *) rc=1;; esac
  fi
  [[ "$(ip -4 route show default)" == "$host_routes" ]] || rc=1
  return "$rc"
}
trap 'rc=$?; trap - EXIT; cleanup_case "$rc" || rc=1; echo "NATIVE_COLD_CLEANUP_EXIT=$rc"; exit "$rc"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mask_file() {
  local path=$1
  [[ -f "$path" && ! -L "$path" && -s "$path" ]] || { echo "Invalid fixture artifact: $path" >&2; exit 1; }
  ! mountpoint -q "$path" || { echo "Already mounted: $path" >&2; exit 1; }
  mount --bind "$work/empty" "$path"
  mounted+=("$path")
}
invoke() {
  local side=$1 action=$2 ns root ul_local ul_peer local_ip peer_ip
  if [[ $side == a ]]; then
    ns=$ns_a; ul_local=192.0.2.10; ul_peer=192.0.2.11
    local_ip="$subnet.0/31"; peer_ip="$subnet.1/31"
  else
    ns=$ns_b; ul_local=192.0.2.11; ul_peer=192.0.2.10
    local_ip="$subnet.1/31"; peer_ip="$subnet.0/31"
  fi
  root="$work/$side"
  case "$kind" in
    gre) ip netns exec "$ns" env STL_GRE_NETNS_E2E=1 STL_GRE_E2E_STATE_ROOT="$root" STL_GRE_E2E_ACTION="$action" \
      STL_GRE_E2E_ID="$id" STL_GRE_E2E_ENCAP="$mode" STL_GRE_E2E_KEY="$key" STL_GRE_E2E_PORT="$port" \
      STL_GRE_E2E_UL_LOCAL="$ul_local" STL_GRE_E2E_UL_PEER="$ul_peer" STL_GRE_E2E_LINK_LOCAL="$local_ip" STL_GRE_E2E_LINK_PEER="$peer_ip" \
      "$binary" -test.run '^TestGRENetnsE2E$' -test.v ;;
    ipip) ip netns exec "$ns" env STL_IPIP_NETNS_E2E=1 STL_IPIP_E2E_STATE_ROOT="$root" STL_IPIP_E2E_ACTION="$action" \
      STL_IPIP_E2E_ID="$id" STL_IPIP_E2E_ENCAP="$mode" STL_IPIP_E2E_UL_LOCAL="$ul_local" STL_IPIP_E2E_UL_PEER="$ul_peer" \
      STL_IPIP_E2E_LINK_LOCAL="$local_ip" STL_IPIP_E2E_LINK_PEER="$peer_ip" \
      "$binary" -test.run '^TestIPIPNetnsE2E$' -test.v ;;
    wireguard) ip netns exec "$ns" env STL_WG_NETNS_E2E=1 STL_WG_E2E_STATE_ROOT="$root" STL_WG_E2E_ACTION="$action" \
      "$binary" -test.run '^TestWireGuardNetnsE2E$' -test.v ;;
  esac
}
for scenario in gre/native gre/fou gre/gue ipip/native ipip/fou ipip/gue wireguard/native; do
  kind=${scenario%/*}; mode=${scenario#*/}; key=; port=0
  case "$scenario" in
    gre/native) digit=1; subnet=10.81.20;;
    gre/fou) digit=2; subnet=10.81.30; key=33061; port=33061;;
    gre/gue) digit=3; subnet=10.81.40; key=33062; port=33062;;
    ipip/native) digit=4; subnet=10.82.50;;
    ipip/fou) digit=5; subnet=10.82.60;;
    ipip/gue) digit=6; subnet=10.82.70;;
    wireguard/native) digit=8; subnet=10.83.10;;
  esac
  printf -v id 'lnk_%032d' 0
  id=${id//0/$digit}
  family=$kind; [[ $kind != gre ]] || family=ip_gre
  prefix=gre; [[ $kind != wireguard ]] || prefix=wg
  work=$(mktemp -d "/tmp/stl-$prefix-e2e.XXXXXXXX")
  mkdir -m 0700 "$work/a" "$work/b"
  suffix=${work##*.}; ns_a="stlc${suffix}a"; ns_b="stlc${suffix}b"
  : > "$work/empty"
  # Prepare only the initial live fixture. Remove must not do this.
  modprobe "$family"
  if [[ $mode == fou || $mode == gue ]]; then modprobe fou; fi
  ip netns add "$ns_a"; created_a=1
  ip netns add "$ns_b"; created_b=1
  ip -n "$ns_a" link add stlula type veth peer name stlulb
  ip -n "$ns_a" link set stlulb netns "$ns_b"
  ip -n "$ns_a" addr add 192.0.2.10/31 dev stlula
  ip -n "$ns_b" addr add 192.0.2.11/31 dev stlulb
  ip -n "$ns_a" link set stlula up
  ip -n "$ns_b" link set stlulb up
  for ns in "$ns_a" "$ns_b"; do ip -n "$ns" link set lo up; done
  if [[ $kind == wireguard ]]; then invoke a create; invoke b import; else invoke a ensure; invoke b ensure; fi
  ip netns exec "$ns_a" ping -n -c 2 -W 3 -I "$subnet.0" "$subnet.1" >/dev/null
  echo "NATIVE_COLD_LIVE=$scenario PASS"
  # Retain exactly the old fixture namespace firewall after runtime loss.
  ip netns exec "$ns_a" iptables-save > "$work/old-firewall"
  grep -Fq "stl:$id:" "$work/old-firewall"
  cp "$work/b/state.json" "$work/peer-before"
  ip netns del "$ns_a"; created_a=0
  ip netns del "$ns_b"; created_b=0
  for module in "$family" fou; do
    if [[ -d /sys/module/$module ]]; then modprobe -r "$module"; fi
  done
  modules=("$family")
  if [[ $mode == fou || $mode == gue ]]; then modules+=(fou); fi
  for module in "${modules[@]}"; do
    [[ ! -d /sys/module/$module ]]
    artifact=$(readlink -f "$(modinfo -n "$module")")
    case "$artifact" in */modules/"$(uname -r)"/*) ;; *) echo 'Wrong running-kernel artifact' >&2; exit 1;; esac
    mask_file "$artifact"
  done
  # The wg binary is genuinely unexecutable while the kernel and standard
  # userspace endpoints are absent. Do not stub the inventory response.
  if [[ $kind == wireguard ]]; then mask_file "$(readlink -f "$(command -v wg)")"; fi
  ip netns add "$ns_a"; created_a=1
  ip -n "$ns_a" link set lo up
  ip -n "$ns_a" link add stlchanged type dummy
  ip -n "$ns_a" addr add 192.0.2.20/31 dev stlchanged
  ip -n "$ns_a" link set stlchanged up
  ip -n "$ns_a" link add stlforeign type dummy
  ip -n "$ns_a" link set stlforeign alias independent-fixture-owner
  foreign=$(ip -n "$ns_a" -json link show dev stlforeign)
  ip netns exec "$ns_a" iptables-restore < "$work/old-firewall"
  ip netns exec "$ns_a" iptables -A INPUT -m comment --comment independent-fixture-owner -j ACCEPT
  invoke a remove
  if [[ $kind == wireguard ]]; then invoke a retire; fi
  python3 - "$work/a/state.json" "$id" <<'PY'
import json,sys
s=json.load(open(sys.argv[1]))
assert all(r["desired"]["id"]!=sys.argv[2] for r in s.get("links",[])), "committed Link remains"
assert not s.get("local_host_operations"), "unexpected unfinished operation"
PY
  cmp "$work/b/state.json" "$work/peer-before"
  [[ "$(ip -n "$ns_a" -json link show dev stlforeign)" == "$foreign" ]]
  rules=$(ip netns exec "$ns_a" iptables -S INPUT)
  [[ $rules != *"stl:$id:"* && $rules == *independent-fixture-owner* ]]
  for module in "${modules[@]}"; do [[ ! -d /sys/module/$module ]]; done
  echo "NATIVE_COLD_REMOVE=$scenario PASS"
  cleanup_case 0
  work=
done
echo 'NATIVE_COLD_ALL_MODES=PASS'
