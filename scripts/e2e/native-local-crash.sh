#!/usr/bin/env bash
# Real process death and same-kernel native recovery. Dedicated disposable
# VM only: this proof needs the actual initial host PID/network namespaces.
set -Eeuo pipefail
umask 077
[[ ${STL_E2E_DISPOSABLE_HOST:-} == approved && $EUID == 0 ]] || {
  echo 'REFUSED: dedicated disposable root VM required' >&2; exit 2;
}
for tool in ip iptables sha256sum python3 mktemp; do command -v "$tool" >/dev/null || exit 2; done
[[ ${STL_E2E_SOURCE_SHA:-} =~ ^[0-9a-f]{40}$ &&
   ${STL_E2E_PREBUILT_SHA256:-} =~ ^[0-9a-f]{64}$ &&
   -x ${STL_E2E_PREBUILT_TEST:-} ]] || {
  echo 'REFUSED: exact prebuilt native test identity required' >&2; exit 2;
}
[[ $(sha256sum "$STL_E2E_PREBUILT_TEST" | awk '{print $1}') == "$STL_E2E_PREBUILT_SHA256" ]] || exit 2
[[ $(readlink /proc/self/ns/pid) == 'pid:[4026531836]' &&
   $(readlink /proc/self/ns/net) == "$(readlink /proc/1/ns/net)" ]] || {
  echo 'REFUSED: initial host namespaces required' >&2; exit 2;
}
[[ $(ip -json l2tp show tunnel) == '[]' && $(ip -json l2tp show session) == '[]' ]] || {
  echo 'REFUSED: pre-existing L2TP resources' >&2; exit 2;
}
name=stlcrashlab0
if ip link show dev "$name" >/dev/null 2>&1; then
  echo 'REFUSED: existing fixture interface' >&2; exit 2
fi
# No collision with existing host addresses or non-default routes.
python3 - <<'PY'
import ipaddress,json,subprocess
nets=[ipaddress.ip_network("198.18.244.0/30")]+[ipaddress.ip_network(f"10.254.{i}.0/30") for i in list(range(241,246))+[249,250]]
for row in json.loads(subprocess.check_output(["ip","-4","-json","address","show"])):
    for a in row.get("addr_info",[]):
        existing=ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}",strict=False)
        if any(existing.overlaps(n) for n in nets): raise SystemExit("REFUSED: fixture address collision")
for r in json.loads(subprocess.check_output(["ip","-4","-json","route","show","table","all"])):
    dst=r.get("dst","default")
    if dst=="default":continue
    existing=ipaddress.ip_network(dst,strict=False)
    if any(existing.overlaps(n) for n in nets):raise SystemExit("REFUSED: fixture route collision")
PY
default_before="$(ip -4 route show default)"
input_before="$(iptables -S INPUT)"
tag="stl-crash-lab:$(cat /proc/sys/kernel/random/uuid)"
created=0
index=""
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  set +e
  if (( created )); then
    # The generated dummy is the only host interface this script owns.
    # Do not remove a reused name or clean unknown L2TP objects.
    if [[ -n $index && $(cat "/sys/class/net/$name/ifindex" 2>/dev/null) == "$index" &&
          $(cat "/sys/class/net/$name/ifalias" 2>/dev/null) == "$tag" ]]; then
      ip link del dev "$name" || rc=1
    else
      echo 'UNVERIFIED_FIXTURE_UNDERLAY: preserve and inspect' >&2; rc=1
    fi
  fi
  [[ $(ip -json l2tp show tunnel) == '[]' && $(ip -json l2tp show session) == '[]' &&
     $(ip -4 route show default) == "$default_before" &&
     $(iptables -S INPUT) == "$input_before" ]] || {
    echo 'HOST_BASELINE_NOT_RESTORED: preserve failure evidence' >&2; rc=1;
  }
  echo "NATIVE_LOCAL_CRASH_CLEANUP_EXIT=$rc"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
ip link add "$name" type dummy
created=1
index="$(cat "/sys/class/net/$name/ifindex")"
ip link set dev "$name" alias "$tag"
ip address add 198.18.244.1/30 dev "$name"
ip link set dev "$name" up
echo "NATIVE_LOCAL_CRASH_SOURCE_SHA=$STL_E2E_SOURCE_SHA"
echo "NATIVE_LOCAL_CRASH_TEST_SHA256=$STL_E2E_PREBUILT_SHA256"
STL_NATIVE_LOCAL_CRASH_LAB=approved "$STL_E2E_PREBUILT_TEST" -test.run '^TestNativeLocal(RecoveryProcessCrash|ReceiptFailure)$' -test.v -test.timeout 150s
