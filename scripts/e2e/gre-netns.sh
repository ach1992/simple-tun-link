#!/usr/bin/env bash
# Explicitly privileged acceptance: execute only on an owner-approved,
# disposable Linux test VM. Never run on a shared host/control plane.
set -Eeuo pipefail
umask 077

if [[ "${STL_E2E_DISPOSABLE_HOST:-}" != "approved" ]]; then
  echo "REFUSED: requires explicit approved disposable host (STL_E2E_DISPOSABLE_HOST=approved)" >&2
  exit 2
fi
if (( EUID != 0 )); then
  echo "REFUSED: network namespace acceptance requires root on the disposable host" >&2
  exit 2
fi
if [[ ${STL_E2E_CROSS_NATT:-} == approved &&
      ( ${STL_E2E_CROSS_IPSEC:-} != approved || ${STL_E2E_CROSS_WG:-} != approved ) ]]; then
  echo 'REFUSED: dual ESP/NAT-T acceptance requires IPsec and WireGuard cross-mode opt-ins' >&2
  exit 2
fi
for tool in ip ping iptables mktemp sha256sum; do
  command -v "$tool" >/dev/null || { echo "Missing test prerequisite: $tool" >&2; exit 2; }
done

source_root="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
test -f "$source_root/go.mod" || { echo "Source tree/go.mod not found" >&2; exit 2; }
cd "$source_root"
# Prebuilt mode is for disconnected, read-only mounted source in disposable
# Docker guests. Its builder must verify the exact clean source commit before
# compiling. The digest binds the actual executable mounted into each guest.
if [[ -n "${STL_E2E_PREBUILT_TEST:-}" ]]; then
  [[ "${STL_E2E_SOURCE_SHA:-}" =~ ^[0-9a-f]{40}$ &&
     "${STL_E2E_PREBUILT_SHA256:-}" =~ ^[0-9a-f]{64}$ &&
     -f "$STL_E2E_PREBUILT_TEST" && -x "$STL_E2E_PREBUILT_TEST" ]] || {
    echo 'REFUSED: unverified prebuilt E2E binary/source identity' >&2; exit 2;
  }
  [[ "$(sha256sum "$STL_E2E_PREBUILT_TEST" | awk '{print $1}')" == "$STL_E2E_PREBUILT_SHA256" ]] || {
    echo 'REFUSED: mounted E2E executable digest mismatch' >&2; exit 2;
  }
  source_sha="$STL_E2E_SOURCE_SHA"
else
  for tool in go git; do
    command -v "$tool" >/dev/null || { echo "Missing test prerequisite: $tool" >&2; exit 2; }
  done
  [[ -z "$(git status --porcelain)" ]] || {
    echo "REFUSED: uncommitted/untracked source would invalidate recorded test SHA" >&2; exit 2;
  }
  source_sha="$(git rev-parse HEAD)"
fi

# Use only a fresh runner-owned directory and fresh namespaces.
workdir="$(mktemp -d /tmp/stl-gre-e2e.XXXXXXXX)"
suffix="${workdir##*.}"
ns_a="stlg${suffix}a"
ns_b="stlg${suffix}b"
created_a=0
created_b=0
ipsec_pid_a=""
ipsec_pid_b=""
ipsec_work_owned=0
host_default_before="$(ip -4 route show default)"

cleanup() {
  local status="$1"
  trap - EXIT INT TERM
  set +e
  # Only terminate daemons created by THIS disposable test. Never infer
  # authority to signal an arbitrary process from a reused numeric PID.
  local owned_pid owned_exe
  for owned_pid in "$ipsec_pid_a" "$ipsec_pid_b"; do
    [[ $owned_pid =~ ^[0-9]+$ ]] || continue
    if [[ -r /proc/$owned_pid/exe || -L /proc/$owned_pid/exe ]]; then
      owned_exe="$(readlink "/proc/$owned_pid/exe" 2>/dev/null || true)"
      if [[ ${owned_exe##*/} == charon-systemd ]]; then
        kill "$owned_pid" 2>/dev/null || status=1
        wait "$owned_pid" 2>/dev/null || true
      fi
    fi
  done
  if (( ipsec_work_owned )) && [[ -d /run/stl-ipsec-proof ]]; then
    rm -rf -- /run/stl-ipsec-proof || status=1
  fi
  if (( created_b )); then
    ip netns delete "$ns_b" || { echo "FAILED to delete owned namespace $ns_b" >&2; status=1; }
  fi
  if (( created_a )); then
    ip netns delete "$ns_a" || { echo "FAILED to delete owned namespace $ns_a" >&2; status=1; }
  fi
  if [[ "$(ip -4 route show default)" != "$host_default_before" ]]; then
    echo "HOST_DEFAULT_ROUTE_CHANGED: stop and investigate (never auto-restore)" >&2
    status=1
  fi
  if [[ "$workdir" == /tmp/stl-gre-e2e.* && -d "$workdir" ]]; then
    rm -rf -- "$workdir" || status=1
  fi
  echo "GRE_E2E_CLEANUP_EXIT=$status"
  exit "$status"
}
trap 'cleanup "$?"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if ip netns list | awk '{ print $1 }' | grep -Fxe "$ns_a" -e "$ns_b" >/dev/null; then
  echo "REFUSED: test namespace name is already in use" >&2
  exit 2
fi
mkdir -m 0700 "$workdir/a" "$workdir/b"

printf 'TEST_SOURCE_SHA=%s\n' "$source_sha"
printf 'VERSIONS kernel=%s iproute=%s iptables=%s wg=%s\n' \
  "$(uname -r)" "$(ip -Version)" "$(iptables --version)" "$(command -v wg >/dev/null && wg --version || echo unavailable)"
echo "REQUIRE_ALL_MODES=native,fou,gue (unsupported capability is a failure, not a pass)"

# No module installation, modprobe, host firewall changes or external peers.
# GOTOOLCHAIN=local refuses an unexpected network toolchain download.
if [[ -n "${STL_E2E_PREBUILT_TEST:-}" ]]; then
  cp -- "$STL_E2E_PREBUILT_TEST" "$workdir/gre-e2e.test"
  chmod 0700 "$workdir/gre-e2e.test"
else
  GOTOOLCHAIN=local go test -c -o "$workdir/gre-e2e.test" ./cmd/stl
fi
printf 'E2E_EXECUTABLE_SHA256=%s\n' "$(sha256sum "$workdir/gre-e2e.test" | awk '{print $1}')"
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
ip netns exec "$ns_a" ping -n -c 1 -W 2 -I 192.0.2.10 192.0.2.11 >/dev/null
ip netns exec "$ns_b" ping -n -c 1 -W 2 -I 192.0.2.11 192.0.2.10 >/dev/null
echo "SYNTHETIC_UNDERLAY_BIDIRECTIONAL=PASS"

run_side() {
  local side="$1" action="$2"
  local ns local_ul peer_ul local_link peer_link state_root
  if [[ "$side" == a ]]; then
    ns="$ns_a"
    local_ul=192.0.2.10; peer_ul=192.0.2.11
    local_link="10.81.$octet.0/31"; peer_link="10.81.$octet.1/31"
    state_root="$workdir/a"
  else
    ns="$ns_b"
    local_ul=192.0.2.11; peer_ul=192.0.2.10
    local_link="10.81.$octet.1/31"; peer_link="10.81.$octet.0/31"
    state_root="$workdir/b"
  fi
  ip netns exec "$ns" env \
    STL_GRE_NETNS_E2E=1 \
    STL_GRE_E2E_ACTION="$action" \
    STL_GRE_E2E_STATE_ROOT="$state_root" \
    STL_GRE_E2E_ID="$link_id" \
    STL_GRE_E2E_ENCAP="$mode" \
    STL_GRE_E2E_KEY="$key" \
    STL_GRE_E2E_UL_LOCAL="$local_ul" \
    STL_GRE_E2E_UL_PEER="$peer_ul" \
    STL_GRE_E2E_LINK_LOCAL="$local_link" \
    STL_GRE_E2E_LINK_PEER="$peer_link" \
    STL_GRE_E2E_PORT="$port" \
    "$workdir/gre-e2e.test" -test.run '^TestGRENetnsE2E$' -test.v
}

# Reachability checkpoints, not timing tests: retain both probes and
# reply timeouts without a one-second gap between successful probes.
traffic() {
  ip netns exec "$ns_a" ping -n -i 0.2 -c 2 -W 2 -I "10.81.$octet.0" "10.81.$octet.1" >/dev/null
  ip netns exec "$ns_b" ping -n -i 0.2 -c 2 -W 2 -I "10.81.$octet.1" "10.81.$octet.0" >/dev/null
  printf 'GRE_%s_BIDIRECTIONAL=PASS\n' "$mode"
}

# Three independent GRE links to the exact same A/B underlay pair: Native,
# FOU and GUE must remain address-/resource-isolated. Full cross-backend
# Full release qualification (reboot/arch matrix) remains Issue #12.
select_mode() {
  mode=$1
  case "$mode" in
    native) link_id=lnk_11111111111111111111111111111111; octet=20; port=0; key="" ;;
    fou)    link_id=lnk_22222222222222222222222222222222; octet=30; port=33061; key=33061 ;;
    gue)    link_id=lnk_33333333333333333333333333333333; octet=40; port=33062; key=33062 ;;
    *) echo "invalid test mode" >&2; exit 2 ;;
  esac
}

for selected_mode in native fou gue; do
  select_mode "$selected_mode"
  echo "BEGIN_GRE_MODE=$mode"
  if [[ "$mode" == native ]]; then
    # Exactly one bounded, real-kernel peer-offline Create acceptance:
    # the first endpoint retains its original assigned IPv4 on stlula,
    # but a more-specific unreachable route makes ip route get PEER fail.
    # Only the fresh, task-owned netns is changed; no host routing changes.
    ip -n "$ns_a" route add unreachable 192.0.2.11/32
    if ip netns exec "$ns_a" ip -4 route get 192.0.2.11 >/dev/null 2>&1; then
      echo 'FAIL: native offline Create did not lose its peer route' >&2
      exit 1
    fi
    run_side a ensure
    # Re-enable normal physical underlay for ordinary receiver pairing,
    # traffic tests and the rest of the existing release matrix.
    ip -n "$ns_a" route del unreachable 192.0.2.11/32
    echo 'GRE_NATIVE_CREATE_WITH_PEER_ROUTE_UNAVAILABLE=PASS'
  else
    run_side a ensure
  fi
  run_side b ensure
  run_side a reensure
  run_side b reensure
  run_side a status
  run_side b status
  traffic
  run_side a diagnose
  run_side b diagnose
  if [[ "$mode" == native ]]; then
    run_side a traffic-sample
    # Apply a v2 endpoint-local manual MTU to A only, verify kernel state,
    # persist/reapply idempotently and prove B/traffic are unaffected.
    run_side a mtu
    run_side a mtu-reapply
    run_side a reensure
    run_side b status
    traffic
    echo "GRE_MANAGED_MTU_REAL_KERNEL=PASS"
  fi
  echo "GRE_MODE_READY=$mode"
  if [[ "$mode" == native ]]; then
    # Same peer pair AND absent GRE key is ambiguous even if UDP encapsulation
    # differs. Reject before any FOU receive mapping/other kernel mutation.
    select_mode fou
    key=""
    run_side a conflict
    if [[ "$(ip netns exec "$ns_a" ip -json fou show)" != "[]" ]]; then
      echo "failed GRE request leaked an owned receive mapping" >&2
      exit 1
    fi
    select_mode native
    traffic
    echo "GRE_UNKEYED_RECEIVE_CONFLICT_REJECTED=PASS"
  fi
done

for selected_mode in native fou gue; do
  select_mode "$selected_mode"
  traffic
done
echo "GRE_SAME_UNDERLAY_MULTI_LINK=PASS"

# Simulate an interrupted local transition only on the already verified
# fixture interface, leaving the committed intent untouched.
set_fixture_link_down() {
  local device="$1" id="$2" observed_alias
  observed_alias="$(ip -n "$ns_a" -d link show dev "$device")"
  [[ "$observed_alias" == *"alias stl:$id"* ]] || {
    echo 'REFUSED: active-drift fixture is not STL-owned' >&2; exit 2;
  }
  ip -n "$ns_a" link set dev "$device" down
}

# Exercise native lifecycle against every GRE encapsulation while the two
# other GRE Links remain live. Same interface generation, no re-pairing.
for selected_mode in native fou gue; do
  select_mode "$selected_mode"
  selected_id="$link_id"
  selected_octet="$octet"
  selected_dev="stl${link_id:4:12}"
  before_index="$(ip netns exec "$ns_a" cat "/sys/class/net/$selected_dev/ifindex")"
  run_side a queue-tuning
  traffic
  run_side a pause
  run_side a pause-again
  run_side a queue-tuning
  run_side a paused-status
  if ip netns exec "$ns_b" ping -n -c 1 -W 1 -I "10.81.$selected_octet.1" "10.81.$selected_octet.0" >/dev/null 2>&1; then
    echo "FAIL: paused GRE still delivers peer traffic" >&2; exit 1
  fi
  for sibling_mode in native fou gue; do
    select_mode "$sibling_mode"
    [[ "$link_id" == "$selected_id" ]] || traffic
  done
  select_mode "$selected_mode"
  run_side a resume
  run_side a restart
  set_fixture_link_down "$selected_dev" "$link_id"
  run_side a active-down-status
  run_side a restart
  [[ "$(ip netns exec "$ns_a" cat "/sys/class/net/$selected_dev/ifindex")" == "$before_index" ]]
  traffic
  echo "GRE_${mode}_LOCAL_ACTIVATION=PASS"
  if [[ "$mode" == fou ]]; then
    run_side a pause
    run_side a paused-remove-commit-fail
    run_side a paused-status
    if ip netns exec "$ns_b" ping -n -c 1 -W 1 -I "10.81.$selected_octet.1" "10.81.$selected_octet.0" >/dev/null 2>&1; then
      echo 'FAIL: reconstructed paused GRE delivered peer traffic' >&2; exit 1
    fi
    for sibling_mode in native gue; do select_mode "$sibling_mode"; traffic; done
    select_mode fou
    run_side a resume
    traffic
  fi
done

# Use the existing three live kernel GRE Native/FOU/GUE Links and their
# independent same-peer private IP traffic as end-to-end acceptance for
# the opt-in bounded concurrent read-only health CLI. This runs in the
# approved disposable namespace guest, not on an Agent/production host.
select_mode native
run_side a parallel-health
run_side b parallel-health
echo 'GRE_THREE_LINK_PARALLEL_DIAGNOSE_REAL_KERNEL=PASS'

# Extend the SAME disposable two-namespace topology with IPIP acceptance.
# This is a release-level cross-backend proof, not a parallel host networking
# harness. Linux IPIP endpoint-pair lookup forbids simultaneous IPIP modes
# with the same underlay pair, so IPIP modes run sequentially. The full GRE
# trio remains live and must survive every IPIP operation.
echo "REQUIRE_ALL_IPIP_MODES=native,fou,gue (unsupported capability is a failure, not a pass)"

run_ipip_side() {
  local side="$1" action="$2"
  local ns local_ul peer_ul local_link peer_link state_root
  if [[ "$side" == a ]]; then
    ns="$ns_a"
    local_ul=192.0.2.10; peer_ul=192.0.2.11
    local_link="10.82.$ipip_octet.0/31"; peer_link="10.82.$ipip_octet.1/31"
    state_root="$workdir/a"
  else
    ns="$ns_b"
    local_ul=192.0.2.11; peer_ul=192.0.2.10
    local_link="10.82.$ipip_octet.1/31"; peer_link="10.82.$ipip_octet.0/31"
    state_root="$workdir/b"
  fi
  ip netns exec "$ns" env \
    STL_IPIP_NETNS_E2E=1 \
    STL_IPIP_E2E_ACTION="$action" \
    STL_IPIP_E2E_STATE_ROOT="$state_root" \
    STL_IPIP_E2E_ID="$ipip_id" \
    STL_IPIP_E2E_ENCAP="$ipip_mode" \
    STL_IPIP_E2E_UL_LOCAL="$local_ul" \
    STL_IPIP_E2E_UL_PEER="$peer_ul" \
    STL_IPIP_E2E_LINK_LOCAL="$local_link" \
    STL_IPIP_E2E_LINK_PEER="$peer_link" \
    "$workdir/gre-e2e.test" -test.run '^TestIPIPNetnsE2E$' -test.v
}

select_ipip_mode() {
  ipip_mode="$1"
  case "$ipip_mode" in
    native) ipip_id=lnk_44444444444444444444444444444444; ipip_octet=50 ;;
    fou)    ipip_id=lnk_55555555555555555555555555555555; ipip_octet=60 ;;
    gue)    ipip_id=lnk_66666666666666666666666666666666; ipip_octet=70 ;;
    *) echo "invalid IPIP test mode" >&2; exit 2 ;;
  esac
}

ipip_traffic() {
  ip netns exec "$ns_a" ping -n -i 0.2 -c 2 -W 2 -I "10.82.$ipip_octet.0" "10.82.$ipip_octet.1" >/dev/null
  ip netns exec "$ns_b" ping -n -i 0.2 -c 2 -W 2 -I "10.82.$ipip_octet.1" "10.82.$ipip_octet.0" >/dev/null
  printf 'IPIP_%s_BIDIRECTIONAL=PASS\n' "$ipip_mode"
}

# Snapshot only exact STL-owned INPUT rules. Do not compare or mutate
# unrelated administrator rules. The comment format is defined by
# internal/linux/firewall.go: stl:<lnk_32hex>:<sha256_first_8_bytes>.
stl_owned_input_rules() {
  local ns="$1" listing line
  local marker='(^|[[:space:]])--comment[[:space:]]"?stl:lnk_[0-9a-f]{32}:[0-9a-f]{16}"?([[:space:]]|$)'
  listing="$(ip netns exec "$ns" iptables -w 5 -S INPUT)" || return 1
  while IFS= read -r line; do
    if [[ $line =~ $marker ]]; then
      printf '%s\n' "$line"
    fi
  done <<< "$listing" | LC_ALL=C sort
}

gre_owned_ids=(
  lnk_11111111111111111111111111111111
  lnk_22222222222222222222222222222222
  lnk_33333333333333333333333333333333
)

gre_only_input_rules() {
  local line id
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    for id in "${gre_owned_ids[@]}"; do
      if [[ $line == *"stl:${id}:"* ]]; then
        printf '%s\n' "$line"
        break
      fi
    done
  done <<< "$1" | LC_ALL=C sort
}

require_gre_firewall_baseline() {
  local ns="$1" owned id matches
  owned="$(stl_owned_input_rules "$ns")" || return 1
  [[ $(printf '%s\n' "$owned" | wc -l) -eq 3 ]] || {
    echo "FAIL: expected exactly three STL-owned GRE INPUT rules in $ns" >&2
    return 1
  }
  for id in "${gre_owned_ids[@]}"; do
    matches="$(grep -Fc -- "stl:${id}:" <<< "$owned" || true)"
    [[ $matches -eq 1 ]] || {
      echo "FAIL: GRE Link $id does not own exactly one INPUT rule in $ns" >&2
      return 1
    }
  done
  printf '%s\n' "$owned"
}

assert_gre_firewall_unchanged() {
  local ns all gre expected
  for ns in "$ns_a" "$ns_b"; do
    all="$(stl_owned_input_rules "$ns")" || return 1
    gre="$(gre_only_input_rules "$all")"
    if [[ $ns == "$ns_a" ]]; then
      expected="$gre_firewall_a"
    else
      expected="$gre_firewall_b"
    fi
    [[ $gre == "$expected" ]] || {
      echo "FAIL: IPIP operation changed a GRE-owned INPUT firewall rule in $ns" >&2
      return 1
    }
  done
}

assert_stl_firewall_rule_count() {
  local ns="$1" id="$2" expected="$3" all count
  all="$(stl_owned_input_rules "$ns")" || return 1
  count="$(grep -Fc -- "stl:${id}:" <<< "$all" || true)"
  [[ $count -eq $expected ]] || {
    echo "FAIL: expected $expected STL-owned INPUT rules for $id in $ns; found $count" >&2
    return 1
  }
}

# The baseline is established AFTER all three GRE modes have been created.
# It must contain exactly one real owned rule for each Link, on both sides.
gre_firewall_a="$(require_gre_firewall_baseline "$ns_a")" || exit 1
gre_firewall_b="$(require_gre_firewall_baseline "$ns_b")" || exit 1
gre_fou_a="$(ip netns exec "$ns_a" ip -json fou show)"
gre_fou_b="$(ip netns exec "$ns_b" ip -json fou show)"
gre_fou_a_semantic="$(ip netns exec "$ns_a" ip fou show | LC_ALL=C sort)"
gre_fou_b_semantic="$(ip netns exec "$ns_b" ip fou show | LC_ALL=C sort)"

# Optional release-level real cross-backend acceptance in the SAME source,
# namespace pair and state roots as GRE Native + FOU + GUE. This is an
# explicit opt-in, not a silent skipped part of the GRE/IPIP-only E2E.
if [[ -v STL_E2E_CROSS_WG && "$STL_E2E_CROSS_WG" == approved ]]; then
  command -v wg >/dev/null || { echo 'MISSING CROSS_WG PREREQUISITE=wg' >&2; exit 2; }
  wg_id=lnk_88888888888888888888888888888888
  run_cross_wg_side() {
    local side="$1" action="$2" ns root
    if [[ "$side" == a ]]; then
      ns="$ns_a"; root="$workdir/a"
    else
      ns="$ns_b"; root="$workdir/b"
    fi
    ip netns exec "$ns" env \
      STL_WG_NETNS_E2E=1 \
      STL_WG_CROSS_E2E=1 \
      STL_WG_E2E_ACTION="$action" \
      STL_WG_E2E_STATE_ROOT="$root" \
      "$workdir/gre-e2e.test" -test.run '^TestWireGuardNetnsE2E$' -test.v
  }
  run_cross_wg_side a create
  run_cross_wg_side b import
  run_cross_wg_side a resume
  run_cross_wg_side a cross-list
  run_cross_wg_side b cross-list
  assert_stl_firewall_rule_count "$ns_a" "$wg_id" 1
  assert_stl_firewall_rule_count "$ns_b" "$wg_id" 1
  ip netns exec "$ns_a" ping -n -c 3 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
  ip netns exec "$ns_b" ping -n -c 3 -W 3 -I 10.83.10.1 10.83.10.0 >/dev/null
  echo 'CROSS_WG_BIDIRECTIONAL_ENCRYPTED=PASS'

  # Qualify administrative transitions on the existing exact fixture,
  # including key-bound legacy sender retry and isolated sibling traffic.
  wg_dev="stlwg${wg_id:4:10}"
  wg_index="$(ip netns exec "$ns_a" cat "/sys/class/net/$wg_dev/ifindex")"
  run_cross_wg_side a pause
  run_cross_wg_side a pause-again
  run_cross_wg_side a paused-status
  run_cross_wg_side a paused-handoff-retry
  if ip netns exec "$ns_b" ping -n -c 1 -W 1 -I 10.83.10.1 10.83.10.0 >/dev/null 2>&1; then
    echo 'FAIL: paused WireGuard passed peer traffic' >&2; exit 1
  fi
  for gre_mode in native fou gue; do select_mode "$gre_mode"; traffic; done
  run_cross_wg_side a activate-resume
  run_cross_wg_side a restart
  [[ "$(ip netns exec "$ns_a" cat "/sys/class/net/$wg_dev/ifindex")" == "$wg_index" ]]
  set_fixture_link_down "$wg_dev" "$wg_id"
  run_cross_wg_side a active-down-status
  run_cross_wg_side a activate-resume
  run_cross_wg_side a set-mtu
  run_cross_wg_side a queue-tuning
  run_cross_wg_side a pause
  run_cross_wg_side a queue-tuning
  run_cross_wg_side a paused-remove-commit-fail
  run_cross_wg_side a paused-status
  if ip netns exec "$ns_b" ping -n -c 1 -W 1 -I 10.83.10.1 10.83.10.0 >/dev/null 2>&1; then
    echo 'FAIL: compensated paused WireGuard passed peer traffic' >&2; exit 1
  fi
  for gre_mode in native fou gue; do select_mode "$gre_mode"; traffic; done
  # A paused Link may be absent after reboot. Qualify the creation path's
  # late activation acknowledgement failures without discarding saved
  # intent, firewall reservations, protected credentials or sibling Links.
  [[ "$(ip -n "$ns_a" -d link show dev "$wg_dev")" == *"alias stl:$wg_id"* ]]
  ip -n "$ns_a" link delete dev "$wg_dev"
  for ack in before after; do
    run_cross_wg_side a "paused-absent-resume-ack-$ack"
    if ip netns exec "$ns_b" ping -n -c 1 -W 1 -I 10.83.10.1 10.83.10.0 >/dev/null 2>&1; then
      echo 'FAIL: failed absent Resume passed peer traffic' >&2; exit 1
    fi
    assert_stl_firewall_rule_count "$ns_a" "$wg_id" 1
    for gre_mode in native fou gue; do select_mode "$gre_mode"; traffic; done
  done
  run_cross_wg_side a activate-resume
  ip netns exec "$ns_a" ping -n -c 3 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
  [[ "$(ip -n "$ns_a" -d link show dev "$wg_dev")" == *"alias stl:$wg_id"* ]]
  ip -n "$ns_a" link delete dev "$wg_dev"
  run_cross_wg_side a active-absent-status
  # Saved MTU edit may reconstruct a genuinely vacant original. The
  # writer must be bound to the newly verified interface, not its old index.
  run_cross_wg_side a set-mtu
  ip -n "$ns_a" -j link show dev "$wg_dev" | python3 -c 'import json,sys; x=json.load(sys.stdin); assert len(x)==1 and x[0]["mtu"]==1300 and x[0]["ifindex"]>0'
  echo NATIVE_ABSENT_MTU_RECONSTRUCTION_REAL_CLI=PASS
  ip netns exec "$ns_a" ping -n -c 3 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
  ip netns exec "$ns_b" ping -n -c 3 -W 3 -I 10.83.10.1 10.83.10.0 >/dev/null
  assert_stl_firewall_rule_count "$ns_a" "$wg_id" 1
  assert_stl_firewall_rule_count "$ns_b" "$wg_id" 1
  echo 'WG_NATIVE_LOCAL_ACTIVATION=PASS'
  run_cross_wg_side a status
  run_cross_wg_side b status
  run_cross_wg_side a diagnose
  run_cross_wg_side b diagnose
  assert_gre_firewall_unchanged
  [[ "$(ip netns exec "$ns_a" ip -json fou show)" == "$gre_fou_a" &&
     "$(ip netns exec "$ns_b" ip -json fou show)" == "$gre_fou_b" ]] || {
    echo 'FAIL: WireGuard changed a GRE FOU/GUE receive mapping' >&2; exit 1;
  }
  for gre_mode in native fou gue; do
    select_mode "$gre_mode"; traffic
  done
  echo 'GRE_NATIVE_FOU_GUE_WG_SAME_PEER_CONCURRENT=PASS'

  # Native IKEv2/XFRM is added to the EXACT A/B namespaces and per-side
  # desired-state roots already shared by three GRE Links and WireGuard.
  # No parallel standalone IPsec database or different underlay peers can
  # qualify as this five-Link release acceptance. Cross-peer VICI daemons
  # live only in the disconnected container and are pinned by their PIDs.
  if [[ ${STL_E2E_CROSS_IPSEC:-} == approved ]]; then
    [[ -x /usr/sbin/charon-systemd ]] || {
      echo 'MISSING_CROSS_IPSEC_TOOL=charon-systemd' >&2; exit 2;
    }
    command -v swanctl >/dev/null || {
      echo 'MISSING_CROSS_IPSEC_TOOL=swanctl' >&2; exit 2;
    }
    [[ ! -e /run/stl-ipsec-proof ]] || {
      echo 'REFUSED: IPsec fixture root exists before this disposable run' >&2; exit 2;
    }
    mkdir -m 0700 /run/stl-ipsec-proof
    ipsec_work_owned=1
    for side in a b; do
      cat > "/run/stl-ipsec-proof/$side.conf" <<CONFIG
charon {
 install_routes = no
 install_virtual_ip = no
}
charon-systemd {
 install_routes = no
 install_virtual_ip = no
 journal {
  default = 1
  cfg = 1
 }
 plugins {
  vici {
   socket = unix:///run/stl-ipsec-proof/$side.vici
  }
 }
}
CONFIG
    done
    start_cross_ipsec_peer() {
      local side="$1" ns pid count
      if [[ $side == a ]]; then ns="$ns_a"; else ns="$ns_b"; fi
      ip netns exec "$ns" env STRONGSWAN_CONF="/run/stl-ipsec-proof/$side.conf" \
        /usr/sbin/charon-systemd >"/run/stl-ipsec-proof/$side.log" 2>&1 &
      pid=$!
      if [[ $side == a ]]; then ipsec_pid_a="$pid"; else ipsec_pid_b="$pid"; fi
      printf '%s\n' "$pid" >"/run/stl-ipsec-proof/$side.pid"
      for count in $(seq 1 100); do
        if [[ -S /run/stl-ipsec-proof/$side.vici ]] && kill -0 "$pid" 2>/dev/null; then
          break
        fi
        sleep .1
      done
      [[ -S /run/stl-ipsec-proof/$side.vici ]] && kill -0 "$pid" 2>/dev/null || {
        echo 'FAIL: isolated IPsec peer did not expose its private VICI endpoint' >&2; exit 1;
      }
      # VICI readiness alone does not mean the peer can receive IKEv2.
      # The minimal Docker cap set must retain NET_BIND_SERVICE so charon
      # can open 500/4500; without it, Connect waits 20s and times out.
      local listeners
      listeners="$(ip netns exec "$ns" ss -lun)" || {
        echo 'FAIL: cannot inspect private IKE socket listeners' >&2; exit 1;
      }
      [[ "$listeners" == *"0.0.0.0:500"* && "$listeners" == *"0.0.0.0:4500"* ]] || {
        echo "FAIL: IPsec peer $side has VICI but no bound UDP 500/4500 listeners" >&2
        exit 1
      }
    }
    start_cross_ipsec_peer a
    start_cross_ipsec_peer b
    echo 'CROSS_FIVE_BACKEND_SEPARATE_OWNED_VICI_DAEMONS=PASS'
    cross_ipsec_expected=five-esp
    run_cross_ipsec_side() {
      local side="$1" action="$2" suffix="${3:-c}" ns root encap
      case "$suffix" in
        c) encap=esp ;;
        d) encap=nat-t ;;
        *) echo 'REFUSED: unknown fixed cross-backend IPsec Link' >&2; exit 2 ;;
      esac
      if [[ $side == a ]]; then ns="$ns_a"; root="$workdir/a";
      else ns="$ns_b"; root="$workdir/b"; fi
      ip netns exec "$ns" env \
        STL_E2E_DISPOSABLE_HOST=approved STL_IPSEC_ISOLATED=approved \
        STL_IPSEC_CLI_FIXTURE=approved STL_IPSEC_CROSS_E2E=approved \
        STL_IPSEC_CLI_OP="$action" STL_IPSEC_CLI_SIDE="$side" \
        STL_IPSEC_CLI_LINK="$suffix" STL_IPSEC_CLI_ENCAP="$encap" \
        STL_IPSEC_CROSS_EXPECT="$cross_ipsec_expected" \
        STL_IPSEC_CROSS_STATE_ROOT="$root" \
        "$workdir/gre-e2e.test" -test.run '^TestIPsecCanonicalCLIRealIsolatedE2E$' -test.v
    }
    cross_ipsec_traffic() {
      ip netns exec "$ns_a" ping -n -q -c 3 -W 2 -I 10.84.10.0 10.84.10.1 >/dev/null
      ip netns exec "$ns_b" ping -n -q -c 3 -W 2 -I 10.84.10.1 10.84.10.0 >/dev/null
    }
    cross_natt_traffic() {
      ip netns exec "$ns_a" ping -n -q -c 3 -W 2 -I 10.84.20.0 10.84.20.1 >/dev/null
      ip netns exec "$ns_b" ping -n -q -c 3 -W 2 -I 10.84.20.1 10.84.20.0 >/dev/null
    }
    run_cross_ipsec_side a create
    run_cross_ipsec_side b import
    if ip netns exec "$ns_a" ping -n -q -c 1 -W 1 -I 10.84.10.0 10.84.10.1 >/dev/null 2>&1; then
      echo 'FAIL: IPsec inner packets passed without negotiated protection' >&2; exit 1;
    fi
    run_cross_ipsec_side a connect
    cross_ipsec_traffic
    for side in a b; do
      if [[ $side == a ]]; then ns="$ns_a"; else ns="$ns_b"; fi
      [[ "$(ip -n "$ns" xfrm state | grep -c 'proto esp' || true)" == 2 ]] || {
        echo 'FAIL: IPsec negotiated ESP SAs not independently observed' >&2; exit 1;
      }
      run_cross_ipsec_side "$side" status
      run_cross_ipsec_side "$side" cross-list
      run_cross_ipsec_side "$side" ensure
    done
    run_cross_ipsec_side a diagnose
    assert_gre_firewall_unchanged
    for gre_mode in native fou gue; do select_mode "$gre_mode"; traffic; done
    ip netns exec "$ns_a" ping -n -c 2 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
    echo 'FIVE_SAME_PEER_GRE_NATIVE_FOU_GUE_WG_IPSEC=PASS'
    if [[ ${STL_E2E_CROSS_NATT:-} == approved ]]; then
      # A second distinct IKEv2 Link uses NAT-T while ESP and all four
      # GRE/WG Links remain live on the very same A/B and persisted roots.
      # Each connection has its own protected PSK and nonoverlapping /31.
      run_cross_ipsec_side a create d
      run_cross_ipsec_side b import d
      run_cross_ipsec_side a saved-mtu-lifecycle d
      cross_ipsec_traffic
      if ip netns exec "$ns_a" ping -n -q -c 1 -W 1 -I 10.84.20.0 10.84.20.1 >/dev/null 2>&1; then
        echo 'FAIL: NAT-T inner packets passed before IKEv2 negotiation' >&2; exit 1;
      fi
      run_cross_ipsec_side a connect d
      cross_natt_traffic
      cross_ipsec_traffic
      cross_ipsec_expected=six
      for side in a b; do
        if [[ $side == a ]]; then ns="$ns_a"; else ns="$ns_b"; fi
        [[ "$(ip -n "$ns" xfrm state | grep -c 'proto esp' || true)" -eq 4 ]] || {
          echo 'FAIL: two independent IPsec Links did not yield four owned-direction SAs' >&2; exit 1;
        }
        [[ "$(ip -n "$ns" xfrm state | grep -c 'encap type espinudp' || true)" -eq 2 ]] || {
          echo 'FAIL: actual NAT-T ESP-in-UDP encapsulation is absent or not isolated' >&2; exit 1;
        }
        run_cross_ipsec_side "$side" status d
        run_cross_ipsec_side "$side" cross-list d
        run_cross_ipsec_side "$side" ensure d
      done
      run_cross_ipsec_side a diagnose d
      cross_ipsec_udp() {
        local sender="$1" receiver="$2" src="$3" dst="$4" expected="$5" recv_pid result
        result="$workdir/ipsec-udp-result"
        : > "$result"
        ip netns exec "$receiver" python3 -c '
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((sys.argv[1], 54231))
    sock.settimeout(3)
    print("READY", flush=True)
    try:
        if sock.recv(32) != b"stl-ipsec-fixture":
            raise RuntimeError("unexpected synthetic payload")
        print("DELIVERED", flush=True)
    except TimeoutError:
        print("ABSENT", flush=True)
' "$dst" > "$result" &
        recv_pid=$!
        for _ in $(seq 1 50); do
          grep -qx READY "$result" && break
          sleep .03
        done
        if ! grep -qx READY "$result"; then
          wait "$recv_pid" || true
          echo 'FAIL: one-way private UDP receiver did not bind' >&2
          return 1
        fi
        ip netns exec "$sender" python3 -c '
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((sys.argv[1], 0))
    try:
        sock.sendto(b"stl-ipsec-fixture", (sys.argv[2], 54231))
    except OSError:
        if sys.argv[3] != "ABSENT":
            raise
' "$src" "$dst" "$expected"
        wait "$recv_pid"
        grep -qx "$expected" "$result"
      }
      # Exercise both real XFRM transports with the other five Links live.
      # A fresh CLI invocation checks durable intent and exact ifindex/MTU.
      for ipsec_suffix in c d; do
        if [[ "$ipsec_suffix" == c ]]; then
          local_ip=10.84.10.0; peer_ip=10.84.10.1
          sibling_traffic=cross_natt_traffic; target_traffic=cross_ipsec_traffic
        else
          local_ip=10.84.20.0; peer_ip=10.84.20.1
          sibling_traffic=cross_ipsec_traffic; target_traffic=cross_natt_traffic
        fi
        cross_ipsec_udp "$ns_a" "$ns_b" "$local_ip" "$peer_ip" DELIVERED
        cross_ipsec_udp "$ns_b" "$ns_a" "$peer_ip" "$local_ip" DELIVERED
        run_cross_ipsec_side a saved-activation-pause-fault "$ipsec_suffix"
        run_cross_ipsec_side a saved-activation-pause-commit-fault "$ipsec_suffix"
        "$target_traffic"
        run_cross_ipsec_side a saved-activation-pause "$ipsec_suffix"
        run_cross_ipsec_side a saved-activation-pause "$ipsec_suffix"
        run_cross_ipsec_side a saved-activation-paused-status "$ipsec_suffix"
        run_cross_ipsec_side a saved-activation-paused-denials "$ipsec_suffix"
        if ip netns exec "$ns_a" ping -n -q -c 1 -W 1 -I "$local_ip" "$peer_ip" >/dev/null 2>&1 ||
           ip netns exec "$ns_b" ping -n -q -c 1 -W 1 -I "$peer_ip" "$local_ip" >/dev/null 2>&1; then
          echo 'FAIL: paused IPsec still delivered private bidirectional traffic' >&2; exit 1
        fi
        cross_ipsec_udp "$ns_a" "$ns_b" "$local_ip" "$peer_ip" ABSENT
        cross_ipsec_udp "$ns_b" "$ns_a" "$peer_ip" "$local_ip" ABSENT
        "$sibling_traffic"
        for gre_mode in native fou gue; do select_mode "$gre_mode"; traffic; done
        ip netns exec "$ns_a" ping -n -c 2 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
        run_cross_ipsec_side a saved-activation-resume-fault "$ipsec_suffix"
        run_cross_ipsec_side a saved-activation-resume-commit-fault "$ipsec_suffix"
        run_cross_ipsec_side a saved-activation-paused-status "$ipsec_suffix"
        run_cross_ipsec_side a saved-activation-resume "$ipsec_suffix"
        run_cross_ipsec_side a saved-activation-resume "$ipsec_suffix"
        "$target_traffic"
        run_cross_ipsec_side a saved-activation-restart "$ipsec_suffix"
        "$target_traffic"
        "$sibling_traffic"
        assert_gre_firewall_unchanged
        echo "REAL_IPSEC_LOCAL_ACTIVATION_AND_SIBLINGS=PASS link=$ipsec_suffix"
      done
      for gre_mode in native fou gue; do select_mode "$gre_mode"; traffic; done
      ip netns exec "$ns_a" ping -n -c 2 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
      assert_gre_firewall_unchanged
      echo 'SIX_SAME_PEER_GRE_NATIVE_FOU_GUE_WG_ESP_NATT=PASS'
    fi
  fi

  # All four original GRE/WG Links stay live; when opted in, so do the
  # real IPsec ESP and NAT-T Links through scoped GRE/FOU repair and removal.
  # Verify the three survivors both by identity and actual packets.
  select_mode fou
  run_side a remove
  run_side b remove
  for ns in "$ns_a" "$ns_b"; do
    assert_stl_firewall_rule_count "$ns" "$link_id" 0
  done
  for selected_mode in native gue; do
    select_mode "$selected_mode"; traffic
  done
  ip netns exec "$ns_a" ping -n -c 2 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
  ip netns exec "$ns_b" ping -n -c 2 -W 3 -I 10.83.10.1 10.83.10.0 >/dev/null
  run_cross_wg_side a status
  run_cross_wg_side b status
  echo 'FOU_REMOVE_PRESERVES_GRE_AND_WG_TRAFFIC=PASS'
  select_mode fou
  run_side a ensure
  run_side b ensure
  run_side a reensure
  run_side b reensure
  traffic
  for ns in "$ns_a" "$ns_b"; do
    assert_stl_firewall_rule_count "$ns" "$link_id" 1
  done
  assert_gre_firewall_unchanged
  echo 'FOU_REAPPLY_WITH_WG_ACTIVE=PASS'

  # Reconcile a deliberately lost *owned* GRE/FOU kernel interface on A,
  # leaving its verified mapping and durable desired state intact.
  select_mode fou
  observed_alias="$(ip -n "$ns_a" -d link show stl222222222222)"
  [[ "$observed_alias" == *"alias stl:$link_id"* ]] || {
    echo 'REFUSED: FOU test target is not currently STL-owned' >&2; exit 2;
  }
  ip -n "$ns_a" link delete stl222222222222
  run_side a active-absent-status
  run_side a repair
  run_side a reensure
  run_side a status
  run_side b status
  traffic
  for selected_mode in native gue; do
    select_mode "$selected_mode"; traffic
  done
  ip netns exec "$ns_a" ping -n -c 2 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
  ip netns exec "$ns_b" ping -n -c 2 -W 3 -I 10.83.10.1 10.83.10.0 >/dev/null
  assert_gre_firewall_unchanged
  if [[ ${STL_E2E_CROSS_IPSEC:-} == approved ]]; then
    cross_ipsec_traffic
    run_cross_ipsec_side a status
    echo 'FOU_RECOVERY_PRESERVES_REAL_IPSEC_TRAFFIC=PASS'
    if [[ ${STL_E2E_CROSS_NATT:-} == approved ]]; then
      cross_natt_traffic
      run_cross_ipsec_side a status d
      echo 'FOU_RECOVERY_PRESERVES_ESP_AND_NATT=PASS'
    fi
  fi
  echo 'FOU_LINK_LOSS_RECOVERY_PRESERVES_GRE_AND_WG=PASS'

  # Two independent requests compete for the SAME owned FOU receive port.
  # Both are made through actual concurrent canonical CLI/Engine processes;
  # exactly one is allowed to commit and the other must type-reject conflict.
  # Distinct GRE keys, Link IDs, and /31 addresses isolate receive claims,
  # backend identities, interface/address and firewall claims. ONLY the
  # UDP listen port is shared, so the port conflict is the decisive resource.
  # Kernel receive-mapping enumeration order is not stable after deletion
  # and recreation. Compare complete sorted line records captured immediately
  # before and after the contested claims, never unsorted JSON-array bytes.
  race_fou_before="$(ip netns exec "$ns_a" ip fou show | LC_ALL=C sort)"
  race_log_a="$workdir/race-a.log"; race_log_b="$workdir/race-b.log"
  ( mode=fou; link_id=lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; octet=70;
    port=33373; key=33374; run_side a race ) >"$race_log_a" 2>&1 &
  race_pid_a=$!
  ( mode=fou; link_id=lnk_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; octet=80;
    port=33373; key=33375; run_side a race ) >"$race_log_b" 2>&1 &
  race_pid_b=$!
  wait "$race_pid_a" || { cat "$race_log_a" >&2; cat "$race_log_b" >&2; exit 1; }
  wait "$race_pid_b" || { cat "$race_log_a" >&2; cat "$race_log_b" >&2; exit 1; }
  cat "$race_log_a" "$race_log_b"
  accepted="$(grep -Fhc GRE_RESOURCE_RACE_ACCEPTED "$race_log_a" "$race_log_b" | awk '{s+=$1} END {print s+0}')"
  rejected="$(grep -Fhc GRE_RESOURCE_RACE_REJECTED "$race_log_a" "$race_log_b" | awk '{s+=$1} END {print s+0}')"
  [[ "$accepted" == 1 && "$rejected" == 1 ]] || {
    echo 'FAIL: simultaneous FOU receive claims were not uniquely serialized' >&2; exit 1;
  }
  if grep -Fq GRE_RESOURCE_RACE_ACCEPTED "$race_log_a"; then
    mode=fou; link_id=lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; octet=70; port=33373; key=33374
  else
    mode=fou; link_id=lnk_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; octet=80; port=33373; key=33375
  fi
  run_side a remove
  assert_stl_firewall_rule_count "$ns_a" "$link_id" 0
  race_fou_after="$(ip netns exec "$ns_a" ip fou show | LC_ALL=C sort)"
  [[ "$race_fou_after" == "$race_fou_before" ]] || {
    echo 'FAIL: concurrent claim cleanup leaked/changed a receive mapping' >&2
    printf 'BEFORE_FOU=%s\nAFTER_FOU=%s\n' "$race_fou_before" "$race_fou_after" >&2
    exit 1
  }
  assert_gre_firewall_unchanged
  echo 'CONCURRENT_GRE_FOU_PORT_CLAIM_ONE_OWNER=PASS'

  # A foreign GRE interface under the next exact deterministic name must
  # NEVER be adopted or deleted on rejected Ensure. The fixture owns only
  # this synthetic foreign object, and explicitly removes it afterwards.
  foreign_id=lnk_ffffffffffffffffffffffffffffffff
  foreign_if=stlffffffffffff
  ip -n "$ns_a" link add "$foreign_if" type gre local 192.0.2.10 remote 192.0.2.11 key 42042
  ip -n "$ns_a" link set dev "$foreign_if" alias foreign-fixture
  foreign_before="$(ip -n "$ns_a" -details link show dev "$foreign_if")"
  ( mode=native; link_id="$foreign_id"; octet=90; port=0; key=42042;
    run_side a conflict )
  [[ "$(ip -n "$ns_a" -details link show dev "$foreign_if")" == "$foreign_before" ]] || {
    echo 'FAIL: foreign interface was adopted or changed' >&2; exit 1;
  }
  ip -n "$ns_a" link delete "$foreign_if"
  for selected_mode in native fou gue; do
    select_mode "$selected_mode"; traffic
  done
  ip netns exec "$ns_a" ping -n -c 2 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
  ip netns exec "$ns_b" ping -n -c 2 -W 3 -I 10.83.10.1 10.83.10.0 >/dev/null
  assert_gre_firewall_unchanged
  echo 'FOREIGN_GRE_ADOPTION_REJECTED_WITH_SIBLINGS_LIVE=PASS'
  if [[ ${STL_E2E_CROSS_IPSEC:-} == approved ]]; then
    cross_ipsec_traffic
    if [[ ${STL_E2E_CROSS_NATT:-} == approved ]]; then cross_natt_traffic; fi
    if [[ ${STL_E2E_CROSS_NATT:-} == approved ]]; then
      run_cross_ipsec_side a saved-activation-pause c
      cross_natt_traffic
    fi
    run_cross_ipsec_side a remove
    run_cross_ipsec_side b remove
    if [[ ${STL_E2E_CROSS_NATT:-} == approved ]]; then
      # Retiring ESP must preserve independently owned NAT-T, including its
      # protected credentials, live ESP-in-UDP SAs and all non-IPsec siblings.
      cross_ipsec_expected=five-natt
      for side in a b; do
        if [[ $side == a ]]; then ns="$ns_a"; else ns="$ns_b"; fi
        [[ "$(ip -n "$ns" xfrm state | grep -c 'proto esp' || true)" -eq 2 ]] || {
          echo 'FAIL: scoped ESP removal disturbed remaining NAT-T SA count' >&2; exit 1;
        }
        [[ "$(ip -n "$ns" xfrm state | grep -c 'encap type espinudp' || true)" -eq 2 ]] || {
          echo 'FAIL: scoped ESP removal disturbed remaining NAT-T encapsulation' >&2; exit 1;
        }
        run_cross_ipsec_side "$side" status d
        run_cross_ipsec_side "$side" cross-list d
      done
      cross_natt_traffic
      for gre_mode in native fou gue; do select_mode "$gre_mode"; traffic; done
      ip netns exec "$ns_a" ping -n -c 2 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
      assert_gre_firewall_unchanged
      echo 'REMOVE_ESP_PRESERVES_NATT_AND_GRE_WG=PASS'
      run_cross_ipsec_side a remove d
      run_cross_ipsec_side b remove d
    fi
    for ns in "$ns_a" "$ns_b"; do
      [[ "$(ip -n "$ns" xfrm state | grep -c 'proto esp' || true)" == 0 ]] || {
        echo 'FAIL: removed IPsec left a kernel ESP SA' >&2; exit 1;
      }
      [[ "$(ip -n "$ns" -d link show type xfrm | grep -c 'alias stl:lnk_' || true)" == 0 ]] || {
        echo 'FAIL: removed IPsec retained owned XFRM interface' >&2; exit 1;
      }
    done
    run_cross_wg_side a cross-list
    run_cross_wg_side b cross-list
    for gre_mode in native fou gue; do select_mode "$gre_mode"; traffic; done
    ip netns exec "$ns_a" ping -n -c 2 -W 3 -I 10.83.10.0 10.83.10.1 >/dev/null
    assert_gre_firewall_unchanged
    echo 'IPSEC_SCOPED_REMOVE_PRESERVES_GRE_WG_SIBLINGS=PASS'
    if [[ ${STL_E2E_CROSS_NATT:-} == approved ]]; then
      echo 'NATT_SCOPED_REMOVE_PRESERVES_GRE_WG_SIBLINGS=PASS'
    fi
  fi
  run_cross_wg_side a cross-list
  run_cross_wg_side b cross-list

  run_cross_wg_side a remove
  run_cross_wg_side b remove
  assert_stl_firewall_rule_count "$ns_a" "$wg_id" 0
  assert_stl_firewall_rule_count "$ns_b" "$wg_id" 0
  assert_gre_firewall_unchanged
  run_cross_wg_side a retire
  run_cross_wg_side b retire
  run_cross_wg_side a list
  run_cross_wg_side b list
  for ns in "$ns_a" "$ns_b"; do
    if ip netns exec "$ns" wg show interfaces | grep -F 'stlwg8888888888'; then
      echo 'FAIL: removed WireGuard interface survived cross-backend test' >&2; exit 1
    fi
  done
  for gre_mode in native fou gue; do
    select_mode "$gre_mode"; traffic
  done
  echo 'CROSS_WG_REMOVE_RETIRES_ONLY_OWN_RESOURCES=PASS'
  # The deliberate FOU remove/recreate above can reorder kernel JSON rows.
  # Preserve the stronger same-resource check against the *original*
  # canonical identities before refreshing the old IPIP runner's raw-order
  # snapshot; do not mistake enumeration order for a resource mutation.
  [[ "$(ip netns exec "$ns_a" ip fou show | LC_ALL=C sort)" == "$gre_fou_a_semantic" &&
     "$(ip netns exec "$ns_b" ip fou show | LC_ALL=C sort)" == "$gre_fou_b_semantic" ]] || {
    echo 'FAIL: original GRE FOU/GUE mapping identity changed' >&2; exit 1;
  }
  gre_fou_a="$(ip netns exec "$ns_a" ip -json fou show)"
  gre_fou_b="$(ip netns exec "$ns_b" ip -json fou show)"
else
  echo 'GRE_IPIP_CROSS_WG=SKIP (set STL_E2E_CROSS_WG=approved)'
fi

for selected_ipip_mode in native fou gue; do
  select_ipip_mode "$selected_ipip_mode"
  echo "BEGIN_IPIP_MODE=$ipip_mode"
  run_ipip_side a ensure
  run_ipip_side b ensure
  # Verify IPIP owns a distinct INPUT rule while all GRE rules stay intact.
  assert_stl_firewall_rule_count "$ns_a" "$ipip_id" 1
  assert_stl_firewall_rule_count "$ns_b" "$ipip_id" 1
  assert_gre_firewall_unchanged
  run_ipip_side a reensure
  run_ipip_side b reensure
  run_ipip_side a status
  run_ipip_side b status
  ipip_traffic
  run_ipip_side a diagnose
  run_ipip_side b diagnose
  selected_dev="sti${ipip_id:4:12}"
  before_index="$(ip netns exec "$ns_a" cat "/sys/class/net/$selected_dev/ifindex")"
  run_ipip_side a queue-tuning
  ipip_traffic
  run_ipip_side a pause
  run_ipip_side a pause-again
  run_ipip_side a queue-tuning
  run_ipip_side a paused-status
  if ip netns exec "$ns_b" ping -n -c 1 -W 1 -I "10.82.$ipip_octet.1" "10.82.$ipip_octet.0" >/dev/null 2>&1; then
    echo "FAIL: paused IPIP still delivers peer traffic" >&2; exit 1
  fi
  assert_gre_firewall_unchanged
  select_mode native
  traffic
  run_ipip_side a resume
  run_ipip_side a restart
  set_fixture_link_down "$selected_dev" "$ipip_id"
  run_ipip_side a active-down-status
  run_ipip_side a restart
  [[ "$(ip netns exec "$ns_a" cat "/sys/class/net/$selected_dev/ifindex")" == "$before_index" ]]
  ipip_traffic
  echo "IPIP_${ipip_mode}_LOCAL_ACTIVATION=PASS"
  if [[ "$ipip_mode" == gue ]]; then
    run_ipip_side a pause
    run_ipip_side a paused-remove-commit-fail
    run_ipip_side a paused-status
    if ip netns exec "$ns_b" ping -n -c 1 -W 1 -I "10.82.$ipip_octet.1" "10.82.$ipip_octet.0" >/dev/null 2>&1; then
      echo 'FAIL: reconstructed paused IPIP delivered peer traffic' >&2; exit 1
    fi
    assert_gre_firewall_unchanged
    select_mode native
    traffic
    run_ipip_side a resume
    ipip_traffic
  fi
  if [[ "$ipip_mode" == native ]]; then
    observed_alias="$(ip -n "$ns_a" -d link show dev "$selected_dev")"
    [[ "$observed_alias" == *"alias stl:$ipip_id"* ]] || {
      echo 'REFUSED: IPIP loss fixture is not STL-owned' >&2; exit 2;
    }
    ip -n "$ns_a" link delete "$selected_dev"
    run_ipip_side a active-absent-status
    run_ipip_side a ensure
    ipip_traffic
  fi

  if [[ "$ipip_mode" == native ]]; then
    # A second IPIP mode with the same peer pair must be rejected before
    # installing a UDP receive mapping or changing the existing IPIP link.
    ipip_mode=fou; ipip_id=lnk_77777777777777777777777777777777; ipip_octet=99
    run_ipip_side a conflict
    assert_gre_firewall_unchanged
    # A rejected same-underlay Link has no right to an INPUT allow rule.
    assert_stl_firewall_rule_count "$ns_a" "$ipip_id" 0
    [[ "$(ip netns exec "$ns_a" ip -json fou show)" == "$gre_fou_a" ]] || {
      echo "IPIP endpoint conflict leaked a FOU mapping" >&2; exit 1;
    }
    select_ipip_mode native
    ipip_traffic
    echo "IPIP_SAME_UNDERLAY_SECOND_MODE_REJECTED=PASS"
  fi

  run_ipip_side a remove
  run_ipip_side b remove
  # Retire only selected IPIP INPUT rule; GRE ownership remains byte-identical.
  assert_stl_firewall_rule_count "$ns_a" "$ipip_id" 0
  assert_stl_firewall_rule_count "$ns_b" "$ipip_id" 0
  assert_gre_firewall_unchanged
  run_ipip_side a list
  run_ipip_side b list
  for ns in "$ns_a" "$ns_b"; do
    if ip -n "$ns" -d link show type ipip | grep -F 'alias stl:lnk_'; then
      echo "FAIL: owned IPIP interface survived removal in $ns" >&2
      exit 1
    fi
  done
  [[ "$(ip netns exec "$ns_a" ip -json fou show)" == "$gre_fou_a" &&
     "$(ip netns exec "$ns_b" ip -json fou show)" == "$gre_fou_b" ]] || {
    echo "FAIL: IPIP cleanup changed existing GRE FOU/GUE receive mappings" >&2; exit 1;
  }
  for gre_mode in native fou gue; do
    select_mode "$gre_mode"
    traffic
  done
  echo "IPIP_MODE_CLEAN_AND_GRE_SIBLINGS_HEALTHY=$selected_ipip_mode"
done
echo "IPIP_NATIVE_FOU_GUE_AND_GRE_COEXISTENCE=PASS"

select_mode fou
run_side a remove
run_side b remove
for selected_mode in native gue; do
  select_mode "$selected_mode"
  run_side a status
  run_side b status
  traffic
done
echo "GRE_SIBLING_TRAFFIC_SURVIVES_FOU_REMOVE=PASS"

for selected_mode in native gue; do
  select_mode "$selected_mode"
  run_side a remove
  run_side b remove
done

# Confirm no Link desired state, owned interface, FOU mapping or firewall rule
# remains inside either fresh namespace. Never inspect/remove foreign resources.
for side in a b; do
  mode=native; link_id=lnk_11111111111111111111111111111111; octet=20; port=0
  run_side "$side" list
done
for ns in "$ns_a" "$ns_b"; do
  if ip -n "$ns" -d link show | grep -F 'alias stl:lnk_'; then
    echo "FAIL: owned interface survived removal in $ns" >&2
    exit 1
  fi
  mappings="$(ip netns exec "$ns" ip -json fou show)"
  if [[ "$mappings" != "[]" ]]; then
    echo "FAIL: FOU/GUE mapping survived removal in $ns: $mappings" >&2
    exit 1
  fi
  if ip netns exec "$ns" iptables -S INPUT | grep -F 'stl:'; then
    echo "FAIL: owned firewall rule survived removal in $ns" >&2
    exit 1
  fi
done

echo "GRE_NATIVE_FOU_GUE_E2E=PASS"
echo "GRE_IPIP_DISPOSABLE_CROSS_BACKEND_E2E=PASS"
