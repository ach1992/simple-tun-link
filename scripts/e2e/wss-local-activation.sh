#!/usr/bin/env bash
# Sourced only by the already fenced two-peer real-kernel WSS fixture.
# Use its original namespaces, real CLI, pinned helper and private supervisor.
[[ "${lab:-}" == /lab && "${STL_WSS_LOCAL_ACTIVATION_E2E:-}" == 1 &&
   -n "${STL_WSS_R1_TEST_GUARD:-}" ]] || { echo "isolated WSS fixture required" >&2; exit 2; }
id=lnk_0123456789abcdef0123456789abcdef
sibling=lnk_9876543210abcdef0123456789abcdef
iface=stlwg0123456789
jq --arg id "$sibling" '.link_id=$id | .addresses={"local":"10.76.0.1/30","peer":"10.76.0.2/30"} | .listen_port=51831 | .peer_port=51832 | .tcp_port=59453 | .remote_forward_udp_port=53011' \
  "$lab/alpha/create.json" > "$lab/alpha/sibling-create.json"
invoke_json() {
  local raw
  if ! raw=$(invoke "$@"); then
    printf '%s\n' "$raw" >&2
    return 1
  fi
  printf '%s\n' "$raw" >&2
  printf '%s\n' "$raw" | grep '^{'
}
invoke alpha link create-wss --stdin --output /var/lib/stl-r1-state/handoff/sibling.json < "$lab/alpha/sibling-create.json"
invoke beta link preview-wss --stdin --json < "$lab/alpha-state/handoff/sibling.json" > "$lab/beta/sibling-preview.json"
confirm=$(grep '^{' "$lab/beta/sibling-preview.json" | jq -r .confirmation_sha256)
invoke beta link import-wss --stdin --confirm "$confirm" < "$lab/alpha-state/handoff/sibling.json"
sleep 5

record() {
  jq -cS --arg id "$2" '.links[]|select(.desired.id==$id)' "$lab/$1-state/state.json"
}
assert_siblings() {
  test "$(record alpha "$sibling")" = "$sibling_alpha"
  test "$(record beta "$sibling")" = "$sibling_beta"
  ip netns exec beta ping -I 10.76.0.2 -c 1 -W 3 10.76.0.1 >/dev/null
  ip netns exec alpha ping -I 10.76.0.1 -c 1 -W 3 10.76.0.2 >/dev/null
}
sibling_alpha=$(record alpha "$sibling")
sibling_beta=$(record beta "$sibling")
assert_siblings
state_for() { ip -n "$1" -j link show dev "$iface" | jq -c '.[0]|{ifindex,mtu,txqlen}'; }
unit_for() { printf '%s/%s/runtime/stl-wss-%s.service.json' "$lab" "$1" "${id#lnk_}"; }
assert_no_packets() {
  # A failed round trip cannot prove both one-way directions are quiescent.
  for pair in "alpha beta 10.75.0.2 10.75.0.1" "beta alpha 10.75.0.1 10.75.0.2"; do
    read -r receiver sender target source <<< "$pair"
    # Bind to the receiving Link's address and fail if any datagram arrives.
    # An external underlay route alone must not count as private delivery.
    ip netns exec "$receiver" python3 -c 'import socket,sys;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((sys.argv[1],39101));s.settimeout(1.8)
try:
    s.recvfrom(1024)
except TimeoutError:
    sys.exit(0)
sys.exit(1)' "$source" &
    local rpid=$!
    sleep .2
    ip netns exec "$sender" python3 -c 'import socket,sys;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((sys.argv[1],0))
try: s.sendto(b"paused-probe",(sys.argv[2],39101))
except OSError: pass' "$target" "$source"
    wait "$rpid"
  done
}
assert_link_traffic() {
  # An already-running peer may need to reestablish its WSS stream and
  # WG handshake after the selected endpoint restarts. Poll only the
  # actual data plane; do not make peer readiness an Engine prerequisite.
  local deadline=$((SECONDS + 65))
  while (( SECONDS < deadline )); do
    if ip netns exec beta ping -I 10.75.0.2 -c 1 -W 2 10.75.0.1 >/dev/null 2>&1 &&
       ip netns exec alpha ping -I 10.75.0.1 -c 1 -W 2 10.75.0.2 >/dev/null 2>&1; then
      echo WSS_BIDIRECTIONAL_TRAFFIC_RESTORED=PASS
      return 0
    fi
    sleep 1
  done
  echo "WSS peer traffic did not recover within test observation window" >&2
  ip netns exec alpha wg show "$iface" latest-handshakes
  ip netns exec beta wg show "$iface" latest-handshakes
  return 1
}

# The committed provider revision tracks saved intent, including pause and
# tuning changes. Compare ownership independently of that evolving witness,
# and explicitly require revision rotation only for committed intent changes.
revision_for() {
  record "$side" "$id" | jq -er '.provider_identity.revision | select(test("^r1:[0-9a-f]{32}$"))'
}
assert_revision() {
  local next
  next=$(revision_for)
  case "$1" in
    changed) [[ "$next" != "$last_revision" ]] ;;
    stable) [[ "$next" == "$last_revision" ]] ;;
    *) return 2 ;;
  esac || { echo "Unexpected provider revision transition: side=$side expected=$1" >&2; return 1; }
  last_revision=$next
}
for side in alpha beta; do
  record "$side" "$id" | jq -e '.provider_identity.incarnation | test("^i1:[0-9a-f]{32}$")' >/dev/null
  last_revision=$(revision_for)
  original_index=$(ip -n "$side" -j link show dev "$iface" | jq -r '.[0].ifindex')
  before_tuning=$(record "$side" "$id" | jq -cS 'del(.desired.mtu,.desired.tx_queue,.paused,.provider_identity.revision)')
  invoke_json "$side" link set-mtu "$id" 1337 --confirm "$id" --json | jq -e --argjson ix "$original_index" '.local_activation.state=="up" and .local_activation.ifindex==$ix' >/dev/null
  assert_revision changed
  invoke_json "$side" link set-tx-queue "$id" 257 --confirm "$id" --json | jq -e --argjson ix "$original_index" '.local_activation.state=="up" and .local_activation.ifindex==$ix' >/dev/null
  assert_revision changed
  invoke_json "$side" link set-tx-queue "$id" 257 --confirm "$id" --json | jq -e '.changed==false and .desired_changed==false' >/dev/null
  assert_revision stable
  invoke_json "$side" link status "$id" --json | jq -e '.tx_queue.state=="matched" and .tx_queue.effective_packets==257' >/dev/null
  assert_revision stable
  test "$(record "$side" "$id" | jq -cS 'del(.desired.mtu,.desired.tx_queue,.paused,.provider_identity.revision)')" = "$before_tuning"
  original=$(state_for "$side")
  jq -e --argjson ix "$original_index" '.ifindex==$ix and .mtu==1337 and .txqlen==257' <<<"$original" >/dev/null
  assert_link_traffic
  assert_siblings
  saved=$(record "$side" "$id" | jq -cS 'del(.paused,.provider_identity.revision)')
  unit=$(unit_for "$side")
  guard=$(python3 -c 'import hashlib,sys; print("stlwss_"+hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$id")
  assert_original() {
    test "$(state_for "$side")" = "$original"
    test "$(record "$side" "$id" | jq -cS 'del(.paused,.provider_identity.revision)')" = "$saved"
    ip netns exec "$side" nft -j list table inet "$guard" >/dev/null
    jq -e '((.wss_crash_operations//[])|length)==0' "$lab/$side-state/state.json" >/dev/null
  }
  assert_paused() {
    assert_original
    record "$side" "$id" | jq -e '.paused==true' >/dev/null
    test ! -e "$unit"
    ip -n "$side" -j link show dev "$iface" | jq -e '.[0].flags|index("UP")==null' >/dev/null
    invoke_json "$side" link status "$id" --json | jq -e '.link.desired_lifecycle=="paused" and .local_activation.state=="down"' >/dev/null
    assert_no_packets
    assert_siblings
  }
  # Inject only the selected Link's guard drift inside this disposable
  # namespace. An existing resource claim alone must not attest protection.
  ip netns exec "$side" nft delete table inet "$guard"
  invoke "$side" link pause "$id" --confirm "$id" --json
  assert_revision changed
  assert_paused
  invoke_json "$side" link set-tx-queue "$id" 0 --confirm "$id" --json | jq -e '.local_activation.state=="down"' >/dev/null
  assert_revision changed
  invoke_json "$side" link status "$id" --json | jq -e '.tx_queue.effective_packets==0 and .tx_queue.state=="matched"' >/dev/null
  invoke_json "$side" link set-tx-queue "$id" 257 --confirm "$id" --json | jq -e '.local_activation.state=="down"' >/dev/null
  assert_revision changed
  invoke_json "$side" link set-mtu "$id" 1320 --confirm "$id" --json | jq -e '.local_activation.state=="down"' >/dev/null
  assert_revision changed
  ip -n "$side" -j link show dev "$iface" | jq -e '.[0].mtu==1320 and (.[0].flags|index("UP")==null)' >/dev/null
  invoke_json "$side" link set-mtu "$id" 1337 --confirm "$id" --json | jq -e '.local_activation.state=="down"' >/dev/null
  assert_revision changed
  assert_paused
  echo "WSS_REAL_MTU_QUEUE_RETAINED_ACTIVE_PAUSED=PASS side=$side"
  ip netns exec "$side" nft delete table inet "$guard"
  invoke_json "$side" link status "$id" --json | jq -e '.local_activation.state=="unknown"' >/dev/null
  invoke_json "$side" link pause "$id" --confirm "$id" --json | jq -e '.changed==true and .desired_changed==false' >/dev/null
  assert_revision stable
  assert_paused
  invoke_json "$side" link pause "$id" --confirm "$id" --json | jq -e '.changed==false and .desired_changed==false' >/dev/null
  assert_revision stable
  echo "WSS_RETAINED_ACTIVE_AND_PAUSED_GUARD_REPAIR=PASS side=$side"
  invoke "$side" link restore --all
  assert_revision stable
  assert_paused
  if [[ "$side" == beta ]]; then
    # An unrelated connected UDP socket occupies the released local
    # forwarding port. No product mutation or foreign process termination
    # may be used to resolve this actual local collision.
    marker="$lab/$side/forward-occupied.ready"
    rm -f -- "$marker"
    before=$(record "$side" "$id")
    ip netns exec "$side" python3 -c 'import socket,sys,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("127.0.0.1",53001))
s.connect(("127.0.0.1",53002))
open(sys.argv[1],"w").close()
time.sleep(120)' "$marker" &
    occupant=$!
    for ((n=0;n<100;n++)); do
      [[ -f "$marker" ]] && break
      kill -0 "$occupant"
      sleep .1
    done
    test -f "$marker"
    if invoke "$side" link resume "$id" --confirm "$id" --json > "$lab/$side/forward-conflict.log" 2>&1; then
      echo "occupied WSS forwarding endpoint unexpectedly admitted" >&2; exit 1
    fi
    grep '^{' "$lab/$side/forward-conflict.log" | jq -e '.error.reason_code=="wss_forward_udp_occupied" and .error.evidence.host_mutation=="not_attempted"' >/dev/null
    kill -0 "$occupant"
    ip netns exec "$side" ss -H -u -a -n | grep -F '127.0.0.1:53001' >/dev/null
    test "$(record "$side" "$id")" = "$before"
    assert_paused
    kill "$occupant"
    wait "$occupant" || true
    rm -f -- "$marker"
    echo WSS_DIAL_FORWARD_CONFLICT_PRE_EFFECT_AND_SIBLINGS=PASS
  fi
  # The loaded helper effect is uncertain after dispatch; preserve journal
  # and prior paused intent until the existing original recovery command.
  if STL_WSS_R2_AMBIGUOUS_TEST=helper-error invoke "$side" link resume "$id" --confirm "$id" > "$lab/$side/activation-resume-fault.log" 2>&1; then
    echo "uncertain helper start unexpectedly committed" >&2; exit 1
  fi
  jq -e --arg id "$id" '(.links[]|select(.desired.id==$id)|.paused)==true and (.wss_crash_operations[]|select(.intent.id==$id)|.activation_ifindex)>0' "$lab/$side-state/state.json" >/dev/null
  if invoke "$side" link restore --all > "$lab/$side/activation-restore-fault.log" 2>&1; then
    echo "unresolved paused activation concealed by RestoreAll" >&2; exit 1
  fi
  assert_siblings
  ip netns exec "$side" nft delete table inet "$guard"
  invoke_json "$side" link reconcile-wss-original "$id" --confirm "$id" --json | jq -e '.journal_cleared==true and .local_activation_verified==true and .host_vacant_verified==false' >/dev/null
  assert_revision stable
  echo "WSS_INTERRUPTED_PAUSED_GUARD_RECOVERY=PASS side=$side"
  assert_paused
  invoke "$side" link resume "$id" --confirm "$id" --json
  assert_revision changed
  sleep 5
  assert_original
  assert_link_traffic
  assert_siblings
  # An interrupted Pause after helper collection must recover to the
  # original active intent without deleting WG, guard or credentials.
  if STL_WSS_R2_REMOVE_CRASH_TEST=stop invoke "$side" link pause "$id" --confirm "$id" > "$lab/$side/activation-pause-crash.log" 2>&1; then
    echo "injected stop crash unexpectedly committed" >&2; exit 1
  fi
  jq -e --arg id "$id" '(.wss_crash_operations[]|select(.intent.id==$id)|.operation)=="pause"' "$lab/$side-state/state.json" >/dev/null
  invoke_json "$side" link reconcile-wss-original "$id" --confirm "$id" --json | jq -e '.local_activation_verified==true and .journal_cleared==true' >/dev/null
  assert_revision stable
  sleep 5
  assert_original
  assert_link_traffic
  assert_siblings
  invoke "$side" link restart "$id" --confirm "$id" --json
  assert_revision stable
  sleep 5
  assert_original
  assert_link_traffic
  assert_siblings
  echo "WSS_PROVIDER_IDENTITY_AND_REVISION_TRANSITIONS=PASS side=$side"
  echo "WSS_LOCAL_ACTIVATION_ROLE_RECOVERY_AND_SIBLINGS=PASS side=$side"
done
# Paused originals remain removable, with exact owned deletion and retirement.
for side in alpha beta; do
  invoke "$side" link pause "$id" --confirm "$id"
  invoke "$side" link remove "$id" --confirm "$id"
  invoke "$side" link retire-wss "$id" --confirm "$id"
  if ip -n "$side" link show dev "$iface" >/dev/null 2>&1; then exit 1; fi
done
assert_siblings
for side in alpha beta; do
  invoke "$side" link remove "$sibling" --confirm "$sibling"
  invoke "$side" link retire-wss "$sibling" --confirm "$sibling"
  jq -e '(.links|length)==0 and ((.wss_crash_operations//[])|length)==0' "$lab/$side-state/state.json" >/dev/null
done
echo WSS_REAL_LOCAL_ACTIVATION_AND_PAUSED_REMOVAL=PASS
