# Diagnostics, quality and MTU contracts

This document defines the **measurement semantics and backend-neutral
safety rules** in `internal/diagnostics`. For user commands and JSON
syntax see [CLI.md](CLI.md); for changing a saved Link see the
[canonical Engine](ARCHITECTURE.md), not a diagnostic adapter.

## What observations can prove

- `link list`: saved **desired** Links, not live connectivity.
- `link status`: a matching, STL-owned local interface and required
  backend-specific local runtime evidence, not remote packets. Administrative
  activation, owned configuration, optional counters and peer connectivity
  remain separate. Local verification does not attest effective firewall
  policy or end-to-end delivery.
- GRE/IPIP FOU and GUE: the lifecycle verifier and diagnostics use the same
  exact receive-tuple check (mode/protocol, local/peer IPv4 and UDP ports,
  assigned local device). A missing or conflicting mapping is not verified
  even if the interface is administratively up. An unavailable inventory
  or assigned-device observation is unknown, not an empty inventory.
  An offline peer does not prevent verification of a locally assigned device.
- GRE/IPIP/L2TPv3 and passive interface statistics share the Linux counter
  decoder. A missing, null or invalid optional metric is omitted, while a
  measured zero remains zero. Neither the absence of counters nor their
  presence proves peer reachability. A contradictory interface identity
  invalidates the observation. If the supplementary statistics command
  fails, STL repeats the canonical backend runtime inspection and retains
  local evidence only for the same verified instance; counters stay unknown.
  A command-local timeout can be unavailable telemetry while the overall
  observation remains active.
  Cancellation, interruption or failed required verification cannot be
  converted into a successful observation.
- WireGuard, WSS and QUIC: public handshake/transfer observations are
  independently optional. Missing values are omitted; measured numeric
  zero stays zero. A failed supplementary read does not defeat verified
  original identity when canonical reinspection succeeds. A conflicting
  peer row or changed/unverified original still invalidates the observation.
  Managed helper/guard readiness and the selected private route remain
  separate from these metrics.
- `link diagnose <id>`: bounded probes **to the peer Link Address**
  and observed quality/MTU data, not a durable health guarantee.
- `link diagnose --all [--timeout 10m] [--parallel <positive-count>] [--json]`: one
  stable ordered inventory, independent time-local Link probes and
  explicit observed/blocked/unknown/interrupted outcomes. Default
  parallelism is `1`; an operator may select a positive simultaneous
  read-only observation/peer-ping count, bounded in execution by the
  verified number of saved Links rather than an arbitrary global quota. The per-Link and overall
  timeout contracts still apply, and the JSON schema/ordered output
  do not depend on which Link finishes first.
- Managed WireGuard-over-WSS uses the **same** read-only local
  `link status <id>`, bounded `link diagnose <id>` five-ICMP check
  and `link diagnose --all` health inventory as other backends. Before
  sending peer echo packets, STL independently verifies the **exact saved
  WSS Link identity**, original per-Link provenance, absence of unresolved
  crash/supersession, its scoped WSS helper and firewall guard, its
  private WireGuard device using the lifecycle original-ownership verifier,
  local IPv4 address and exact private peer route bound to that ifindex. A verified active WSS peer echo is a **time-local ICMP
  observation**, not a promise of continuous connectivity or proof that
  every TLS/Bearer authentication scenario was tested.
- WSS `link status` includes read-only `wss_state` with helper,
  guard, WG handshake and byte counters, but still reports
  `connectivity: not_measured` (no peer ping by Status). The separate
  `link diagnose-wss <id> [--json]` retains detailed carrier-specific
  host observations; it does not run peer ICMP.
- **WSS PMTU is not measured** by these five pings: WSS/TLS
  carrier overhead is not a fixed Native WireGuard overhead. WSS quality
  reports `mtu.mode: not_measured`, `selected_mtu: 0` and
  `verified: false`; zero here is a sentinel for **unknown**, not a
  usable 0-byte MTU or a claim of PMTU discovery. Do not report or apply
  a guessed WSS PMTU. An explicit `--mtu` request for WSS is refused
  rather than ignored.
- Durably superseded WSS originals remain **blocked** in the
  all-Link inventory with reason `wss_original_superseded`;
  `disposition: quarantined_old` and `superseded_by` remain
  protected. Crash-uncertain/original-ownership-inconclusive WSS
  Links are **not actively pinged**. An interrupted check remains
  unknown, and helper/handshake counters alone never fabricate peer
  replies. Native/other backend checks remain independent.

- Managed WireGuard-over-QUIC follows the same separation between local
  evidence and active private-peer measurement. `link status` and
  `link diagnose-quic` verify the committed generation, helper, ingress
  guard and kernel WireGuard identity. Helper restart/exit information and
  attributed current-invocation authentication events remain distinct from
  application traffic. Missing journal events remain unavailable; a running
  process never implies successful peer authentication. Status binds the private route to the same observed ifindex. When a QUIC
  interface is absent or its counters have not been read, byte counter fields
  are omitted rather than filled with zeros. Generic
  `link diagnose` and the all-Link inventory use five bounded private ICMP
  probes only after exact ownership and private-route verification.
  Unresolved QUIC operations remain quarantined and are not actively probed.
  The public mode label distinguishes `plain` and `salamander` without exposing
  the obfuscation secret. A selected mode is desired configuration, not an
  observation of peer authentication or path reachability. The unchanged
  trusted unit/invocation/boot/transport and output-bound journal rules apply
  to both modes.
  Carrier PMTU is not measured, and diagnostic `--mtu` is refused. The
  lifecycle's conservative auto MTU and pinned-helper capacity bound are
  separate configuration rules, described in [ARCHITECTURE.md](ARCHITECTURE.md).

- Managed MASQUE H2/H3: `link diagnose-masque LINK_ID [--json]` reads
  original committed local unit/material evidence and up to 64 current-boot,
  current-invocation stdout journal records. The report exposes only matching
  structured local attempt/established/ended/failure/retry events; raw journal
  messages, HTTP credentials, and arbitrary error text are not copied. The
  listener records a session only after authorized ownership and sending its
  address assignment. Termination reasons preserve the initiating error or
  external cancellation/deadline before teardown; secondary worker errors
  do not overwrite that reason. `restart_count` and `exit_status` are
  observed systemd numeric properties: JSON `null` (text `unavailable`)
  denotes an absent unit or missing/invalid property; observed zero stays
  zero. An exit-status property by itself does not prove that a process
  exited successfully. The dialer records successful CONNECT-IP admission after
  negotiation and address validation. Missing or unavailable history is not a
  session failure or proof of connectivity. A historical established event is
  not proof of a current usable session. Ordinary `link diagnose` and explicit
  `link throughput` remain separate private-path measurements. A pending
  MASQUE lifecycle operation blocks the observation.

- `link diagnose <id> --sample-inner-mtu [--json]` adds one bounded
  DF echo at the observed local IPv4 interface MTU for MASQUE, WSS,
  QUIC and Spoof, after the same carrier ownership and private-route checks.
  Interface identity, alias and MTU are rechecked before and after the
  additional probe. The optional `inner_datagram_sample` reports the requested
  IPv4 bytes (including headers) and outcome: `reply`, `too_large`,
  `timeout`, `network_error`, `unsupported` or `unavailable`. A reply must match the
  requested ICMP length. A timeout is not a size ceiling. This sample
  neither discovers outer PMTU nor proposes or applies an MTU; the
  normal five-echo statistics remain separate. It is mutually exclusive
  with `--mtu` and not used by status, the all-Link inventory, or throughput.

- `link throughput`: a separate, explicitly approved TCP or UDP
  traffic test; not a default health check or a tunnel bandwidth cap.

An ICMP reply means the particular probe reached the peer at that
moment. A completed, valid ICMP probe with no reply contributes a
**measured lost packet** to short quality statistics; that alone does
not prove the whole Link is down. The overall Link outcome can remain
**unknown** (`link_probe_no_reply`). An interrupted or malformed ping
subprocess is **not** a confirmed lost packet. Missing capability or
ownership yields `blocked` or `unknown`, never silent success.
Conditionally unadmitted IPsec reports
`ipsec_runtime_not_registered` with read-only next check
`stl doctor ipsec --json`, **without** activating a daemon. Inspect
`provisioning_readiness`: only a freshly qualified STL-exclusive
preflight may lead to `sudo stl menu` → **Create tunnel →
Advanced types → IPsec → PREPARE**, with separate Link creation consent.
Unverified or unowned service/configuration cannot be adopted,
overwritten or interrupted by PREPARE; even an eligible official vendor
service requires independent verification and a separate exact
`STOP strongswan.service` confirmation. A
StrongSwan **unit file existing on disk** is not proof of an active
or enabled daemon or the use of UDP 500/4500.
The current Preflight's separate stable reason/next-step fields
distinguish missing/ambiguous systemd identity, executable, daemon,
port, private VICI and service-state problems. They cannot authorize
service startup or ownership changes.

### IPIP kernel-inventory readiness

An `ip -details -json link show type ipip` command can exit successfully
while returning placeholder rows such as `[{}]` when the kernel module is
inactive. Neither a zero exit code nor a JSON `null` value proves a verified
empty interface inventory. The interactive capability hint, backend
`Inspect`, and backend capability check reject malformed/incomplete rows
rather than permitting a free-resource claim or an Apply.

- `kernel_module_not_loaded` means read-only module evidence independently
  identified an available-but-inactive module. The operator may prepare only
  the selected backend through the existing confirmed kernel-preparation
  workflow; inspection alone never loads a module.
- `ipip_kernel_inventory_unverified` means the IPIP inventory cannot be
  trusted, but an unloaded, loadable module is **not independently proved**.
  On the affected host, inspect the exact command above and kernel-module/
  iproute2 readiness before an explicit retry. A malformed inventory cannot
  justify changing saved State or removing other devices.

IPIP `link status`, `link diagnose`, and `link diagnose --all` retain
these evidence-backed reason codes in human and JSON output, including
when capability inspection succeeds but the subsequent owned-device
inspection fails. They do not send private-peer probes after an invalid
inventory. `unknown` is distinct from a positively proven inactive
module (`blocked`). Initial Engine Inspect and post-lock re-inspection
preserve actionable readiness guidance only when Apply has not started
and no cancellation/timeout or rollback uncertainty takes precedence.
An inventory may also become unverified **during** Apply/Remove or
post-Apply Verify; only the Engine's stage, host-mutation and rollback
evidence can characterize those effects. Backend inspection alone must
never claim the whole operation was mutation-free.

An IPIP Create/Import may be locally configured without peer reachability;
neither this readiness check nor an active Link interface proves that the
remote peer has received packets. A real private-peer traffic test is
separate from local inspection.

Every operation remains **network-config read-only** unless it is an
explicit Engine lifecycle command. Diagnostic probes can send bounded
ICMP/TCP traffic but must not apply MTU, change routes or firewall,
load modules, start services or repair an interface.

### All-Link cancellation and observability

One trustworthy State snapshot defines the Link set; live probes
are independent and may observe changing kernel state. Each probe
has a bounded budget; the optional **total** deadline starts
before State loading and runtime construction, not after.
A late result or interrupted/unprocessed Link remains unknown.
If cancellation prevents trusted inventory, emit the versioned
`diagnostic_interrupted` error (exit 1), **not** a fabricated
successful empty list. A genuinely empty saved inventory can
complete successfully but proves no peer connectivity.
There is no arbitrary limit on the number of configured Links.

Versioned v1 reports include only validated Link/backend identity,
quality and MTU data, stable reason/next-step fields and verified
backend counters. Unknown metrics are absent or `null` by contract;
do not invent a zero. Never echo arbitrary Link display names,
raw external output, private credentials or SENSITIVE Setup Links.

## GRE Setup Link import: local receiver check

Before offering the interactive GRE Import confirmation, STL performs a
**bounded, read-only** `ip -json address show` inventory on the receiving host.
It compares the offer-declared **receiver underlay IPv4** with addresses
assigned to exactly one local interface. If the address is absent, duplicated
across interfaces or the inventory cannot be trusted, the menu does **not**
offer Apply. It distinguishes a proven local-address mismatch from an
unverified/ambiguous observation and gives non-secret instructions to check
both endpoints on the source server and generate a corrected Setup Link.

A unique local IPv4 assignment **does not authenticate who issued the Setup
Link, prove that the link was intended for this host, verify the declared
sender endpoint or measure peer reachability**. The operator must verify both
configured endpoint IPs before confirming, and the canonical Engine still
re-inspects ownership and routing under its lock. Direct versioned CLI/JSON
preview and import contracts are unchanged; this is an interactive preflight,
not a remote recipient-discovery or network-configuration mechanism.

## Common Linux probe contract

Before transmitting, the read-only adapter must verify the selected
backend's capability and exact owned interface name/ifindex, local
Link Address and interface UP state. Native backends additionally verify
the route-derived physical underlay source/device/MTU toward the saved
**underlay peer**; managed WSS and QUIC first verify their carrier/guard/kernel
provenance and the **private** peer route and source, without estimating
underlay PMTU. A replaced
interface under a reused name or mismatched route blocks measurement.
For saved source addresses, route observation uses the source-specific kernel
lookup (`ip route get PEER from LOCAL`), not an unbound default-route suggestion.
This supports policy routing and does not establish remote reachability.
An unverified underlay or private peer route is reported with
`diagnostic_underlay_route_unverified` or `diagnostic_private_route_unverified`
and a read-only next step. It is not a measured peer outage.

`DFProber.Probe(ctx, link, packetBytes)` probes the inner IPv4
datagram size (including the 20-byte IPv4 plus 8-byte ICMP headers),
never the public underlay address. The Linux `ping` adapter uses
bound local Link IP and interface, IPv4/DF nonfragmentation and
`-s (packetBytes - 28)` with explicit bounded argv and
deterministic locale. Parse only a complete matching peer/sequence
and summary; reject truncated or unexpected tool output.

| Probe result | Meaning |
| --- | --- |
| `reply` | A matching actual ICMP reply and parseable RTT |
| `too_large` | A definite local/remote packet size rejection |
| `timeout` | Confirmed send without reply; no PMTU upper bound established |
| `unsupported` | Positively identified missing executable, unsupported probe options or unavailable ICMP socket capability |
| `network_error` | Explicit local/network error (for example source/device binding, route failure or ICMP host unreachable); neither a missing probe facility nor a silent timeout |

A network error yields `probe_network_error` in quality/MTU reasons (where
applicable) and `link_probe_network_error` in the all-Link result. Quality
remains unavailable or partial; an explicit error does not add a silent
lost packet to the measurement. Check the local address, interface, route,
peer setup and carrier/handshake separately. An unclassified execution
failure (including exit code 2 without positive evidence of a cause)
uses the existing `probe_error` reason instead of `probe_unsupported`.
Cancellation/interruption takes precedence over partial subprocess output.
A canceled process, malformed stdout or tool failure is not automatically
a reply, a lost packet or a measured MTU.

## Backend measurement requirements

| Backend | Independent verification and measured data |
| --- | --- |
| GRE Native/FOU/GUE | Deterministic owned interface/ifindex, mode, local IP, route, GRE options/encapsulation overhead and public packet/byte/error counters |
| IPIP Native/FOU/GUE | Same identity and route rules; transport overhead 20/28/32 bytes for IPv4 Native/FOU/GUE |
| L2TPv3 Direct-IP | Exact owned `l2tpeth` interface/ifindex, native tunnel/session ID and reciprocal peer IDs, locally managed permanent neighbor and actual Linux RX/TX packet/byte/error counters; conservative 42-byte outer IPv4/L2TPv3/inner-Ethernet overhead planning only, not measured WAN reachability |
| WireGuard | Owned interface/ifindex, public local/peer keys, listen port, local Link IP, handshake timestamp and RX/TX bytes; IPv4 data overhead **60 bytes** |
| WireGuard over WSS | Status and dedicated `diagnose-wss` show owner-verified helper/guard/kernel WG handshake and byte counters; standard diagnose sends **five bounded private ICMP probes** after WSS and private route/identity verification; **carrier PMTU remains unknown** |
| WireGuard over QUIC | Status and dedicated `diagnose-quic` show committed-generation helper/guard/kernel observations and attributed helper events; standard diagnose sends **five bounded private ICMP probes** after exact ownership and private route verification; **carrier PMTU remains unknown** |
| IPsec ESP/NAT-T | **Admitted** STL-exclusive runtime, exact owned XFRM interface name/ifindex/`if_id`, VICI connection and matching SA before any probe; conservative overhead planning bounds **128/136 bytes** |

GRE overhead is supplied by the backend from actual GRE fields,
key/checksum/sequence, FOU and GUE encapsulation rather than guessed
by the common measurement core. GRE keys are not authentication.
WireGuard's zero/missing last handshake does not prove peer
failure. IPsec ESP/NAT-T overhead is a conservative planning bound,
not a claim about a negotiated exact transform.

IPsec **XFRM interface packet counters** are optional and distinct
from SA/peer-authentication evidence. Before reporting RX/TX, a
bounded `ip -s -details -json link show dev <owned-interface>`
must independently confirm name, ifindex, `if_id`, ownership alias
and both `stats64.rx.packets` / `stats64.tx.packets`.
If unavailable or ambiguous, omit `rx`, `tx` and `counter_unit`;
a verified numeric zero is valid only when actually measured.
Other backends' verified counters keep their own supported units.
No healthy status follows from a counter alone.

## MTU selection versus MTU application

For Native encapsulations, the selected backend supplies its **actual outer encapsulation
overhead** and a route-aware underlay MTU; the shared IPv4
decision ceiling is:

~~~text
ceiling = min(65535, underlay_route_MTU - backend_overhead)
~~~

A nonexistent/invalid overhead or less than the minimum
68-byte IPv4 packet allowance fails validation.

- **Manual diagnostic MTU** must be 68 through the actual ceiling;
  it is not clamped or automatically applied.
- **Auto measurement** first probes the ceiling, then when needed
  a conservative `min(1280, ceiling)`, and uses at most
  **18** DF probes to seek a reply-confirmed usable packet size.
- Only `too_large` constrains a known upper bound; a
  timeout cannot prove the path MTU. An actual reply establishes
  a **sampled reachable size**, not the precise maximum.
- If no reply confirms a valid size, report an explicitly
  **unverified conservative fallback** or an error after a
  definite minimum-size rejection. Never promote a fallback
  to a measured PMTU.

Changing kernel MTU is **not a diagnostic action**. Desired State
v3 and input schema v2 support endpoint-local `unmanaged`,
`auto` and `manual` policies, applied/verified/undone only by
the canonical Engine under the usual ownership locks.
Peer Setup Links do not copy endpoint-local MTU settings.
Read-only diagnostic output cannot silently modify them.

## Short link quality and explicit throughput

The default quality sample is **five** ICMP probes (maximum ten)
using an 84-byte inner IPv4 packet when MTU permits.
Linux `ping -W 1` retains its one-second reply window; the Go process
allows up to two seconds for each quality sample to emit a valid exit
summary. MTU discovery retains its separate one-second per-attempt
allowance (at most 18 attempts). Together the default subprocess
allowance is 28 seconds inside the 35-second per-Link diagnostic
deadline; parent cancellation never becomes fabricated packet loss.
Reports distinguish confirmed sent-but-unanswered loss,
measured min/mean/max RTT and arithmetic mean of absolute
adjacent-successful RTT differences (loss breaks the pair).
This is short-term variability, **not** sustained link
availability or a general RFC 3550 jitter measurement.
No measured samples yield unavailable/`null`, not `0 ms`
or fabricated 100% loss.

The opt-in `stl link throughput` command (see [CLI.md](CLI.md#diagnostics-and-explicit-traffic))
uses the same backend-neutral read-only identity and route preflight.
Default: three seconds, one TCP stream, local to peer, port 5201.
Explicit direction may be send, receive or both sequentially; the
operator selects protocol, duration, streams, port, per-stream pacing
and optionally UDP payload. The offered UDP rate must be explicit,
including 0 for an unlimited-rate test. The receiver must be an
independently authorized iperf3 server listening on its private Link
Address; STL never starts it. 86400 seconds and 128 streams are
iperf3's real `MAX_TIME` and `MAX_STREAMS` bounds
([upstream](https://github.com/esnet/iperf/blob/master/src/iperf.h)),
and 16–65507 bytes are iperf's minimum header and IPv4 UDP payload
bounds; they do not cap ongoing Link traffic.

Before traffic, require exact owned interface and source IP, a verified
private-peer reply, a kernel route without gateway/underlay fallback,
unchanged committed identity and locally supported iperf3 3.x >= 3.11.
The client uses `--bind` and `--bind-dev` for control and data sockets
(never an unbound retry). The Engine per-Link lease prevents concurrent
STL Remove/Ensure while the explicitly selected test runs. Recheck live
route and saved identity between the two sequential tests. SIGINT and
SIGTERM cancel the command and its subprocess; a long test deliberately
holds the Link lifecycle lease longer.

### Throughput machine contract

Since v0.1.40, the read-only `throughput-capabilities` command has schema version 1,
advertises the native evidence and attempt schema versions, and separates
contract support from the local tool's `available`, `missing`, or
`unverified` status. It does not imply Link or peer readiness.
The existing native binding safety floor and explicit UDP consent apply.

The additive `throughput_revision` in list/status binds the public Link
configuration, committed resource claims and available nonsecret owned
generation identifiers. Display text, protected material digests and
private file paths are excluded. The value is an opaque versioned
selection token, not authentication or a historical generation guarantee.
`throughput_interface` is the committed interface claim when unambiguous.
For live generation-sensitive selection pass the verified interface index
as well. The provider admits the exact current saved revision and passive
private interface/route before active probes; QUIC's preliminary Engine
inspection is passive and revalidated under the canonical lease before
quality traffic. Identical recreated configurations without a distinct
generation/index cannot be distinguished by a configuration token alone.

Each machine invocation provides an additive `attempt` on success or
error. Its `attempt_schema_version` is 1. The stage, outcome, requested
workload, expected/admitted revision, active-preflight status and payload
client state are distinct. An unknown preflight is not proof of no traffic;
a started client is not proof of payload delivery. `owned_child_cleanup`
is `reaped`, `not_applicable`, or `unknown`; only the direct owned native
child is attested. Native connection errors are categorized only when
the native report supports that conclusion; other failures use
`throughput_native_failed`. Cancellation/deadline outcomes and partial
native evidence never turn an incomplete attempt into a qualified
measurement. A parseable failed native report retains independently
validated session digest, version, start time, workload, endpoint and
local metrics when available; mismatching endpoint attribution and
ambiguous stream inventory are not published as selected-Link evidence.
A known mismatching decoded address or remote port is checked before
stream identity normalization, even when that row lacks a valid socket or
complete tuple. Both completed numeric and partial paths share this
check. A contradiction prevents selected-Link numeric success and
suppresses endpoint/aggregate attribution in the failed receipt
(`native_client_endpoint_mismatch`); unknown-only inventory remains
unqualified for independent correlation without discarding safe numeric
or start evidence. Raw native errors and cookies never appear.
The second direction retains the first completed receipt and reports its
own failed attempt; it does not repeat preflight.

The `attempt.attachment` contains admitted addresses/interface, the
optional selected passive attachment (retained even if later preflight
or capability checks fail), and before/after observations of actual local
interface index and MTU when available. A decoded contradiction remains
`changed`; an unavailable route/inventory without a known contradiction
is `unknown`. A returned interface row alone is not a route proof. `observed_same`
means only the observed boundaries agree, not continuous traversal.
`unknown` and `changed` must not qualify attachment-sensitive ranking.
Legacy numerical results remain useful separately from attachment
qualification. No extra payload test is sent for these observations.
The recorded client invocation timestamps are local wall-clock evidence,
not proof of synchronized clocks or end-to-end PMTU.

SIGINT/SIGTERM and deadlines stop/reap the direct native child.
The transient runner also requests Linux parent-death signaling; actual
ordinary iperf3 children have been verified to terminate on wrapper
SIGKILL. This is conditional, not universal: Linux can clear the signal
on credential-changing exec or effective credential changes
([PR_SET_PDEATHSIG](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html)).
A capability-bearing ping can therefore survive abrupt wrapper death
until its own single-echo native wait expires (reproduced in an isolated
network namespace). No new probes are launched by a dead wrapper.
The payload cleanup receipt does not attest probe cleanup. Abrupt death
cannot produce a final receipt; the caller must treat it as unknown
and must not automatically repeat the attempt. No privilege setting,
global capability, daemon or unrelated process is changed.

### Independent endpoint throughput evidence

Since v0.1.39, the existing numerical throughput result is unchanged. Each completed
direction also includes `native_evidence.evidence_schema_version: 1`;
`requested_udp_payload_bytes` is present when an explicit UDP payload was
requested, distinct from the tool's actual selected `udp_payload_bytes`.
The top-level CLI JSON schema stays at 1 (additive fields). Discover this
contract by the evidence version field and the non-traffic
`stl link throughput-capabilities --json` command. For strict local-role
qualification require `native_local_role_verification: true` and
`native_evidence.local_role_verified: true`. Older releases, absent or unknown evidence versions, and
partial/unavailable evidence are not independently qualified.

For a single direction, the remote operator can separately run a native
one-off server bound to its real private Link address and interface, with
compact JSON output. Replace both examples with that endpoint's actual
address/interface and chosen port. Capture the report locally on that host,
not through iperf3's client-side server-output forwarding:

~~~sh
umask 077
iperf3 --server --bind 10.80.20.1 --bind-dev YOUR_LINK_IF --port 5201 --one-off --interval 0 --json > peer-report.json
stl link throughput-report --stdin --json < peer-report.json
~~~

Start the server before the existing confirmed client invocation. Check
the native server exited successfully before projecting its complete
report. The projector is offline, requires neither privilege nor saved State, does not
start a listener, and accepts one compact native server JSON document. Use
separate one-off sessions for send/receive when independently collecting
both directions, or separately capture each complete native server document
from a listener accepting sequential sessions. Collect both reports from
the same actual run; a separate benchmark cannot supply evidence for an
earlier session. Protect any raw native files; delete task-owned
files after extracting the necessary evidence. The projector never emits
raw cookie, host/system descriptions, native error strings or server output.

Both the client result and the server projection expose the same nested
evidence shape:

- `status` is `complete` only for a locally correlatable native session,
  workload, local aggregate and all observed stream tuples; `partial` or
  `unavailable` includes a stable reason. It does **not** qualify a paired
  result. `peer_correlation: not_performed` explicitly means no independent
  peer has been correlated by STL. The offline projector exits nonzero for
  incomplete/unavailable or invalid input.
- `session_cookie_sha256` is the SHA-256 digest of the actual native
  36-byte iperf3 cookie, not a generated identifier or authentication
  proof. `endpoint_role` is client/server as reported by native
  connection metadata; `traffic_role` is sender/receiver for the reported
  reverse setting. `report_origin` distinguishes the STL client invocation
  from a supplied native server report, whose actual acquisition provenance
  must be established independently by the caller.
- `reported_workload` preserves reported protocol, duration, parallel
  streams, reverse, selected block/payload size, target bitrate per stream,
  pacing/defaults, target bytes/blocks, bidirectional mode and socket
  buffer information where present. `tcp_control_mss_default` is the
  reported control socket MSS; `tcp_configured_mss` is the native configured
  MSS, not an observed data-stream MSS or PMTU. Omitted fields are unknown,
  not zero. Unsupported workload shapes remain unqualified. The client result separately retains the
  requested options. `observed_control_peer` is the native control peer,
  not a data-stream identifier.
- `streams` contains native local socket numbers and actual observed
  local/remote IP:port pairs (IPv6 addresses, if reported, are bracketed).
  Local socket numbers only identify streams **within the same report**.
  `local_aggregate` and optional per-stream `local_metric` contain bytes,
  elapsed seconds and native reported bits/s for the **local traffic role**,
  plus native start/end offsets when available. The selected local
  aggregate and stream metric must carry the native role flag; TCP flags
  describe the reporting endpoint's role, while UDP sum flags describe
  sender/receiver. Missing or contradictory flags do not qualify a local
  metric. Local TCP sender retransmits and UDP receiver packets, signed
  loss and jitter are retained when present. Negative native loss carries
  `udp_loss_interpretation: native_signed_anomaly`; no zero is invented.
  `native_start_unix` is the source report's clock, not a freshness proof.
  Receiver-local goodput is
  the receiver aggregate, not the sender's estimate. In particular, some
  UDP native receiver reports expose zero or inconsistent per-stream
  byte counts despite a positive aggregate. Receiver per-stream metrics
  are only projected when all native roles, identities and byte totals
  agree; otherwise `stream_metric_status: unverified_udp_receiver` and
  omitted metrics explicitly preserve that limitation. Other per-stream
  metric status values are complete, partial and unavailable; identity
  evidence can remain complete without all per-stream metrics.

To qualify a pair, acquire both reports independently at their respective
endpoints, check the evidence version/status and origins, match the
session-cookie digest and reported protocol, reverse, duration, stream
count, actual block/payload size and pacing against the intended workload,
require opposite endpoint and traffic roles, and match **every** unique
stream by reciprocal local/remote tuple. Do not match local socket numbers,
array positions, configured Link endpoints alone or the server's control
peer port. Reject contradictory fields or unmatched/missing reports;
do not infer unknown workload fields. If only the client result exists,
the original numeric aggregate remains useful but is not independent
two-endpoint evidence. For reverse mode the client is the local receiver;
the separate server is the sender. No matching cookie/tuple proves
cryptographic authentication, current link health, an unchanged WAN path
or sustained capacity.

### Shared local traffic evidence

Explicit `link status ID --sample DURATION`, the selected-tunnel
Live traffic action and the Local status Sample traffic shortcut reuse
verified local interface reads without
generating traffic. Capture windows bracket kernel reads with monotonic
timing; the interval is the midpoint difference, with earliest/latest
elapsed bounds retained. Short ownership checks and matching saved
identity, ifindex, alias, address, route and MTU prevent attributing
observed replacement to the original interface. An unobserved external
privileged mutation that restores identical evidence is not ruled out.
Lifecycle leases are not held during the passive waiting interval.

Separate local counter totals, deltas and rates; missing fields are
unknown and resets invalidate deltas. Optional `tc` queue snapshots
are individually attributed (kind, handle, parent, root) and timed;
backlog and queued packets are gauges, drops/overlimits/requeues are
counters. Compare only matching nondecreasing drop counters; queue
identifiers are not creation generations. Never sum parent and child
statistics or interpret TX queue length as instantaneous backlog. A
missing tool/driver or unavailable ancillary verification does not invent
zeros or erase the independently verified primary counter snapshot.
Observed conflicting identity or route evidence still invalidates the
combined observation. Findings identify observed
drops/errors/resets and give next checks, without claiming that a queue
or CPU is the root cause. Per-session transport/socket or service
CPU/memory attribution is not provided by these interface counters.

The optional `--observe-load` flag reuses the private ICMP probe
accounting during each client invocation (one start per second, no
overlapping echoes; no background service). Nearest-rank p50/p95 are
descriptive sample percentiles, not estimates of long-term tail latency.
The window may include setup/shutdown; it is not a verified steady-state
load interval. A canceled in-flight echo is not a proven lost packet.
Report the earlier preflight observation separately (not necessarily idle).
Read exact private address/device/route and kernel stats64 before and
after the invocation; bind the first sample to the backend-verified
ifindex, then require matching ifindex, alias and MTU and nondecreasing
available counters. An unavailable or changed initial identity omits
attributed local load evidence, not the independent benchmark result. Deltas include unrelated traffic on
the same Link and the probes. A missing field remains absent, a measured
zero stays zero, and replacement/reset or unavailable readback is
explicit. Optional qdisc evidence follows the shared local projection
above; no remote counters or unobserved queue statistics are inferred.
The extra observation budget is two seconds for each before/after
snapshot per direction, plus a separate two-second optional WSS ownership
witness allowance (reserved before backend selection). The benchmark
duration and pacing are unchanged.
The shared interface interval and benchmark windows remain distinct;
comparison metadata records the requested workload and configured
endpoints/local versions, not verified identical WAN conditions.

Diagnostic MTU JSON distinguishes `effective_link_mtu` (observed
local interface), `observed_underlay_ceiling_mtu` where available
(local link/route ceiling, not measured outer PMTU), and the existing
selected inner MTU recommendation and its verification confidence.
Stream carriers still report PMTU as not measured; an observed local
interface MTU is not a sampled peer MTU. RTT p50/p95 are available
when at least one verified echo replies.

The single-direction operation reserves the bounded 35-second diagnostic
preflight, five seconds for preparation, three seconds to verify
iperf3, requested test duration plus six seconds of subprocess
allowance, and two seconds for completion. Both sequential adds another
selected duration plus a second preparation and subprocess allowance.
No automatic retry or periodic background traffic. Disable periodic
iperf3 reporting (`--interval 0`) and size the bounded capture for
the selected streams rather than duration. A genuinely expired
operation cannot publish late or incomplete metrics as successful.

Verify actual iperf request metadata (protocol, direction, streams,
duration, requested rate and UDP payload where selected) before projecting
separate sender/receiver bytes, Mbit/s and measured seconds. TCP sender
retransmits are optional; UDP loss and jitter are the tool's actual
receiver values, not an ambiguous combined sender/receiver summary or
ICMP jitter. Receiver goodput is the useful delivery rate. Both-direction
reports explicitly label sequential measurements; if the second fails,
return a partial report and nonzero exit with the already verified first
measurement, failed direction, reason and next step. Unknown counters
remain absent; a measured zero remains valid. Raw peer metadata and
arbitrary tool output are not copied into the report. A single
short or long test is not a guarantee of sustained capacity or
availability, nor proof of peer authentication beyond the selected
backend's verified admission and actual delivery evidence.

## Testing and evidence

Unit/fake-runner tests verify parser, limits, error classification
and algorithm behavior; optional local loopback smoke can
check iputils syntax without touching external peers:

~~~sh
STL_LIVE_LOOPBACK_PING=1 go test ./internal/diagnostics -run '^TestLinuxDFProberLoopbackSmoke$' -count=1
~~~

An explicit loopback-only real iperf3 parser/argv smoke (requires compatible iperf3 and ss):

~~~sh
STL_LIVE_IPERF_LOOPBACK=1 go test ./cmd/stl -run '^TestThroughputLiveIperfLoopback$' -count=1 -v
~~~

Real native kernel packets, multi-Link ownership, XFRM counter
availability, restored MTU and installed-release behavior
need separate authorized disposable E2E evidence.
See [cross-backend](operations/CROSS-BACKEND-REAL-E2E.md),
[IPsec](operations/IPSEC-REAL-E2E.md) and
[supported environments](SUPPORTED-ENVIRONMENTS.md).
