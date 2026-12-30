# Architecture

This is a **technical implementation reference**, not an operator quick start
or release diary. Use [README](../README.md) to set up a Link and
[PROJECT-SPEC](PROJECT-SPEC.md) for product intent. This document describes
the shared Engine, State/ownership, backend contracts, carrier internals and
terminal presentation. For carrier-specific operation see
[SPOOF-CARRIER](SPOOF-CARRIER.md) or [MASQUE-CARRIER](MASQUE-CARRIER.md).

## 1. Core model

simple-tun-link owns a **Link**. It does not own or prescribe the architecture of software that consumes that Link.

~~~text
External consumer
       |
   Link Address
       |
simple-tun-link
       |
Backend + Encapsulation
       |
    Underlay
~~~

Consumers should target the Link Address and remain independent of the selected backend.

### Integration surfaces

The same engine serves human and machine consumers without making any external product an architectural owner:

~~~text
Interactive CLI      Machine CLI/JSON
      \                  /
             Application engine
                    |
                  Link
~~~

- Interactive output is for humans and is never an automation contract.
- Non-interactive commands expose deterministic exit semantics and versioned JSON; callers must never scrape menu text.
- Idempotent `ensure` semantics allow any external consumer to declare desired Link state while STL performs inspect/plan/apply/verify.
- Engine packages remain private under `internal/` until a real second in-process consumer proves a stable public Go API is needed.
- Consumer-specific product concepts stay outside STL.

## 2. Layer boundaries

### Presentation
Interactive terminal menu, direct CLI commands, and versioned JSON output.

Responsibilities:
- collect/validate user intent;
- show plans, warnings, status, and results;
- never own tunnel semantics.

### Application engine
Coordinates lifecycle operations.

Logical lifecycle (with owner/resource locking and reinspection):

~~~text
Ensure(desired state)
        |
Inspect -> Plan -> Lock -> Reinspect -> Validate -> Apply -> Verify -> Commit
                                  |
                                failure
                                  v
                         rollback owned delta
~~~

`Ensure` is the external idempotent desired-state operation; it does not bypass the underlying lifecycle.

Responsibilities:
- idempotency;
- ownership of created resources;
- rollback;
- backend selection;
- diagnostics orchestration;
- persistence orchestration.

### Domain
Backend-neutral link identity/config/status types.

The domain distinguishes:
- underlay endpoints;
- Link Addresses;
- backend;
- encapsulation;
- MTU policy;
- local/peer roles;
- dependencies;
- desired vs observed state.

### Public initiation and endpoint-local roles

Three distinct roles must never be conflated: the **setup creator** (which
host issues the pairing material), the **public transport initiator** (which
host first contacts the other's physical listener), and the **private
application initiator** (which host first sends packets over the established
Link). A receiver may be the public initiator; private applications may
initiate from either end once the Link is usable.

- WSS and QUIC/Salamander have explicit endpoint-local `dial` and `listen`
  carrier roles. Either peer may create the Link with either role. Pairing
  produces exactly one complementary peer role. The Listen endpoint owns
  the public listener port and TLS listener identity; the Dial endpoint owns
  the private loopback UDP forwarding socket. Credentials and owned host
  resources are scoped to the exact Link and corresponding endpoint-local
  role, independent of country, underlay ordering or setup creator identity.
- Native GRE/IPIP, including FOU/GUE, and L2TPv3 Direct-IP are peer-configured encapsulations,
  not client/server transports; no synthetic Dial/Listen setting should be
  imposed. Native WireGuard uses each peer's configured endpoint and
  keepalive/roaming behavior instead of a universal fixed initiator.
  IPsec/IKEv2 uses explicit peer-local initiation (the committed Link can
  be connected from either configured endpoint), not a geographical role.
- Role choice is a **per-Link** supported transport capability. In the
  human-guided path the default is a **provisional orientation suggestion**
  derived symmetrically from known endpoint address scope and deterministic
  canonical IPv4 ordering if both endpoints have the same scope. The creator
  never has to choose a direction to continue; selecting 1 (Listen) or 2
  (Dial) at the same prompt overrides the suggestion and takes precedence. The
  resolved `dial`/`listen` roles enter the existing creator/recipient offer,
  not a new persisted `auto` role. The default is **not** a peer test,
  guaranteed listener accessibility or automatic failover. Source address,
  DNS response, local socket readiness or private application direction alone
  cannot prove peer-authenticated public establishment.
- Future *reachability-based* automatic direction changes need a separately
  versioned, bounded, peer-coordinated authenticated probe and safe
  rollback/ownership. Neither a proposed default nor a manual override
  permits success reporting without observed authenticated private traffic.
- A role change on a committed Link is a topology/lifecycle operation, not
  permission to mutate it silently or reuse foreign listener resources.
  Observe actual ownership, credentials and peer agreement under canonical
  Engine locks and the appropriate versioned state/pairing migration gates.
  This rule does not introduce automatic runtime failover or a second Engine.

### Backend adapters
Adapters:
- GRE;
- IPIP;
- L2TPv3 Direct-IP (static Linux Ethernet pseudowire);
- WireGuard;
- IPsec/XFRM.

GRE/IPIP expose Native/FOU/GUE encapsulations through backend-specific configuration rather than pretending each combination is an unrelated product.

L2TPv3 Direct-IP is an independent native backend, not a GRE variant or
a user-space Carrier. The same shared Link ID deterministically yields
opposing kernel tunnel/session IDs and two locally administered Ethernet
MACs, which the ordinary Setup Link inversion preserves. Backend Apply
owns a `l2tpeth` interface, private IPv4 address, dedicated permanent
peer neighbor and inbound IP-protocol-115 firewall claim. Engine
Inspect/Plan/Validate/Apply/Verify, resource locks, rollback and committed
reboot restore govern this Link like GRE/IPIP. Interface alias/ifindex and
complete kernel tunnel/session identities are checked before destructive
operations; foreign sessions, address conflicts and ambiguous state block
mutation. All IPv4/IPv6 interface addresses are observed: ordinary verified
kernel-generated IPv6 link-local is allowed, but foreign manually configured
IPv6 addresses veto destructive session removal/rollback. A private peer
neighbor is created using exclusive, ifindex-bound route netlink; never
through replace-by-name. Local activation uses the shared Engine transition:
the exact tunnel/session and interface remain during Pause; Linux can flush
the permanent peer neighbor on down. Resume/restart creates it exclusively
while down if absent, then enables the verified generation. A down-state
Remove compensation reconstructs without administrative-up and restores
the captured managed MTU through the same Engine seam. Delete re-observes neighbor/address/session identity
after Validate, and an iproute2 error after a possible kernel effect never
counts as completed rollback without a bounded fresh readback. Unverifiable
partial state is preserved for operator reconciliation. Local setup never proves that a remote provider actually
delivers protocol-115 packets. No L2 bridge, global neighbor/sysctl
change, IPsec configuration or external packet forwarder is created.
L2TPv3 transports plaintext and is not authenticated. Network admission
is evaluated separately from local structural verification.

### Linux integration
Owns safe interaction with:
- ip / route/link/tunnel state;
- wg;
- swanctl / strongSwan;
- systemctl;
- sysctl;
- active firewall mechanism;
- kernel-module/preflight checks.

Native Linux/kernel tools remain authoritative for actual dataplane state.

## 3. Go package layout

The shared package boundaries are:

~~~text
cmd/stl/                 CLI entrypoint
internal/app/            lifecycle/orchestration
internal/domain/         backend-neutral model
internal/backend/        backend contract
internal/backend/gre/
internal/backend/ipip/
internal/backend/wireguard/
internal/backend/ipsec/
internal/composition/    typed, fail-closed Provider/Carrier path admission
internal/carrier/wss/    restricted WSS command/policy rendering (not activated)
internal/linux/          host integration boundaries
internal/state/          atomic local desired-state store
internal/pairing/        setup-link and copy-block formats
internal/diagnostics/    MTU/link-quality/backend checks
cmd/stl/menu_*.go        interactive terminal presentation
internal/version/
~~~

Do not introduce speculative framework packages simply to mirror a diagram.

Keep implementation private under internal/ until a real second consumer demonstrates a stable public Go API requirement.

### Spoof-specific Direct TUN extension (Issue #262)

Unlike native GRE/IPIP and optional WireGuard Carriers, the approved Spoof
provider needs an explicit per-Link Linux TUN and a **vetted authenticated
encrypted userspace packet path**. It is an exception for this method only,
not a general second Engine or replacement for existing native paths.

The versioned `stl-spoof-v1` confidential offline offer carries a bootstrap
secret, the creator's public identity, the exact **real** advertised endpoints
and the ordered private IPv4 pair; it never carries either side's private
identity. Recipient B generates its private identity locally. Noise
`XKpsk0_25519_ChaChaPoly_SHA256` authenticates in-band on the same discovered
path. Creator A durably binds B's public identity under canonical Engine
locks after authenticated completion, and refuses silent re-binding. The
source-IP candidates are local-only, re-read on recovery, and independent per
direction. The forged outer source is *not* the reply destination; each
packet targets one explicitly paired real peer endpoint (primary or alternate);
a forged Source IP never becomes a reply or discovery destination.

Authenticated handshake, bilateral delivery and verified private IP
application traffic are **distinct evidence stages**. A locally created
pending service and a successful send do not imply `CONNECTED`.
Network adjustments, when genuinely required, must be inspected,
Link-attributed, reversible and lifecycle-owned. The single offline Code
pins either a manually fixed STL raw outer profile or `auto`. With
`auto`, each endpoint receives all available profile formats and
independently discovers a verified **Source IPv4 + packet profile +
operator-approved real destination IPv4:port** per outgoing direction. Optional `--tx-outer` overrides let A and B
explicitly pin different outgoing formats in separate local protected
configs, without another Code. This is part of the **original**
Noise-authenticated per-Link state machine and canonical Engine; there
is no second tunnel manager, separate live initial negotiation, or
assumption that a raw TCP RST-shaped packet establishes TCP.

An original per-Link `history.json` stores every previously confirmed
Source/profile/real-destination combination (most recent first), mode
0600. The helper continues low-rate authenticated discovery and backup
refresh even while a different path is healthy; recent RTT/jitter/loss
samples, conservative hysteresis and a route-switch cooldown prevent
one lucky packet from triggering route changes. On outage or
reboot, the helper tries still-listed historical paths in a few bounded
warm attempts before exhaustive, fair and indefinitely repeating
Source × profile × explicitly paired destination discovery. A failed
IP never excludes its /24, /16, other ports or other packet profiles. A candidate is promoted only when
the authenticated real peer confirms the exact outgoing pair.
Original exact-owned Link Remove retires the history alongside material;
a Source removed from the current operator file is never transmitted
even if present in history.

The endpoint-local Spoof `PrivateMTU` policy is independent of the
generic native backend MTU engine. New Links can choose Auto (two
Noise-authenticated DF successes are required for a candidate inner
IPv4 payload length before changing the exact ifindex-pinned TUN) or
Manual. Runtime diagnostics distinguish path claims, checked quality,
verified MTU and actual application delivery. Silent peer/reboot
recovery starts testing cached routes early without abandoning original
identity, eventually repeating Noise handshakes on the same offline
Code, with no lifetime retry ceiling. The local scan and low-rate
background packet budgets are separately tunable and do not impose
Source inventory limits.

The immutable one-time pairing protects only the advertised external
IPv4:port primary/alternate destinations. Post-DNAT local
`BindIPv4`/`BindPort`/`BindAlternates` are endpoint-local,
independent of `IngressInterface` (incoming NIC) and `Interface`
(outgoing NIC). Noise-authenticated destination probes carry the
chosen advertised destination even if the kernel DNAT translation
hides it from the local socket. No STUN, NAT traversal or guessed
destination is introduced.

Outer two-way authenticated connectivity is not evidence of working
decrypted private TUN traffic. A separate fresh private IPv4 echo
probe checks the actual end-to-end Linux datapath. Success applies only
to the selected Session and exact Source/Profile/Destination generation;
a route switch invalidates earlier private-L3 evidence immediately, including
in-flight results. Its failure is ICMP-specific, not a claim that TCP/UDP are necessarily blocked.
Runtime reports also carry the current systemd invocation ID; the observer
checks it against the exact live helper, not just its PID and report age.
A pre-upgrade helper report without that identity is unverified peer
evidence, not a reason to stop the service or invalidate a verified local
attachment. Pause collects the selected helper and nonpersistent TUN,
retains the original saved owner, settings and history, and prevents
automatic Restore of that intent. Resume/Restart use the same Engine and
journal, not a new supervisor. Cancellation joins the original helper's
readers and private probe before closing their resources.
Read-only `rp_filter` inspection calculates Linux effective
`max(all, incoming NIC)`. A separate explicitly confirmed Engine-owned Spoof
policy change can select Loose or Off, including global `all=0` when Off
requires it. Host-wide effects are previewed, originals and shared Link
owners journaled before kernel writes, and readbacks verified. The same
manager reconciles on Restore and reverses owned deltas after Remove or
manual restoration; unrelated State and providers are not adopted. Even
if global `all=2` alone supplies Loose, its read-only policy dependency is
journaled; later foreign global changes are surfaced rather than overwritten.
The original restore unit remains installed for unsettled post-Remove
rp_filter or original Spoof credential retirement journals, and is retired
only after the final owner-scoped durable recovery is completed.

Exact Engine-owned post-Remove `SpoofRemovalReceipt` is durable.
Crash-interrupted protected-file quarantine can be retried under
the same maintenance/Link locks using `retire-spoof` and an
original-receipt-bound marker. Parent-directory and marker/payload
fsync barriers prevent receipt deletion from preceding durable protected-file
unlinks. Pending original receipts can also be resumed by canonical Restore.
Unknown resources remain preserved.

Optional Link-scoped `ManageIngress` relies on preflighted, installed
iptables-compatible host support and an explicitly chosen interface.
It stores no second manager: the original Host's inspected resources,
Plan/Apply/Verify and exact Owner Remove reconcile the narrow IPv4
INPUT allow rules for every immutable local receiving IPv4/port and
enabled outer protocol. It does not enable default DROP/ACCEPT globally,
modify other services or blindly claim nft/provider reachability.

Outer wire profiles are STL-owned raw IPv4 UDP, ICMP Echo Reply,
TCP-RST-shaped, GRE-shaped, nested IPIP, two protocol-58 shapes, and
an RFC3931-style protocol-115 data session header carrying an STL
Noise frame. They are not drop-in conventional GRE, TCP session, IPIP
or native L2TPv3 backends. All eight profiles and the asymmetric
UDP/ICMP combination were authenticated and carried bilateral private
ICMP on owned private Linux guests; no WAN interoperability or
provider-filter-bypass claim is implied. See the
[Spoof operator runbook](SPOOF-CARRIER.md). Real-server runtime
does not contain test-only environment restrictions; present
development testing is limited by separate authorized execution scope.
Full independent review, host/network acceptance,
merge/release remain pending. Existing Stable behavior is unchanged.

## 4. Control plane vs data plane

Go owns the control plane. Native backends own packet movement.

For GRE/IPIP/WireGuard/XFRM:

~~~text
Application traffic -> Linux network stack -> native backend -> underlay
~~~

No Go packet copy loop sits in this path.

A future Carrier may require a userspace data-plane helper, but this does
not require a second Link Engine or a new L3 packet engine. Its compatibility
with an existing backend and its host safety/performance cost must be
justified before implementing an adapter (see section 14).

## 5. Desired state, locks and reboot restoration

Canonical private state is `/var/lib/simple-tun-link/state.json`;
protected credentials, receiver handoffs, operation journals and
resource/maintenance locks live in separately controlled private
paths. State records **committed desired Links**, not assertions
about live kernel state. Each Link has a stable ID; multiple Links
share the same store without becoming a singleton. The canonical reader
and Uninstall preflight do not impose an arbitrary aggregate snapshot-size
or orphan-lock count quota. They retain strict original-byte validation,
private identity checks at the existing trust boundaries, schema validation
and atomic publication. Capacity depends on actual available memory and
storage; State is still a complete JSON snapshot. An IPsec reapply journal
is admitted by committed intent and per-Link exclusivity, not by the number
of unrelated journals.

State schema **v3** adds endpoint-local managed MTU. Valid legacy
v1/v2 State is loaded without changing previously unmanaged
interfaces; a pre-v3 document with an unexpected `mtu` field is
rejected rather than granted kernel-write authority. Unknown newer
versions or contradictory identities fail closed. A new executable
may persist v3 after a successful mutation; binary rollback to an
old reader is **not** a State downgrade. See
[INSTALL.md](INSTALL.md#persisted-state-v3-upgrade-and-safe-rollback-boundary).

For an owned Link, the Engine takes maintenance/Link/resource locks,
re-inspects state and host resources under those locks, then validates,
applies, verifies and commits atomically where the underlying
interfaces permit. Compensation is bounded and independent of
cancellation, and touches only verified owned changes. Partial
effects, crash-staged credentials or uncertain host publication
remain explicit recovery material; they are never conflated with a
successfully committed Link.

Explicit local Repair and MTU edit select the current committed Link under
the same maintenance and per-Link locks and reuse the normal Ensure
admission/transaction. The menu additionally binds a fresh confirmation to
the previewed desired Link; a stale or missing record cannot be replayed as
a new Link. Local-only changes do not redefine peer identity or bypass
backend-specific generation/credential constraints. The machine result
distinguishes a changed desired MTU policy from changed host resources.
See [CLI](CLI.md#repair-and-endpoint-local-mtu-edit) for currently admitted
transitions and operator semantics.

The installed systemd restore unit runs `stl link restore --all`
through **the same Engine**, reapplying the exact existing Link ID,
credentials and local MTU after reboot. The Engine owns enabling
the restore unit before its first committed Link and retiring the
unit after confirmed final-Link removal. The installer does not
manage Link/network/systemd resources as a second lifecycle.
Hosts without systemd may use nonpersistent/manual operation. Restore
does not impose one aggregate startup deadline on the number of Links:
the CLI provides a configurable budget for each Link (see
[operation deadlines](CLI.md#operation-deadlines)). The canonical systemd
unit uses `TimeoutStartSec=infinity`; the exact former 35-minute template
is recognized for ownership-checked migration and rollback through the
same persistence transaction. This does not authorize arbitrary edited
units, drop-ins or other systemd resources.

Restore orders local address producers before consumers, irrespective
of whether their remote endpoints match. The normal backend uses the
explicit committed source for route hints and proves actual local
assignment independently. A confirmed missing local endpoint before
effects can defer that Link until a kernel address event/readback; ready
independent Links continue, and the deferred Link re-enters ordinary
locked admission. While deferred observers exist, the scheduler also checks
the committed State snapshot and cancels obsolete observations on intent or
recovery changes; this does not extend the Link deadline or poll network
mutations. Removed or paused intent is not replayed, and missing committed
State remains a shared integrity failure. The same scheduler handles confirmed missing routes
when the existing MTU policy actually requires a source-bound route.
Spoof dependencies use the effective primary and alternate local receiver
binds, not advertised NAT endpoints. No blind effect replay, fixed boot sleep, alternate
source selection, or host-network rewrite is introduced. A known
unresolved producer or conflicting reservation cannot authorize its
consumer. Incomplete Link-local effects may coexist with continued
independent recovery only after exact original intent, complete existing
resource reservations, and shared durable State publication are verified
under the original locks. Native/Spoof effect receipts and the existing
managed carrier/IPsec journals remain the recovery authorities; no new
ownership evidence or automatic clearance is inferred from isolation.
Definite selected credential rejection before effects preserves the original
reservation without stopping independent Links. Shared State, lock,
persistence, protected-root and unclassified failures retain the stop
boundary, including during preliminary reconciliation and retirement.

### Staged transport replacement

State schema v10 adds `replacement_operations` to the canonical snapshot.
Valid older State remains readable; pre-v10 documents cannot grant
replacement authority by supplying the new field. An older executable
must not be used to reinterpret a newer snapshot. State v11 separates
MASQUE original material MTU from endpoint-local helper startup MTU and
binds MTU edits to the exact prior journaled intent. Older valid State
retains its original helper configuration and argv. The same State writer
validates immutable participant identities and phase transitions.

State v12 adds committed provider incarnation/revision and explicit native
WireGuard routed cryptokey intent. Reads do not assign historical identities.
Canonical Engine publication maintains revision/incarnation across lifecycle
operations and checks optional caller preconditions inside existing Link and
resource admission. Public intent is an allowlisted projection, not the
State serialization; live status still requires native observation.

State v15 records the exact endpoint-local Spoof setup in `pending_spoof`
under Engine locks after protected staging and before creator publication
or host Apply. It reserves identity only. The initial commit consumes that
same intent atomically. Local host recovery remains an independent check.
Protected files without matching State require reconciliation. They cannot
authorize creation, enrollment or resumption. Confirmation binds the bytes
of the reviewed file to the one buffer parsed by the importer.

State v14 preserves original sender issuance digests across atomic pairing
commit. WSS/MASQUE reuse durable sender reservations; QUIC retains the
digest in its existing managed crash journal; IPsec retains the staged
sender or recipient origin. The separate read-only verification contract
never treats historical credential equivalence as exact issuance proof.

State v13 adds `local_host_operations` to the same State store for GRE,
IPIP, L2TPv3, native WireGuard and Spoof. An immutable public intent, prior
committed record digest, resource claims and targeted host observation bind
each preparation; a durable `issuing` transition precedes host effects.
The successful commit consumes that exact reservation atomically. A
completed in-process rollback releases it only after matching independent
host readback; a prepared-but-undispatched record can be cleared without
host effects. Issued and uncertain records remain reserved across process
restart. Versioned dispatch receipts record native command/netlink dispatch
and acknowledged completion (whole-operation receipts for Spoof lifecycle
and restore persistence). A trusted original host boot witness is required
for issued recovery authority, not for accounting for effects. A successful
host acknowledgement is distinguished from a failed receipt publication:
live compensation can verify its exact generation, but each compensating
dispatch must still be durably recorded. Native firewall transactions use
validated INPUT inventories and exact original order for compensation.
Unresolved persistence has an independent sticky baseline witness for
trusted unit contents and enablement, including across host reboots.
The persistence manager records dispatch after read-only admission and
before its first unit publication or enablement mutation; a definite
pre-effect rejection does not create unresolved persistence.
Uncertainty is sticky across later effects. In the original kernel, no-dispatch proof or fully
settled effects plus fresh exact vacancy permit release. A retained-only
native receipt can also release a still-committed original after fresh
exact index, configuration, claim and canonical plan validation. For a
previously paused original, retain the reservation while the canonical
Pause and managed tuning writers recover the prior intent, then verify
the same down interface before release. Generation-changing dispatch
permanently invalidates that receipt; no unmanaged tuning value is
inferred and paused intent is never automatically activated. A trusted
later host kernel generation plus fresh exact vacancy remains an
alternative. Neither path adopts or deletes live objects. This retains prior committed intent,
never publishes abandoned intent, and leaves occupied or unconfirmed
same-kernel effects for explicit original-resource investigation. Older
journals cannot acquire this authority by adding receipt fields.

The replacement Engine reuses maintenance, sorted Link and resource
locks, the shared reservation scanner, native plans, Pause/Ensure/Remove,
and existing receipt-bound retirement. The source adapter projects only
the exact resources it can release reversibly; the target adapter
reuses its ordinary planner/validator with a strictly prospective
address attribution at preview. Actual Apply receives no preview
collision exception. Both participants' desired and reserved resources
remain protected by the durable journal between sub-operations; only
the exact recorded address transfer can bypass the original's retained
State reservation, after positive host proof.

The phase graph is staged → switching → trial → committing; switching
or trial may instead move to rolling_back. Staged cancellation has no
host effect. Interactive confirmation is bound to the displayed phase
inside the canonical participant locks. A continuation confirms durable
publication before repeating an effect. Source preflight follows the
original rollback obligation: retained paused intent needs material,
ownership and vacancy checks, not the ability to start on a vanished
physical address. A stable staged restore uses the original, while trial and
committing restore only the committed successor. Interrupted switching
and rolling_back require explicit continuation; unrelated Links still
use the normal restore ordering. Ambiguous fresh target objects are not
adopted or removed by name. Original retirement occurs only after a
durable explicit commit decision and positive local verification.
Peer verification is an external operator fact, never inferred from
local convergence. A failed terminal journal deletion returns a
caller-retained, digest-bound terminal State witness, preserving the
typed post-rename publication error. If no journal is visible, the
existing atomic State writer re-attests exact participating records and
retirement receipts under the same locks, without replaying host
effects or consuming a live journal. Receipt-bound protected handoff
cleanup remains independent. No additional durable replacement history
is introduced.

This capability boundary is intentionally shared across source/target
adapters. MASQUE's nonpersistent TUN and protected material enable
reversible release; native GRE supplies fresh-admission and vacancy
proof. An administrative-down interface retaining private addresses
does not satisfy the release contract. Additional mechanisms can use
the same journal/Engine when their reversible lifecycle is established.
See [CLI](CLI.md#replace-transport-without-losing-the-original-issue-284).

### Restore-unit publication trust

Only the canonical trusted root-owned `stl` binary and exact
STL-owned restore-unit identity can authorize persistence changes.
The unit's content, original inode and protected parent directory
chain are revalidated before enablement, disabling, replacement,
rollback and cleanup. A byte-identical unit, shared name, symlink,
unexpected mask/alias/drop-in or user-writable path **does not**
prove STL ownership.

Unit creation must not overwrite an existing inode; replacement and
retirement require supported atomic no-clobber/exchange operations,
sync/identity verification and ownership-bound undo. Retain an
original opened file descriptor during ownership-sensitive
transactions to prevent inode-reuse (ABA) from authorizing cleanup
of a newly substituted file. Uncertain publication, fsync failure,
replacement identity or retained protected `.stl-unit-*` /
`.stl-retire-*` material require explicit reconciliation, not
wildcard deletion or automatic adoption.

Systemd observations distinguish absent, loaded, masked, foreign
and unknown identities, using bounded output/exit-status checks.
On supported systemd 249, a missing restore unit may return
`is-enabled` exit 1 with **empty stdout**; classify absence
only after independent read-only confirmation of
`LoadState=not-found`, empty `UnitFileState` and empty
`FragmentPath`. An interrupted or partial read is not vacancy.
A successful unit commit is not proof that the remote peer replies.

## 6. Resource ownership

Every applied resource must have enough identity to decide whether it is:
- owned by this Link;
- shared/host state;
- unrelated external state.

Deletion/rollback may remove only state proven to be owned by the Link/current operation.

No blind:
- interface deletion by name alone;
- firewall flush;
- route table flush;
- global sysctl overwrite;
- config-file overwrite without identity.

### Multi-Link isolation and allocation

Multi-Link behavior is a first-class v0.1 requirement, not a capability deferred to some external consumer.

A host may maintain 0..N Links. Multiple Links may connect the same two underlay endpoints at the same time, including different backend/encapsulation choices such as GRE Native, WireGuard, and GRE/FOU. Each Link has its own stable Link ID, Link Address pair, lifecycle, observed state, and owned resources.

No resource identity may be derived solely from peer address or backend name. Planning/validation must account for every collision-sensitive resource relevant to the selected backend, including interface identity, Link Address/subnet, GRE key, FOU/GUE UDP port, WireGuard interface/listen port, XFRM interface/policy identity, routes, firewall entries, state files, and persistence units/configuration.

A backend may reject a requested same-peer combination only when the underlying kernel/backend cannot distinguish it safely; the rejection must be explicit and must not silently replace or reuse another Link.

Concurrent create/update/remove operations must be safe. Per-Link mutation should be isolated, while host-wide coordination is limited to allocation/ownership surfaces where concurrent operations could otherwise claim the same resource. Do not introduce a coarse global lock unless evidence shows it is necessary.

Removing, repairing, or rolling back one Link must verify current resource identity and affect only that Link's owned resources. Shared host prerequisites must remain available while any other Link still depends on them.

## 7. Backend contract principles

Each backend must provide enough behavior for the engine to:
- validate support/config;
- preflight prerequisites;
- inspect existing observed state;
- calculate a change plan;
- apply owned changes;
- verify owned local data-plane configuration/state;
- remove owned changes;
- expose backend-specific diagnostics.

The engine owns transaction/idempotency semantics. Backends verify local owned runtime state; **they do not claim bilateral peer traffic from interface existence alone**. Backend implementations must not bypass the Engine with hidden global mutations.

## 8. Backend specifics

### GRE
Default backend.
- Native is the default; the v0.1 GRE implementation uses IPv4 underlay endpoints.
- Keyed GRE is supported, including an explicit key value of zero; the key is an identifier, not authentication or encryption.
- FOU/GUE are advanced encapsulations. Each Link owns one non-zero symmetric UDP port: the same fixed port is used as the tunnel encapsulation source/destination and as a receive mapping bound to the exact local/peer underlay pair and physical underlay device.
- Interface names are deterministically derived from Link ID and remain within Linux IFNAMSIZ; an `stl:<LinkID>` alias marks ownership. Destructive removal uses the observed kernel ifindex rather than deleting by reusable interface name alone.
- Multi-Link collision identity includes encapsulation, underlay pair, GRE key presence/value and, for FOU/GUE, UDP port. Distinct keys/encapsulations may coexist when the kernel can distinguish them.
- Auto MTU consumes backend overhead instead of hardcoded guesses: IPv4+GRE base overhead plus enabled GRE checksum/key/sequence fields, plus UDP for FOU and UDP+GUE base header for GUE.
- TTL/TOS/checksum/sequence/PMTUD are explicit advanced options and are verified from observed kernel state. A fixed GRE TTL with disabled PMTU discovery is rejected because Linux documents those semantics as incompatible.
- The backend exposes read-only capability and packet/byte/error counter hooks for common diagnostics; health observation never repairs state.
- Native inbound firewall ownership is exact peer/local/protocol/device. FOU/GUE use exact peer/local/UDP-destination/device rules. Route drift with an older owned rule fails closed for explicit reconciliation instead of silently adding or deleting a different rule.

### IPIP
- Native is the IPIP default; FOU/GUE are advanced UDP encapsulations with a **user-selectable receive UDP port from 1 to 65535**. When omitted, the original deterministic Link-ID-derived high port remains the simple/default choice. The backend uses the same selected port in the receive FOU/GUE mapping, transmit source/destination, firewall rule, collisions, rollback, verification, diagnostics and cleanup. FOU uses IP protocol 4 inside its UDP encapsulation. Pairing retains the exact custom port via a distinct versioned format.
- Linux IPIP tunnel lookup is not safely distinguished by FOU/GUE encapsulation or UDP port alone. On the tested Debian 13 / Linux 6.12 kernel, Native+FOU and FOU+GUE attempts for the same local/remote IPv4 underlay pair return EEXIST. STL therefore reserves the **same pair-wide backend resource/lock identity** for all IPIP encapsulations and rejects additional IPIP Links using that pair before applying changes.
- This IPIP-specific constraint does not forbid different backend kinds, such as GRE or WireGuard, from using the same underlay peers, nor independently addressable IPIP endpoint pairs. Multi-Link requests fail with an explicit conflict when the kernel cannot distinguish them.
- IPIP Native/FOU/GUE provide backend-specific overhead and owned, read-only state/counters to the common MTU/diagnostic layer. Diagnostic suggestions do not alter host network state.

### WireGuard
- encrypted/authenticated;
- private keys are secret and excluded from ordinary logs/status/diagnostics/JSON;
- v0.1 Quick Link may carry the receiver private key once in a sensitive pairing payload; the initiator retains only the receiver public key and does not persist the receiver private key in ordinary state;
- endpoint/keepalive configuration is conditional, not globally hardcoded;
- status includes latest handshake/counters where available.

### IPsec/XFRM

- strongSwan/IKEv2 with independent nonzero per-Link XFRM interface IDs,
  exact interface aliases/ifindexes, /32 selectors and protected 256-bit PSKs.
  ESP and kernel-confirmed NAT-T/ESP-in-UDP are implemented.
- The conditional runtime uses exactly one **STL-origin,
  native-exclusive** `charon-systemd` service and private VICI Unix socket
  per eligible host; all operations use the same canonical Engine and
  durable transaction journals. No global `swanctl --load-all`, wildcard
  unload, route flush or foreign-daemon adoption.
- Native service classification distinguishes harmless absent/not-found
  private-unit observations from an actual conflicting unit. Changing a
  positively verified pre-existing official vendor `strongswan.service`
  requires fresh exact-unit STOP confirmation under the maintenance gate;
  uncertain/foreign services remain untouched.
- Runtime admission requires verified config/unit origin receipts,
  effective loaded systemd state, trusted executable and process identity,
  private VICI/socket peer identity, safe logging and exclusive IKE UDP
  socket ownership. Failed admission blocks only IPsec. See
  [ADR-0005](decisions/ADR-0005-scoped-vici-ipsec.md) for the
  exact safety/consent contract.
- Local activation reuses the canonical saved-intent transaction and
  ifindex-pinned administrative transition. Device ownership is independent
  of its UP flag; an existing down XFRM device remains removable. Pure
  administrative effects do not stage a VICI reconstruction journal,
  recalculate managed MTU or require an underlay route lookup. MTU effects
  during actual reconstruction or policy changes are bound to the original
  validated/journaled ifindex before mutation.
  Missing devices/profiles retain existing XFRM/VICI issuing journals.
  Paused reconstruction records protected credential and original device
  provenance in the reapply journal. Explicit reconciliation consumes only
  an eligible, verified journal and leaves saved intent paused. Unknown
  VICI issuance and unverified generation/publication remain explicit
  recovery obligations, including during Restore.
  See [CLI local activation](CLI.md#pause-resume-and-restart-local-activation)
  for the distinction from IKE/peer connectivity and shared daemon lifetime.
- Create/Import/Connect/Ensure/Status/Diagnose/Restore/Remove and protected
  PSK retirement are exercised on real isolated Debian/Ubuntu traffic;
  an actual STL systemd service restart/restore passed in disposable Ubuntu.
  See [real IPsec E2E](operations/IPSEC-REAL-E2E.md) for
  reproduction and scope of evidence, not a general WAN guarantee.

## 9. Address allocation

Default IPv4 Link pair: RFC1918 /31.

Auto allocation must:
- inspect assigned addresses and routes;
- avoid obvious Docker/Kubernetes/VPN/link collisions;
- inspect peer state when peer data is available;
- permit manual override.

The Link model keeps address-family concepts explicit so later IPv6 does not require redefining the entire object model.

## 10. Endpoint discovery

Do not assume “first IPv4 on the default interface” is the correct tunnel source.

Use route-aware discovery toward the actual peer and validate that the selected local source is usable by the chosen backend. Multi-homing/NAT/floating-IP ambiguity must produce a clear warning or require an explicit override rather than silently selecting a wrong address.

## 11. MTU and diagnostics

The persisted MTU policy is per Link and endpoint-local: **absent in saved state** means legacy/unmanaged (no kernel MTU writes); explicit `unmanaged` in versioned v2 input opts out of managed MTU without mutating the live interface; **auto** means managed conservative overhead-aware local MTU (new guided creation default); **manual(bytes)** means managed validated local inner MTU. Older input/pairing without an MTU field preserves an existing committed local policy under the Engine lock, not silently clears it. Apply/Verify/Undo, update and restore run only through the canonical Engine-owned transactional lifecycle under Link/resource locks, with sibling isolation. A failed update must restore a proved unchanged original interface MTU or fail explicitly on uncertain identity. Probes and PMTU estimates are observational evidence, never durable proof. Read-only diagnosis cannot change MTU. Do not copy local policy to peers via Quick Link; version public schema changes deliberately and continue loading legacy saved state safely.

Keep default diagnostics small:
- preflight;
- link ping/reachability;
- MTU;
- short latency/loss/jitter;
- backend state/counters.

Throughput testing is opt-in.

Health is observational. Repair is explicit.

## 12. Setup Link integration

The [versioned pairing codec](PAIRING.md) centralizes strict payload
validation, creator-to-recipient inversion and optional sensitive
receiver credentials. Setup Links carry **data only**; an integrity
digest is not peer authentication. Preview is redacted and never
mutates the host; explicit confirmed import uses the same Engine.
Legacy/future schema compatibility is versioned independently of
internal State or CLI JSON.

One-step `quick` pairing is currently the simple default for
credential-bearing transports; a receiver private key or PSK in a
Quick Link is **SENSITIVE** even when encoded. A future local-key
exchange is an additive protocol decision, not an excuse to
reinterpret existing payloads or persist receiver secrets in
ordinary State.

## 13. Interactive UI and presentation boundary

The terminal UI is a client of the shared Engine and versioned machine
commands, not a second networking manager. Its operator contract is
documented in [CLI.md](CLI.md); reusable terminal rendering helpers
belong in `cmd/stl/menu_presentation.go`, not separate per-backend UI
frameworks.

- Keep a straightforward create/import/manage/test/update workflow with
  GRE Native as the guided default and optional advanced transport controls.
- Present observation, uncertainty, changes and the next action distinctly;
  do not equate saved/locally verified state with peer reachability.
- Confirm a planned host/prerequisite preparation separately from actual
  Link creation/import. Service interruption and deletion require their
  own specifically identified confirmation. Failed or uncertain actions
  return to an actionable recovery path, not silent retry.
- Use semantic color plus readable text; show one primary next action and
  optional detail. Align for narrow and wide terminals, but never wrap,
  truncate, color-inject or log exact IDs, commands or sensitive handoffs.
- An explicitly started local canonical installer operation must keep its
  complete operational stdout/stderr visible to the administrator; a concise
  stage/reason/exit summary supplements rather than replaces these details.
  Keep genuine protected Link credentials out of generic machine/status output.
  Preserve the attached terminal's TERM and the optional presence of
  NO_COLOR (including empty values) through root/non-root post-install
  menu redraw, without inheriting arbitrary shell startup hooks into
  privileged installer execution.
- Keep the interface usable with `NO_COLOR` (no styling, but normal TTY
  redraw), `TERM=dumb` (no ANSI), `STL_NO_CLEAR=1` (append-only view), and
  redirected streams (no ANSI); machine output must never depend on terminal
  colors, screen redraw, prose or prompt order.
- Menu actions never independently allocate addresses, install packages,
  own services, commit State, or rewrite firewall/routes; they delegate
  to the existing installer/Engine and trust boundaries.

## 14. Extensibility and complexity budget

Standalone terminal and external machine consumers share one Link
identity, Engine, backend contracts and resource lifecycle. The
public versioned CLI/JSON boundary is preferred for external
integration; internal Go types must not become an accidental public
API. A future in-process API, userspace carrier or daemon needs
demonstrated consumer value and its own compatibility/performance
evidence, not speculative infrastructure.

The current `Link` selects a native backend and one of its supported
encapsulations; it has no independent Carrier selection or generic
composition API. Native GRE emits IP protocol 47; GRE/IPIP FOU/GUE
require exact underlay endpoints, UDP ports and a resolved device, so
they cannot be assumed to work unchanged through a stream/WSS relay.
A Carrier does not by itself supply an authenticated private-IP Link.
For any proposed composition, first verify IP/UDP/stream framing,
dial/listen endpoint roles, required security, overhead/MTU, per-Link
resource claims, restart and owned rollback. Keep physical underlay
addresses, any future local Carrier endpoint and private Link Addresses
distinct. Add only a justified adapter to the existing Engine/Backend,
without a compulsory WireGuard/WSS combination or speculative cross-product
of backend/Carrier pairings. Future priorities and Owner gates belong in
[Issue #142](https://github.com/ach1992/simple-tun-link/issues/142);
a generic Native-Backend/Carrier compatibility matrix is **not**
shipped as an arbitrary CLI combination. The separately managed
**WireGuard-over-WSS** path has shipped since Stable v0.1.10 and is
documented below; it does not establish general Carrier composition
or imply that additional research Carriers are available.

### Approved direction: lean L3 Provider and Carrier composition

The Owner selected the **lean composition** direction for the next
implementation phase ([Issue #142](https://github.com/ach1992/simple-tun-link/issues/142)).
The existing Engine, Link identity and backend transaction remain the only
authority for state, locking, resource claims, Apply/Verify, rollback and
reboot restore. Provider and Carrier are **separate compatibility concerns**,
not necessarily separate OS processes or a new public framework. The native
backend path must have zero helper/data-plane overhead.

A first internal, secret-free `internal/composition` path planner records:
- actual physical `Underlay`, private `LinkAddresses`, and (only when
  justified) a **different** local loopback UDP endpoint;
- exact outer payload framing and role; an outer transport supporting UDP
  does **not** imply the kernel GRE/IPIP FOU/GUE endpoint/source contracts
  are compatible with its forwarding semantics;
- one explicitly supported experimental WSS+kernel-WireGuard combination,
  with either physical-IP SAN or exact DNS certificate identity, separate
  dial/listen roles, per-Link TLS identity and deterministic per-Link resource
  reservations. All other WSS/backend combinations fail closed.
- the internal, non-runnable `ValidateWSSPeerPair` check verifies that two
  independently valid endpoint plans have reciprocal physical/private
  addresses, WireGuard peer keys and UDP ports, one dial/listen role, and the
  same exact WSS TCP endpoint and selected TLS name. WSS-only path
  validation also rejects private IPv4 routes overlapping loopback, link-local
  and other locally reserved ranges (without requiring RFC1918); it leaves
  Native address validation unchanged. The peer check intentionally does not
  claim support for a translated/NAT peer address, validate private
  credential matching, inspect host resources or establish a live Link.
  A future public pairing version must not treat this check as sufficient
  evidence to activate a Carrier.

The `internal/carrier/wss` adapter renders a restricted wstunnel invocation
and an exact per-Link protected bearer-token/path-to-loopback-WG-UDP
policy. The established default requires mTLS; opt-in `public_tls` omits
client-certificate exchange at TLS admission and supplies an exact explicit
Upgrade path while retaining server CA/SAN validation and bearer/ACL checks.
Both peers must select the same mode; an existing Link cannot silently
change its authentication mode. The pinned upstream is real HTTP/1.1 WSS
(or HTTP/2 tunnel), but ordinary HTTP(S) GET is answered with 400, not an
HTML site. This is an explicit Helper limitation, not a Chrome ClientHello
claim, and no unrelated TCP decoy or new daemon is created. **Security boundary:** wstunnel v11.0.0 extracts the mTLS client
certificate CN only when it is present; a certificate with no parseable
CN can explicitly request another HTTP upgrade path. Therefore
`!PathPrefix` by itself is **not certificate identity authorization**.
The default mTLS contract is **both** valid client-CA mTLS **and** possession
of an independent randomly generated 256-bit authorization token scoped
to the Link. In opt-in public-TLS mode no client certificate is required;
the exact protected token and Link path must be accepted in the genuine
WebSocket Upgrade before opening the restricted WG UDP destination. The server additionally checks the exact link path and
permitted UDP/loopback destination. The CN check is defense in depth
when present, **not** sufficient or guaranteed alone. A trusted
certificate without CN that possesses the correct per-Link bearer can
still authenticate under this explicit model; no promise of strict
certificate-leaf CN pinning is made for upstream v11. This contract
must be independently reviewed before a runnable Carrier is admitted.

The client reads its `authorization-headers` from a verified private
0600 per-Link file using `--http-headers-file`; it never includes the
token in the process argv or environment. The server's generated
`restrictions.yaml` **contains the private token** and must remain a
protected 0600 secret; its bytes must never be logged, exposed in
normal diagnostics or checked into the repository. Only a publicly known
**test-only** bearer appears in the committed golden-policy fixture.
Upstream wstunnel v11 prints restriction rules (server) and authorization
HTTP headers (client) at DEBUG/TRACE, so such verbosity is **unsafe** with
this bearer-backed policy. Both generated invocations pin the explicit
global `--log-lvl INFO` flag, which takes precedence over an inherited
`RUST_LOG=DEBUG`; normal operational INFO/WARN/ERROR remains available.
Future process owners must preserve this flag and may not enable
DEBUG/TRACE unless an independently reviewed upstream patch or redaction
strategy prevents leaking credentials. Protecting both credential files
remains mandatory: log filtering cannot replace file permissions.
Issuance, peer exchange, token rotation and revocation are future
Carrier runtime gates, not implemented or authorized here.

The adapter also provides **read-only**, fail-closed local checks:
no-symlink per-Link TLS credential inspection under
`$stateRoot/credentials/wss/<LinkID>/` (private 0700 directories,
singly linked 0600 CA/cert/key **and bearer files**, valid CA/leaf
certificate usage including digital signatures and exact selected SAN),
and no-symlink pinned executable hash/owner/inode inspection.
The caller must supply a separately approved upstream SHA-256 and
revalidate the exact objects before actually starting the helper; file
inspection alone proves neither a peer's trust decision nor executable
lifecycle ownership.

An **opt-in disposable namespace acceptance**
(`scripts/e2e/wss-v11-compat.sh`) checks the real upstream
`wstunnel v11.0.0` executable on Linux x86_64 against a pinned hash,
using the renderer's exact committed server-policy fixture. The
runner checks binary identity and a new user+network namespace before
**any** private network modification, including when directly invoked
through its internal entrypoint. It tests a permitted UDP echo and
denies a foreign client CN (even with the correct bearer), an untrusted
client CA, a different remote UDP port, an untrusted server CA,
TCP forwarding, and a trusted-CA no-CN certificate that explicitly
forges the authorized path **without the valid Link bearer**;
a trusted missing-CN certificate **with** the valid bearer is a positive
check of the explicitly narrower authorization contract. Client denials
are isolated from unrelated retries, and the runner asserts that inherited
`RUST_LOG=DEBUG` does **not** leak the public test bearer to helper logs.
This is upstream helper/Policy compatibility evidence **only**, not
an STL-managed WireGuard Link or a multi-host throughput result.

A separate **non-runnable WSS-only kernel UDP ingress design gate** in
`internal/linux/wss_wg_ingress.go` produces a single exact nftables
`inet` table/hook/drop-rule transaction per Link and verifies the complete
table/chain/rule structure from `nft -j list table`. The guard denies
non-loopback IPv4/IPv6 packets to the selected kernel WireGuard UDP listen
port, before ordinary filter priority, while retaining the normal host
policy for all other traffic. Unlike an appended iptables DROP, its
separate early-priority hook cannot be bypassed merely by a pre-existing
filter-chain ACCEPT. Table and chain use **exclusive nft `create`
semantics in the same atomic batch**: a pre-existing same-name foreign
nft table must cause the whole batch to fail without modifying it,
regardless of a prior absence check. The table name and public
comment are **collision markers, not ownership proofs**; a matching
on-disk name or readback cannot authorize adoption, deletion, or
runtime activation.

A separate **non-runnable, read-only host coexistence probe** in
`internal/linux/wss_wg_host_coexistence.go` uses bounded direct command
readbacks (`nft -j list ruleset`, the IPv4/IPv6 iptables backend versions,
and both legacy iptables-save inventories). It refuses same-name nft table
collisions, unverified foreign prerouting/ingress or equal/earlier input hooks,
unknown nft objects/flowtables, active legacy chains/policies, mixed
frontends and incomplete readbacks. It rejects duplicate ASCII JSON member
names and ASCII case aliases at every nesting level, and non-ASCII member
identifiers fail closed before Go JSON decoding (Unicode-folded struct field
aliases cannot conceal rule evidence). UTF-8 JSON *values* remain supported.
It requires one valid nft metadata object (JSON schema version 1); a
canonical metadata-only empty ruleset is valid.
For IPv4/IPv6/inet accept-policy NAT prerouting, the shared WSS/QUIC
verifier checks the entire reachable chain graph. It accepts understood
read-only predicates, counters and control flow, and only destination NAT
whose preceding protocol/port predicates exclude every protected listener
UDP port (including attested siblings). This includes ordinary iptables-nft
addrtype and DNAT compatibility expressions with independently disjoint
predicates. Names such as DOCKER confer no trust. Cycles, unknown expressions,
overlapping translations, and other active pre-guard hooks remain rejected.
The non-loopback DROP is unchanged; this is snapshot compatibility, not a
guarantee about future firewall changes or general Docker availability.
Runner errors expose only fixed stages and recognized sanitized status
categories, never arbitrary runner output. A conventional later-priority
iptables-nft INPUT `ACCEPT` does not by itself override the earlier DROP.
The disposable real-kernel-WG lab also checks live full-ruleset admission,
foreign early-hook rejection and subsequent recovery inside its own namespace.
This is **point-in-time compatibility evidence only**, not effective host
admission: neither the host-wide snapshot nor a successful read-only probe
provides atomicity against later firewall changes, exclusive WG-port or
nft ownership, legacy-policy proof when inspection is denied, a durable
journal, crash compensation or permission to apply a guard. A future
runnable Engine integration must evaluate real host ownership and rule drift
under the proper locks; ambiguous mixed firewalls remain blocked.

An explicitly opt-in, rootless **disposable namespace** test
(`scripts/e2e/wss-wg-ingress-netns.sh`) executes the same unit-tested
nft batch beside a real kernel WireGuard UDP listener. The outer
launcher records its user/network namespaces and a private random
guard; internal `--isolated` entry requires that evidence and a
separate mapped-root user/network namespace before any host effect.
The lab deliberately collides with a foreign same-name table/chain
inside the disposable namespace and verifies exact unchanged objects.
It checks IPv4/IPv6 ingress-drop counters with a pre-existing ordinary
ACCEPT and verifies actual nft JSON readback using the Go validator.
This is limited to the tested network namespace/kernel/netfilter
semantics: it does not prove that every host's foreign-prerouting
configuration is compatible, provide an Engine-held ownership lock,
create a durable pre-effect journal, secure crash rollback, or prove
a two-peer authenticated WG handshake. Do not enable it on a
physical/production host or wire it into the Engine before the
remaining security, restore and authorization gates below.

The adapter still does **not** provision TLS credentials, start services
or enable a Carrier in the public Link schema. Current shipped/native
Link behavior is unchanged; staging is intentionally not runnable as
an STL-managed WSS Link until these non-optional steps pass:

1. Use a verified, pinned/offline-capable helper and a protected per-Link
   TLS and per-Link bearer issuance/rotation/trust store; verify exact
   server SAN/IP, TLS certificate chains, bearer pairing/revocation
   and strict destination allowlist before activation. Explicitly
   evaluate the narrowed bearer+mTLS identity model before release.
2. Make a composed **one-Link** backend plan own helper process/unit,
   private files, dedicated TCP/UDP listeners, kernel WG interface/port,
   exact input/firewall isolation, MTU and crash-recovery evidence. The
   passive `linux.TCPListenerProbe` reserves TCP ports host-wide; socket
   vacancy or a deterministic pathname alone is not ownership.
3. Enforce isolation of kernel WG's public UDP listen socket; setting the
   WireGuard peer to loopback does **not** bind its kernel socket to
   loopback. Preserve other services, rules, default routes and native
   WireGuard's existing scoped physical admission behavior.
4. Extend State/pairing/machine input only with explicit versioned
   compatibility and secret-safe peer handoff; old executables must never
   interpret a composed Link as native WG. A new State/Quick Link schema
   is **not** implemented or published at this stage.
5. Prove real two-peer private IP and process/boot recovery in disposable
   test environments, negative security/foreign-resource cases and exact
   loss/MTU/performance; independently authorize any physical-host trial,
   main merge and release. Standalone WSS+WG field evidence is a reference,
   **not** STL-managed Carrier acceptance.

Future WG+Paqet or other provider/Carrier pairs must pass equivalent
source, framing, underlay/security and lifecycle checks before admission.
No compulsory WireGuard/WSS pipeline, universal plugin ABI, second Engine,
generic TUN loop, automatic failover or new GOST integration is introduced.

Prefer shared small interfaces, standard-library primitives and
native Linux integration where they improve correctness or measured
performance. Avoid alternate Link managers, a generic plugin
framework, global polling services or a central database absent
a concrete accepted need. The lasting product principles and
non-goals belong in [PROJECT-SPEC.md](PROJECT-SPEC.md).

## 15. Runtime portability and operator observability

### Conditional native-exclusive IPsec

All supported IPsec Links share a **single STL-owned**
native-exclusive strongSwan service with individually owned
per-Link IKEv2/XFRM identities. The Engine never takes over a
foreign VICI namespace or uses bulk unload/reload of arbitrary
credentials and connections.

Admission must independently prove protected config/service
publication origin, actual effective systemd unit, trusted active
process/executable, protected VICI peer, safe effective logging,
IKE UDP port ownership and unambiguous kernel/XFRM resources;
all observations are rechecked under the correct Engine locks
before effectful changes. Unknown or foreign prerequisites block
**IPsec only**, leaving GRE/IPIP/WireGuard usable. No positive
doctor check alone proves encrypted peer packets.

Signed package/service preparation has its own scoped approval.
A verified **pre-existing official distro**
`strongswan.service` requires the *separate* exact
`STOP strongswan.service` consent, disruption warning and
fresh eligibility proof; generic `PREPARE` never authorizes
stopping foreign/unknown daemons. An unverified or partially
committed XFRM/VICI mutation stays journaled for exact-owned
reconciliation; missing original ifindex is not permission
to delete a similarly named interface.

The [IPsec runtime ADR](decisions/ADR-0005-scoped-vici-ipsec.md)
owns the rationale and consent trade-off;
[SECURITY.md](SECURITY.md) owns precise protective rules.
The [IPsec E2E runbook](operations/IPSEC-REAL-E2E.md) owns
reproduction and bounded evidence.

### Shared observations and error contracts

Every backend and CLI/menu workflow projects from a consistent result
model, without creating per-screen diagnostic or logging engines:

- Human-readable outcome: **what happened**, confirmed/unknown state, the
  specific safe reason, affected scope and one actionable next step.
- Machine-readable outcome: stable reason/error codes, versioned schema,
  deterministic exit behavior and redacted optional evidence. Evolve public
  contracts through explicit compatibility/versioning decisions.
- Correlation: safe operation, Link ID, backend, lifecycle stage, elapsed
  time and outcome. Sensitive handoffs, private keys/PSKs, daemon frames,
  raw command output and unvalidated paths never become logs or support
  payloads.
- `status` and `doctor` inspect, never mutate. `diagnose` may send
  explicitly requested bounded probes, never secretly repair. Real
  observed peer traffic, local interface identity and a successful
  restore are separately reportable facts.
- Keep `--json` stdout machine-only; optional support detail must remain
  secret-safe and may not corrupt the structured response. Add a logging
  daemon, database or retention machinery only when justified by an owned
  runtime requirement.

## Managed WireGuard over QUIC

The `wireguard-quic` carrier composes **native kernel WireGuard** with the
optional, exact-SHA256-pinned upstream Hysteria **app/v2.13.0**. One public
Link has `Encapsulation=udp`, public `WireGuardOptions` and comparable,
endpoint-local `QUICOptions`. The existing Engine remains the sole authority
for locks, State, resource claims, Apply/Verify, rollback and restoration.
There is no independent Link manager, packet engine, carrier fallback or
runtime plugin ABI. Source implementation, published release and installed
physical-host acceptance remain separate evidence in Issue #142.

### Exact topology and credentials

`composition.QUICHostPlanForLink` separates the physical QUIC UDP endpoint,
private Link IPv4 routes and kernel WireGuard's local forwarding endpoint.
The **Dial** role reaches the peer's physical UDP listener and exposes one
`127.0.0.1` UDP forwarder. Only that loopback address becomes its configured
WG peer endpoint. The **Listen** role binds its explicit physical IPv4/UDP
endpoint and starts WG without an invented static physical peer endpoint;
authenticated loopback packets establish WG roaming state.

Both roles reserve their own kernel WG UDP port and local helper socket.
The remote physical UDP destination and remote WG destination are not local
port reservations. Physical and private routes must not overlap, private
routes cannot capture loopback or reserved local-only ranges, and exact
reciprocal peer keys, ports, roles and TLS identity are checked before
pairing. The same peer pair can have multiple independent Links with distinct
resource identities. Existing native/WSS/IPsec collisions still apply.

The managed helper configuration always enforces TLS 1.3 server verification,
an independent per-Link 256-bit Hysteria password and the exact loopback WG
destination; its ACL ends with deny-all. Traditional Plain and Salamander
require distinct client-CA mTLS. Explicit **Plain + public HTTP/3** instead
uses the official pinned helper's real UDP/H3 string masquerade **on the same
QUIC endpoint**, without a TLS client certificate, while Hysteria password
and kernel-WireGuard peer authorization still gate private forwarding. This
mode adds neither a separate TCP HTTPS site nor a general-purpose proxy; it
cannot be combined with Salamander. IP SAN remains supported; the per-Link
private server CA is not a publicly browser-trusted certificate. A real H3
response does not prove Chrome-equivalent ClientHello or network reachability. Ephemeral CA signing keys are never exported or
persisted; each peer receives only its own leaf key and peer trust anchor.

The public mode is explicit: empty internal `QUICOptions.Obfuscation` is
Plain; `salamander` selects only the pinned upstream's supported Salamander
wrapper. New public input may spell Plain as `plain` and normalizes it before
identity checks. Both peers must agree on the packet mode and public HTTP/3 choice. A fresh independent
256-bit obfuscation secret is generated for Salamander; it is never reused
from the bearer or TLS material. Old Plain configuration bytes, file sets
and generation identities remain unchanged. Mode or public HTTP/3 authorization changes require a fresh paired Link,
not an in-place configuration edit or automatic fallback.

Role-specific material lives below
`$stateRoot/credentials/quic/<LinkID>/`: four protected credential files
for Plain, a fifth `obfs-secret` credential for Salamander, and in both modes
`helper.json` plus a nonce-bound generation receipt. The existing descriptor-
relative private store enforces 0700 directories, single-link 0600 regular
files, no symlink traversal and no replacement of existing material. The
WG private key stays in the existing per-Link KeyStore. Public State contains
fingerprints and original file identity, never keys, bearer, obfuscation
secret or receiver handoff bytes. A sensitive receiver offer has its own explicit schema and
cannot be interpreted by native or WSS pairing readers.

### Canonical transaction and original-generation provenance

Persisted **State v6** adds the explicit obfuscation/material identity to
managed QUIC, whose generation and completion metadata were introduced in
State v5. Valid v1–v5 State remains readable under its existing migration
rules without a read-time write. A document at version 5 or older cannot
graft `obfuscation` or `obfuscation_sha256`, even as an empty field, into
Links, plans, generations, operations or receipts. Existing Plain material
and generation identities remain valid; later successful State mutations
write v6. Binary-only downgrade to a pre-v6 reader cannot manage a retained
v6 snapshot. The canonical maintenance path permits only the verified
**canonical two-field empty v6 → v5** transition for **v0.1.17**; any Link,
journal, receipt, extra member or ambiguity refuses that transition.

Creator and private offer schema v2 plus desired input schema v5 expose the
new mode. Frozen creator/offer v1 and desired v4 remain Plain-only. These
versions are independent of State and public response schemas.

A fresh managed Ensure follows the existing Engine transaction:

1. Inspect and plan public identities; hold maintenance, Link and resource
   locks, reload State, and reject conflicting saved, pending or live claims.
2. Durably publish the exact versioned managed pre-effect journal before
   writing protected material or dispatching any host effect.
3. Stage and reattest the exact WG/TLS/bearer/optional-obfuscation/config
   generation. A sender's
   optional protected handoff publication occurs after local material is
   durable and before first host Apply. Retain executable/material witnesses
   through final verification and State publication.
4. Verify host capability, original ownership and firewall coexistence;
   create the scoped non-loopback WG UDP DROP guard before a WG listener;
   exclusively create, tag and configure the original native WG interface;
   start only the exact admitted per-Link helper.
5. Verify the complete concurrent guard, kernel and helper state, publish the
   existing restore-unit contract, then atomically commit Link ownership and
   generation provenance while consuming only the exact managed journal.

A committed `QUICGeneration` binds the creation origin, stable material
nonce, trusted kernel boot source, network namespace, original WG ifindex,
nft table/chain/rule handles, protected file generation and pinned executable.
Every later operation combines that positive canonical provenance with
fresh complete resource checks. A matching name, nonce, ifindex, handle,
receipt, public key or current shape **alone** never grants adoption,
recreation, deletion or journal clearance. The documented local-root trust
boundary is unchanged: STL does not prove invisible history against a
malicious administrator able to rewrite protected State and forge kernel
objects. Retained descriptors prevent ordinary inode recycling within their
scope; they do not freeze privileged in-place writes.

Errors after possible host dispatch preserve uncertainty. Cancellation,
missing observations or a failed command are not proof that no effect
occurred. Dependency rollback stops at the first uncertain upper layer,
retaining lower WG ingress protection and the durable journal. A State
publication error is reconciled against the visible exact snapshot before
any compensation; it is never blindly treated as an uncommitted operation.

### Helper lifetime and useful observation

Managed units use a durable, fixed canonical Hysteria path, exact protected
config, `Type=exec`, the approved minimal environment and explicit sandbox
properties, with `Restart=on-failure`. Their identity is bound to the
committed generation. Startup and controlled restart reattest the pinned
executable, exact unit/argv/security policy and current process identity.
A pidfd and original invocation observation remain held through the composed
transaction; releasing read-only descriptors never stops a service.

Foreign executable hooks, aliases/drop-ins, incoming activation relationships,
unsafe environment and ambiguous readback block mutation. Incoming `Upholds`
is checked explicitly: supported systemd 249/250 use the complete trusted
manager dump, while newer managers must expose the expected empty effective
properties. Shared parsing does not weaken the separate IPsec STOP policy.
A newly loaded name or a historical process receipt cannot authorize Stop.

Managed helper output uses the existing journal. Its `JOURNAL_STREAM`
identity must match the actual process output descriptor; an arbitrary extra
environment variable is not accepted. Read-only diagnostic evidence is
bounded and attributed by trusted boot, unit and invocation metadata. Only
recognized safe events and process/exit facts enter public reports; raw
journal messages, remote error strings, paths, environment and credential
material are not promoted to public output. Typed errors preserve stage,
dispatch/host-mutation uncertainty, State disposition and the next action.
No new generic logging framework is added.

Local status, helper readiness, observed WG handshake/counters and actual
bilateral private traffic remain distinct facts. Read-only inspection never
creates private directories, starts/repairs a service or consumes a journal.
The explicit connection check reuses the common bounded private-Link probe
only after the helper, guard, WG and private route are verified. QUIC path
MTU is not inferred from native WG's fixed encapsulation overhead.

### Remove, restoration and coexistence

Remove verifies and stops the original helper before deleting the exact
owned WG object; only positive original WG termination permits lifting its
guard. The same State commit records the exact material-bound retirement
receipt. Credential retirement requires that receipt and independently
verified resource absence, and refuses replaced or mismatched private files.
External operator-selected receiver copies remain operator-managed.

A missing original in the same kernel generation is not absence proof: a
DOWN WG interface can have moved to another namespace. Ensure, RestoreAll
and Remove preserve the committed owner, reservations, material and remaining
guard in that case. Legitimate post-reboot recreation requires a different,
independently trusted host-kernel generation plus strict current-host
vacancy. Namespace/container restart is not a host reboot. Restoration
retains the intended Link and credential identity, without fresh pairing.
Unresolved operation journals continue to block unsafe replay and empty-
State restore-unit retirement.

Every new managed operation also records its own trusted attempt boot and
source before effects. Explicit `reconcile-quic-cold-boot` requires a later
trusted whole-kernel generation, exact unchanged journal/owner, complete
original material receipt and fresh full current resource vacancy. It only
reads host resources and atomically reconciles State. An interrupted
committed Ensure preserves its owner for ordinary Restore; interrupted
Remove publishes its exact original-extinction receipt; a never-committed
complete attempt gets a distinct immutable abandonment receipt without
invented WG ifindex or guard handles. That Link ID remains reserved forever,
and `retire-quic` can retire only its exact original material. Same-boot
rollback success/local vacancy cannot clear a journal. Partial or changed
material without its complete original receipt remains quarantined even
following a reboot. A source-only journal never enters this route.

WSS and QUIC share strict per-Link early-DROP firewall coexistence admission.
Only protected owner/reservation provenance together with complete expected
live guard structure can exclude a sibling from foreign-hook rejection.
This observational exclusion grants no cleanup or recovery rights. Other
foreign hooks remain untouched and block incompatible activation.

### Earlier source-only APIs remain quarantined

`PrepareQUICCrash`, `StageQUICCrashMaterials`, `quicwgkey.StageInitial`,
`quicguard.StageOriginal`, `quicwgorigin.StageOriginal` and
`quichelper.StartOriginal` retain their bounded source-only contracts.
Historical operations lack the managed discriminant; neither a matching
birth receipt nor a later managed caller can promote or consume them.
Their exclusive original CREATE/start receipts describe bounded creation
consistency, not continuing lifetime, configuration, recovery or retirement
authority. Initial WG remains DOWN/unconfigured in that separate API.
The source-only helper's held `/proc/<creator>/fd/N` launch path is historical
first-start evidence and is never reused as a managed restart executable.

### Acceptance boundaries

The existing pinned-helper loopback test proves authenticated local QUIC
and byte-identical UDP, including explicit bad-bearer, wrong-client-CA and
forbidden-destination failures. The earlier `quic-wg-private-l3.sh` laboratory
proves standalone real WG/nft/Hysteria traffic, not managed Engine behavior.
Managed acceptance must instead invoke Create/import/Ensure/status/diagnose/
restore/remove in separate CLI processes, carry bilateral private ICMP/TCP/
UDP, exercise independent same-peer Links and existing backend siblings,
and verify failure/quarantine/retirement behavior.

A rootless kernel laboratory with a manager shim is explicitly limited to
that environment. Real PID1 systemd fixtures, independently booted guests,
changed-kernel reboot restoration, published-artifact installation and
physical two-host WAN/NAT acceptance are distinct evidence. Record exact
candidate/environment results in GitHub; never promote a shim, process start
or standalone packet test into an unobserved delivery claim.

## WireGuard over WSS (implemented in Stable v0.1.10+)

One canonical Link identity has Backend wireguard-wss (never Native WG
fallback), Encapsulation UDP, WireGuardOptions and endpoint-local WSSOptions.
Composition derives precisely WSS over kernel WireGuard, rejecting unsupported
Carriers. The existing Engine locks, versioned desired State and resource claims
govern all effects. The WSS Backend applies in dependency order:
admit pinned helper/selected TLS mode + firewall coexistence → create private
nft kernel-WG UDP ingress guard → create owner-tagged WG Interface →
start one owner-scoped systemd WSS helper → verify complete host firewall,
exact systemd sandbox/restart properties and original TLS/bearer fingerprints
→ commit Link State and consume the exact pre-effect journal.
Dispatched nft/systemd errors are treated as potentially effectful:
the journal stays durable, and WG ingress protection is not rolled back
while an uncertain dependent helper could remain live. Remove performs the reverse, records the exact issued TLS/bearer
material hashes in its private-key retirement receipt **in the same
State commit**, and securely retires
protected Link-local TLS/bearer/WG credentials after separate host-absence
proof. A crash before a completed receipt requires owner-scoped recovery;
no foreign adoption or generic host cleanup is permitted.

### Dialer restart packet wakeup (Stable v0.1.12+)

An upstream wstunnel v11 UDP listener creates a WSS forwarding session only
when a UDP datagram arrives from its local kernel-WireGuard peer. After the
**dialer** helper is restarted externally, an otherwise idle WireGuard peer
may send nothing until the next configured keepalive. An observed v0.1.10
physical restart caused 30 missed half-second private probes (~15 seconds);
that measurement does not establish a universal delay or an STL defect.

A newly created managed Dial transient unit attaches a **bounded, best-effort**
`ExecStartPost` ICMP wakeup: eight small probes, 250 ms apart, with a
three-second hard wall-clock deadline (`ping -w 3`), bound to the
exact STL-owned WireGuard interface and sent only toward the selected private
peer Link Address. The command uses no shell, bearer, plaintext secret,
route change, kernel configuration change or continuous worker. The
ignore-failure prefix ensures an offline peer or missing `ping` executable
cannot make the WSS helper enter a restart loop. The authoritative health
check remains real private application traffic; a started helper or executed
probe never proves reconnection. The listener does not initiate this probe.

Unit readback must cross-check the legacy `ExecStartPost` and extended
`ExecStartPostEx` properties: complete path/argv, exactly `ignore-failure`
with no privileged, shell or environment-expansion modifiers. The main helper's
`ExecStartEx` must also have an empty execution-flag set. The same readback
checks that **all other executable service lifecycle hooks are unset**, including
Condition, StartPre, Reload, ReloadPost (where available), Stop and StopPost,
with their extended forms. A foreign hook cannot authorize managed Stop/Restart.
Verified legacy units with *both* post-start properties absent/empty remain
compatible; contradictory, partial or malformed command readback is foreign.
A rejected ownership gate that dispatches no `systemctl` restart must not
be treated as an ambiguous service mutation. Updating the STL binary alone cannot retrofit a
running legacy transient unit, and must not stop or replace it implicitly.
An owner-authorized, identity-checked helper refresh and real field measurement
are separate operational/acceptance gates. The reviewed source passed two
actual DE Dial helper-only restart trials on the original managed IR↔DE pair
([Issue #93](https://github.com/ach1992/simple-tun-link/issues/93#issuecomment-6454853897));
this does not prove every installation or reboot. No
zero-downtime claim or automatic Live-Link migration is implied.

### Ordinary committed WSS original-generation lifecycle (Stable v0.1.10+)

A committed WSS Link now durably records the **original host-kernel
Boot ID plus trusted source version** (`wss_kernel_boot_id`,
`wss_kernel_boot_source`) only when a NEW original WG generation was
actually created and verified during Ensure and the native host's initial
PID namespace and unshadowed procfs can be attested. A successful no-op
Ensure, or a sidecar-only repair with the original WG still visible, must
NEVER rewrite or retroactively promote a legacy/untrusted birth record,
even when today's host Boot ID is trusted. The result's `changed:false`
therefore never hides a promotion of future kernel-extinction authority.
In an untrusted container/unsupported host the fields remain absent. Such records are readable and an existing fully
attested visible original can still be managed, but a locally MISSING
original cannot authorize ordinary recreation/RestoreAll/Remove until an
independently verified generation transition is available.

Neither missing original WireGuard in the source namespace nor an absent
birthplace UDP socket (even with nft guard and helper externally deleted
BEFORE Remove) proves old-kernel extinction: a moved **DOWN** WG may remain
live in a second namespace and later reactivate. Ordinary committed Ensure,
RestoreAll and Remove therefore fail closed on a missing original unless
both the recorded and current kernel generations come from the trusted
host source and are DIFFERENT, and fresh strict global/current-namespace
vacancy proves no replacement, helper or guard is present. Same-boot and
legacy-unstamped cases retain the original Link, claims, private identities
and any existing guard without creating a journal or receipt.

A successful ordinary Remove may publish its fingerprint-bound receipt
ONLY after (a) deleting the exact nonce/ifindex original in that same
transaction or (b) proving trusted host-kernel generation extinction and
complete current-host vacancy. The versioned, durable receipt records
`wss_original_termination`: exact-ifindex deletion or trusted kernel
extinction (scoped crash compensation is a third, separately authenticated
recovery proof). Legacy WSS receipts without this field remain readable
but are INELIGIBLE for credential retirement, even when `wg`, `ss` and
nft inventory appear empty. Receipt-bound retirement rechecks the original
private files and host absence independently; root-level State tampering is
outside the declared privilege boundary. The kernel-generation witness
NEVER authorizes deleting an nft guard or unowned current-boot object.

Original-object crash compensation of a committed repair can delete the
original nonce-tagged WG while retaining its committed Link. This is not a
certificate that all possible hidden same-kernel generations are extinct;
without a trusted new host-kernel generation, subsequent ordinary RestoreAll
must refuse to recreate the WG even after its Crash Journal was safely
consumed. The disposable `committed-repair` E2E asserts this denial, while
fresh-Engine/FileStore unit tests prove the positive different-kernel case.

A genuine host reboot admits legitimate original-link RestoreAll only
when the preceding committed Link has valid recorded birth provenance,
the new Boot ID is independently trusted, and all conflicting current-
boot resources are absent. Deterministic Engine tests prove transitions;
rootless namespace tests deliberately cannot authenticate a physical reboot.
Host-local protected State/backups must not be copied to a different
still-active physical host and mistaken for proof the old kernel died.

A quarantined old WSS original must not become a global prohibition
on independently created Links. A NEW WSS Link with distinct Link ID,
fresh protected WG/WSS identities, distinct exclusive UDP/TCP/forward
ports, private Link addresses/subnet and per-Link host claims can use
the unchanged canonical Engine transaction and secure peer handoff
without a host reboot. Normal locks and committed/journal reservation
conflict checks still reject any reused original resources; the old
Link/journal and credentials remain untouched. The additive read-only
`plan-wss-replacement` CLI reports this operator workflow and
classifies uncommitted or committed crash journals, without attesting
hidden-original deletion or proving bilateral traffic. After an
independent WSS peer pair is committed and manually verified on both
hosts, `supersede-wss` requires explicit old-ID confirmation and
atomically marks the ORIGINAL committed State with a durable
`wss_superseded_by` successor ID. The original record, claims, boot
provenance, private issuance and any crash journal are retained.
The marker cannot be silently cleared or retargeted; subsequent
RestoreAll, RestorePersisted and ordinary Ensure fail/skip closed
rather than resurrecting the original in a new kernel generation.
The machine result reports `quarantined_old` and does not claim
a deleted original or verified peer traffic. Authorized original
compensation and receipt-bound retirement remain separate.
This does not create a second Link controller or auto-switch consumer
routes.

### R2 — durable WSS pre-effect crash quarantine (shipped in Stable v0.1.10+)

The canonical Engine prepares a secret-free `wss_crash_operations`
record (introduced in State v4 and preserved in v5), after final resource-lock admission and **before**
calling the WSS Backend Apply. It stores the endpoint-local public Link,
operation, random nonce, prior-commit flag, and complete planned resource
claims. This is a **reservation/quarantine**, not proof of nft/kernel/systemd
ownership and not authorization to delete a named object.

Journal publication and fsync must succeed before the first host effect.
Since v0.1.13, the WSS journal writer also takes
the existing shared restore-persistence lock **after** maintenance, Link
and resource locks and holds it through durable State publication, just
like the source-only QUIC journal. This prevents last-Link Remove or
empty-State RestoreAll from deleting an existing owned reboot unit based
on a snapshot predating an unresolved WSS journal. The restore lock is
released before backend Apply; unrelated Links remain independent. This
synchronization correction is not part of the installed Stable v0.1.12.
Successful Ensure/Pause/Remove consumes the *exact* record in the same atomic
State commit as the Link change. Crash/failed compensation/unknown host
state retains the journal, blocks automatic Link replay and reserves
resources from other Links. Restore may continue independent,
non-conflicting Links; an empty State with a pending journal must not
remove the host restore unit.

`stl link reconcile-wss-vacant ID --confirm ID` is restricted to an
uncommitted initial Ensure. It locks the same resources and refreshes
the exact transaction but **cannot clear an uncertain original** using
only namespace-local absence. A transaction-scoped deletion witness or
trusted, explicitly armed cold-boot generation transition is required;
without one this read-only mode fails closed and preserves the journal.
It **never** modifies host objects, deletes secrets or adopts name-
matched objects.

A separately confirmed `stl link reconcile-wss-removed ID --confirm ID`
may finalize a committed Remove only with the exact original Link,
immutable owner claims, original credential fingerprints, intact pre-effect
journal AND positive original-generation termination evidence. Absence
of nft guard, kernel WG, loaded helper and original public key/listener
is necessary but never independently sufficient. An ordinary separate
process has lost any transaction-local original-index deletion witness;
this command therefore refuses source-local vacancy as retirement authority.
The Owner-gated armed cold-boot or verified `reconcile-wss-original`
compensation paths provide distinct positive recovery routes. No host
file/service/kernel resource is mutated by the read-only vacancy command;
`retire-wss` additionally checks the durable receipt's positive proof and
original file SHA-256 identities.

Retained managed WSS and QUIC local activation share the native index-pinned WG
administrative primitive, not a second supervisor or independent State.
Pause collects the exact helper before WG down, retains the guard, live MTU
and protected issuance. Missing protection on a surviving original requires
guard-only admission and verified restoration; failure after quiescence
preserves the journal rather than re-enabling an unguarded original.
Verified old-kernel absence remains distinct. Resume/Restart verifies
guard/ports (including the released helper UDP endpoint)
before WG up and starts the helper last. The existing journal binds the
original ifindex and prior paused intent before effects. Failed initial
publication forbids Apply, preserves the attempted identity for exact
detached readback, and distinguishes a visible matching journal, definite
nonpublication and unresolved publication in typed recovery evidence. Original-object recovery for that
journal kind reuses the same plan/validate/apply/verify path to restore saved
intent, quiescing a superseded WSS original instead of reactivating it.
QUIC extends its existing managed-operation journal with prior paused
intent and retained-provider identity. The current kernel boot, namespace,
ifindex, origin/material nonces, protected-file and executable identity
remain exact. Independently attested handles may change only for a guard
created in the current journal-bound scope; unknown replacement guards
are not adopted. Both carrier recovery paths consume only the exact journal after readback and does not delete the
provider, ingress guard or credentials. Existing creation/removal and
trusted kernel-extinction proof remain separate. This does not claim
atomic exclusion of arbitrary concurrent privileged host mutations.

The Stable WSS recovery flow includes explicitly confirmed original-object
recovery without changing ordinary Link automatic replay:
- `reconcile-wss-repair-vacant` verifies the committed Link, original
  private-file contents, locked resource claims and complete host
  vacancy. Only its committed Ensure journal is consumed; desired State
  and original ownership remain intact. For LEGACY committed originals
  without trusted birth generation, journal-only repair vacancy cannot
  authorize a subsequent RestoreAll. It must keep the journal for the
  separately armed manual cold-boot route instead of silently clearing
  the only viable recovery checkpoint.
- `reconcile-wss-original` derives original host nonce from the initial
  journal or committed Link, separate from fresh repair/Remove journal
  transaction nonce. nft rule and transient systemd description bind
  to this original identity. An exclusive kernel WG create uses a 70-bit
  nonce-derived staging name first, then sets the alias BY IFINDEX and
  renames: this avoids a bare public-name creation window. Because Linux
  does not atomically publish IFLA_IFALIAS on initial WG NEWLINK, the nonce-
  derived name ALONE cannot attest pre-alias ownership. An unmarked staging
  object is always quarantined with its ingress guard and journal; STL cannot
  delete it by guessed name, even if it might be the original creation.
- Under canonical Engine locks, identity readback gates the exact
  original helper, kernel interface and guard in that order.
  **Network namespace-local** WG interface/key/listen-port inventories
  alone are NOT host-global evidence. A WG interface can move to another
  namespace but retain a UDP socket in its original birthplace
  namespace; when the moved WG is DOWN, even that socket vanishes
  until the interface is raised elsewhere. Thus every nft guard
  deletion must additionally have a fresh, same-transaction witness
  of a successfully deleted **exact original nonce-tagged WG ifindex**,
  and complete UDP socket enumeration in the guarded birthplace
  namespace must still show no listener at the protected port.
  Empty WG/UDP inventories cannot mint a deletion witness after
  a crash. Original Crash Journal and credentials therefore remain
  quarantined if that witness was lost; this is a deliberate safety
  limitation, including guard-only or post-deletion crash windows,
  rather than fabricated automatic recovery. Confirmed original
  helper/WG/guard compensation and final strict vacancy precede
  State/journal commit. Committed Remove publishes the original
  retirement receipt; committed repair preserves its Link. When that
  committed original lacks trusted birth provenance, successful positive
  compensation MUST ALSO retain its ORIGINAL crash journal, never turn
  scoped deletion into a claim of full-kernel extinction, and never
  represent journal retention as a completed restore authorization.
  The CLI reports `journal_cleared:false` and
  `manual_cold_boot_required:true`. An independently trusted native
  host may later Arm that exact retained journal, obtain separate
  permission for a full-kernel reboot, and Reconcile into a one-use
  restore authority; untrusted/container origins cannot bypass this gate.

**Durable cold-boot recovery phase:** an explicitly confirmed
`arm-wss-cold-boot` command atomically adds
`cold_boot_armed_from` (the current, kernel-issued UUID) **and**
`cold_boot_source` (`linux-initial-pid-unshadowed-procfs-v1`) to the
original validated WSS pre-effect journal. The versioned source
marker is written only after successful live host-provenance checks;
it is not a cryptographic attestation against a privileged State writer.
It is never a host deletion witness and it cannot be changed after a reboot.
Legacy UUID-only checkpoints remain loadable and preserve reservations,
but CANNOT authorize Reconcile or be automatically re-armed/upgraded.
An independently Owner-authorized full-host kernel reboot terminates
the entire original WG kernel generation across all old network
namespaces, including moved-UP/DOWN devices. Cold-boot admission
requires the **initial host PID namespace and an unshadowed procfs
kernel boot-ID source** at both checkpoint and reconciliation (not
merely a valid UUID); containers, synthetic/bind-mounted boot IDs,
shadowed procfs and unverified mount provenance fail closed. On an
attested different host-kernel boot, `reconcile-wss-cold-boot`
revalidates original journal/committed claims, private issuance
identity, current-kernel helper/guard/WG/UDP absence and exact Boot-ID
change before its atomic State transition. For a committed LEGACY
Ensure/repair lacking original birth provenance, the same atomic
transaction consumes the journal and issues a narrowly scoped
`wss_cold_boot_restore` proof containing the original attested Arm Boot
ID, verified reconciliation Boot ID and v1 source. It does NOT forge the
historical `wss_kernel_boot_*` fields or authorize ordinary Remove.
On a trusted later host generation, missing original WG and complete
current-host vacancy permit ONE new original creation through Engine
Ensure/RestoreAll. The proof is durably marked `spent` IN THE SAME
pre-effect transaction as its fresh crash journal, BEFORE Apply, so a
crash or namespace-migrated new WG cannot use it twice. Verified
successful recreation replaces the spent proof with an honestly
observed NEW original birth Boot ID. An interrupted attempt keeps its
journal and spent proof quarantined; a separately armed, approved
subsequent whole-host reboot is required before retrying the legacy
recovery route. The witness cannot be silently renewed by no-op Ensure,
ordinary reconciliation, local vacancy, or process/container restart.
This path does NOT delete any host objects or retire credentials; a
committed Remove receives an exact immutable retirement receipt.
A container/unit/process restart or a spoofable operator-supplied
boot UUID is not sufficient. If any prerequisite fails, retain
quarantine. Rootless acceptance verifies that a bind-mounted virtual Boot ID
and nested PID namespace CANNOT arm/reconcile or clear crash journals;
positive State transitions use deterministic Engine fakes and are
not physical reboot acceptance. See OPERATOR-RECOVERY.md for Owner consent, affected
namespaces, backups and rollback.

Unverifiable/foreign effects are quarantined, not adopted by name.
Physical systemd/field/ARM64 WSS and independent review remain separate
from isolated executable proof.

For reproducible **36-scenario rootless real-kernel acceptance** on a
disposable amd64 Linux test host with the pinned local fixture already
prepared, run `bash scripts/e2e/wss-managed-wireguard-matrix.sh` from
a clean exact-HEAD checkout as an unprivileged user. It builds the
current tagged test CLI, serially reuses the existing locked namespace
harness, records per-case ignored local logs and prints exact HEAD/TREE.
This is an **opt-in acceptance script**, not a post-install action,
CI requirement or permission to change a physical production host.
The existing fixture/prerequisite admission still applies.

The two R9 cases extend the earlier 33-case suite with the actual
**no-reboot independent replacement** lifecycle: original WSS peer pair,
a simultaneously healthy unrelated STL-managed WSS peer pair, original
WireGuard moved **DOWN** into another isolated namespace while its
committed State, old ingress guard and protected credentials survive, and
denied reuse of its UDP reservation. They create an entirely new
per-Link WSS pair with fresh key and CA issuance and disjoint addresses
and ports. The success case proves genuine bilateral private-IP ICMP/UDP
traffic before separately invoking `supersede-wss` on both endpoints,
then checks old Ensure/status/credential retirement denial, independent
Restore, healthy sibling traffic and exact original resource retention.
The failure case injects an error **after new real helper/WG/guard Apply**,
retains its crash journal, and proves this failed new attempt cannot
supersede the protected old WSS original. The extension also requires
strict host-wide firewall admission of other **fully State-owned,
nonce-verified exact per-Link nft guards**: a foreign, modified or
unclaimed pre-guard hook still fails closed. These are disposable Linux
kernel tests with a systemd **shim**, not physical reboot, field two-host
acceptance, ARM64 WSS dataplane acceptance or automatic failover.

The R10 additional case exercises a **real original pre-commit WG crash**
where the old journal, original kernel WG and nonce-tagged nft guard remain
without any committed old Link. Only a byte-exact verified original journal
and structurally exact DROP-only old guard can coexist with a newly issued,
disjoint WSS peer pair. The new pair carries genuine ICMP and UDP traffic
without clearing the old crash journal/credentials/guard, adopting a foreign
host object, manufacturing a committed old Link or superseding an uncommitted
original. Host-wide firewall filtering never treats journal reservation or
table name by itself as deletion/ownership authority.

The rootless test `STL_WSS_R2_CRASH_TEST=1 bash
scripts/e2e/wss-managed-wireguard-r1.sh` sends SIGKILL after a
**real** nft guard creation and before Go State commit. It proves
durable journal reservation and fail-closed rejection of a guard-only
Crash without an original-kernel deletion witness; it does **not**
claim successful vacancy-only reconciliation or credential retry.
The same harness exercises original tagged partial WG compensation,
end-to-end genuine ICMP/TCP/UDP over WSS in normal Create/Remove,
and migrated WG objects both UP and DOWN via
`STL_WSS_R5_MIGRATED_WG_TEST=active|down` **with** the independently
fenced `STL_WSS_R2_REMOVE_CRASH_TEST=stop`: these R5 scenarios first
create a genuine, fsynced original Remove Crash Journal while the WG
is still visible, then move the surviving original across namespaces.
No synthetic/malformed journal is manufactured for their positive
quarantine checks. Neither namespace-local absence nor temporarily
missing UDP socket alone can retire an nft ingress guard or original
WSS credentials. Two
additional test cases move the committed original WG DOWN before any
ordinary operation, with its helper/guard respectively active or removed
externally before the first Remove. Ordinary Ensure/RestoreAll/Remove/
credential retirement all deny, leaving committed State, original
reservations, private identity and surviving migrated WG unchanged.
The harness uses disposable rootless kernel WireGuard+nft with a
systemd **shim**, not real PID1 reboot or physical two-host recovery.

## Optional MASQUE CONNECT-IP Carrier (private mTLS v0.1.28+, PublicTLS v0.1.29+; Issue #142)

The native MASQUE backend uses **the single Engine**, Link ID, State,
resource locks, owned host-effect journal, rollback and restore.
An opt-in `MASQUE.PublicTLS` mode (default false) authenticates
extended CONNECT-IP at request admission via a protected per-Link
bearer and offers ordinary GET/HEAD on the same TLS listener. Existing
private mTLS behavior is unchanged; the Engine rejects silent in-place
authentication-mode changes. The original exact protected material and
receipt-bound retirement lifecycle governs both modes. The v0.1.37+
`MASQUE.ServerTrust=system` mode is orthogonal to client admission:
operator-owned certificate references are bound locally in the protected
agent config; external chain/key contents are not part of the immutable
generation or retirement inventory. An unbound listener offer cannot
activate until the receiver operator supplies verified local paths.
The existing helper refreshes a validated certificate pair for new TLS
handshakes; no separate certificate issuance or Link controller is added. It accepts a
versioned, explicit IPv4/IPv6 physical source/peer pair and private IPv4
`/32` routes; a root-owned transient per-Link systemd helper runs authenticated
RFC 9484 CONNECT-IP over HTTP/2/TLS/TCP by default; v0.1.37
adds explicit HTTP/3/TLS 1.3/QUIC DATAGRAM over UDP. Transport and socket
protocol claims are bound to the original Link. It does **not** add a second Engine
or replace the WSS/QUIC/WireGuard native pathways. Preview is read-only;
private keys live only in protected materials/handoffs. State holds a digest,
not the private key. The existing read-only Status and bounded private Ping
reuse the canonical reporting and diagnostic contracts, never reporting
verified remote connectivity merely from local service readiness.
The same Engine local-activation transaction controls the original owned
MASQUE transient service definition. A dedicated system-bus client holds a
systemd Unit reference across final ownership readback, the scoped job and
post-job verification (atomic AddRef for creation). A referenced unit is
not normally collected and recreated by another owner; a manager-driven
process restart within that same unit is legitimate. Stop is unit-scoped,
not an atomic InvocationID-conditional API. Exact process/TUN witnesses,
the job result and the definition generation must agree before publication.
Pause verifies quiescence and then collection; Resume/Restart create a
new verified unit from saved claims and protected configuration. Ambiguous
effects retain the original journal. No second supervisor or peer-side
operation is introduced. Concurrent privileged manager/configuration edits
are not an atomic ownership lock; detected reload, disconnect or generation
change invalidates the effect rather than authorizing compensation.

Endpoint-local TX queue intent is separate from peer pairing and protected
credential identity. The unmanaged zero-value policy performs no queue write;
an explicit packet count (including zero) uses the Linux uint32 IFLA_TXQLEN
attribute. The MASQUE helper applies and verifies it on its exclusive TUN
generation before reporting readiness. The managed service command binds the
policy to that definition, so automatic helper recreation reuses the saved
setting without a second supervisor. Unknown kernel readback is not zero.
The Engine's saved-policy edit reuses the selected-Link activation
transaction: active changes recreate the selected helper, while paused edits
preserve vacancy and paused intent. A matching healthy policy is a no-op.
The existing MASQUE pre-effect journal binds the prior and requested queue
policies; reconciliation retains prior intent after verified vacancy.
Compensation restores the prior policy, not uninterrupted sessions or an
unmanaged kernel's previous effective value.

For retained interfaces (GRE/IPIP, L2TPv3, native WireGuard, IPsec, WSS and QUIC), the Engine applies the same saved policy after verifying ownership
and the actual interface generation under the existing resource locks.
A policy-only request retains the prior backend intent for planning and
journal reconciliation; the new policy is published atomically after
readback. Managed WSS/QUIC use the actual attested WireGuard generation;
QUIC readback remains within its protected helper scope. MTU and TX queue reuse the indexed setting transaction, including
uncertain-write readback and guarded compensation. For native adapters
with verified Remove reconstruction, rollback captures the actual live
managed settings rather than recalculating them. Neither path is host-global
tuning or automatic optimization.

Spoof Direct TUN reuses the indexed queue transaction without restarting
its healthy helper or changing its separate adaptive MTU owner. A managed
queue mutation/readback proves the selected original process, executable,
namespace, cgroup and exclusive TUN descriptor. The immutable protected
helper topology is unchanged: startup reads only the committed endpoint-
local queue policy after exact topology matching. A per-Link startup lock
serializes TUN creation with live queue mutation and State publication.
If committed State is unreadable or does not match the verified original,
the helper reports the unavailable local policy and makes no queue write;
the original protected carrier configuration remains usable.
The same exclusive-TUN creation queue/readback helper is used by MASQUE
and Spoof; no new carrier, packet-path logic or background supervisor.

See [MASQUE Carrier](MASQUE-CARRIER.md) and
[Issue #142](https://github.com/ach1992/simple-tun-link/issues/142) for
post-publication two-server acceptance status (not inferred from release).
