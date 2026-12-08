# Operator failure-to-recovery workflow

This guide describes the implemented canonical Engine/CLI behavior for
`stl link ensure`, `import`, `remove` and `restore --all`. Guided menu
operations reuse the same Engine. Read-only `status`, `diagnose`, and
`diagnose --all` provide observations; **none repairs a Link**.

Start with [Diagnostics](DIAGNOSTICS.md) for read-only observations;
apply recovery here only after an operation reports partial/uncertain effects.
Carrier-specific procedures further down are exceptional, not required
for routine Link management.

## What is proven and what remains uncertain

A successful Engine operation (exit 0) has completed the backend's
verify-and-commit flow; `changed:false` means its backend plan needed no
mutation. Neither result proves peer replies, future availability or that a
remote operator accepted the setup link.

Failures of `ensure`, `import`, and `remove` retain the **existing
schema v1** fields `outcome:"unconfirmed"` and
`reconciliation_required:true`, including when the Engine can prove an
early rejection. This is intentional backward compatibility: existing
automation must not reinterpret the old fields. In addition, when a
trusted Engine stage is available, the existing `error` object contains
an optional `evidence` object:

| Evidence field | Values and precise meaning |
| --- | --- |
| `stage` | `preflight`, `inspect`, `plan`, `validate`, `apply`, `verify`, `persistence`, `state_commit`, `persistence_cleanup`, `credential_retirement`, `credential_provision` (or `rollback` for a standalone Engine rollback helper) |
| `host_mutation` | `not_attempted`: this Engine invocation has **not** called a host Apply/persistence publication; `attempted`: a call that may mutate was made, **not proof that anything changed**; `retained`: compensation deliberately skipped to preserve possible published intent |
| `desired_state` | `no_commit_attempted`, `commit_attempted`, `prior_verified` (previous snapshot reloaded), `visible_unconfirmed` (publication/durability or readback ambiguous), `committed` |
| `rollback` | `not_required` (no backend Apply compensation needed), `unavailable` (callback not yet established), `not_attempted` (compensation deliberately not run, including after a confirmed commit), `completed_unverified` (callback returned success, **not a separate full host attestation**), `incomplete` |
| `credential_provision` (optional) | `attempted`: protected per-Link key persistence was invoked separately before backend Apply; the exact key may remain even if backend mutation never started |

The `local_prepare` stage covers durable preparation and dispatch-boundary
publication for the native/Spoof host transaction. See below.

The `credential_provision` **stage** is emitted when protected key persistence fails before backend/network Apply; `credential_provision:"attempted"` separately witnesses that the key may remain. This is not an ordinary host/network mutation.

These values describe **this invocation only**. In particular,
`host_mutation:not_attempted` refers to backend network Apply and restore
persistence publication; it is **not** proof that protected credential files
or removal-receipt state were never written. Check the optional
`credential_provision` evidence before any credential-bound retry.
`not_attempted` does not
prove the host is free of pre-existing or concurrent external resources;
`prior_verified` is a state-store readback, not a proof of global kernel
state. Protected per-Link credential staging or cleanup may be deliberately
retained even when the network backend Apply did not run. Never use
`partial_result.changed` as authoritative proof of successfully applied
or durably committed host changes.

The `error` object also carries a safe `code`, precise
`reason_code`, `next_step` and, when verified, validated Link ID/backend.
No raw `stderr`, command arguments, credential values, display names,
arbitrary file paths or pairing URLs are published.

### Example: rejected before Apply

```json
{
  "schema_version": 1,
  "error": {
    "code": "inspect_failed",
    "operation": "link_ensure",
    "object_id": "lnk_0123456789abcdef0123456789abcdef",
    "backend": "gre",
    "detail": "Link operation did not complete successfully; inspect current Link status/state before retry",
    "reason_code": "kernel_module_not_loaded",
    "next_step": "Inspect the matching kernel module and supported host packages; load it only with operator authorization, then retry read-only checks.",
    "evidence": {
      "stage": "inspect",
      "host_mutation": "not_attempted",
      "desired_state": "no_commit_attempted",
      "rollback": "not_required"
    }
  },
  "outcome": "unconfirmed",
  "reconciliation_required": true
}
```

Illustrative response shape, not a real host observation. The stable output
contract is `schema_version:1`; additions live under `error` and do not
change old exit codes: 0 success, 2 invalid request, 4 unsupported, 1 other
failure. Unsupported/missing module diagnosis is not identical to an
unregistered backend and retains its existing error/exit category.

## Safe actions by classification

| `reason_code` | What to do |
| --- | --- |
| `rejected_before_host_apply` | Correct Link intent or conflicts, inspect saved/live identity, then explicitly retry when safe; no Engine backend Apply was invoked |
| `operation_deadline_exceeded_before_apply` / `operation_cancelled_before_apply` | An Engine stage timed out or was canceled before backend Apply. Inspect Link and protected credential state, lock contention/host availability, and retry only if still intended |
| `credential_provision_outcome_unverified` | A protected key write was attempted but the Engine did not confirm provisioning; inspect exact protected key and pending/committed Link identity before regenerating/retrying |
| `kernel_module_not_loaded` | The specific module was absent from `/sys/module` but `modinfo -n` found a regular kernel-module artifact; confirm supported host/kernel policy before separately authorizing any load |
| `observation_unverified` / `diagnostic_observation_unverified` | Retry read-only inventory; failure is **not** proof of absence, a free UDP port or permission to overwrite a foreign Link |
| `apply_outcome_unverified` | A host Apply was attempted without confirmed rollback; inspect owned kernel resources and stored intent before retrying |
| `rollback_completed_unverified` | The compensation callback returned without error, but recheck state and live identity before converging again |
| `rollback_incomplete` | An owned undo operation failed; stop further mutation until the precise residual resources and ownership are reconciled |
| `state_publication_uncertain` | State visibility/durability is uncertain; **do not** blindly undo or repeat Remove/Ensure, as this can destroy a published intent |
| `post_commit_cleanup_incomplete` | Desired state was committed, but final restore-unit cleanup or credential-retirement receipt is incomplete; verify the committed Link state and owned cleanup independently |

A missing GRE/IPIP/FOU kernel module can be identified **only when both
independent, read-only observations** support it: the expected
`/sys/module` identity is absent, and `modinfo -n <module>` resolves to
a real module artifact. This is *not* an assertion that loading will work.
Otherwise inventory remains unknown/generic; no automatic `modprobe`, no
claimed empty `fou` inventory and no claimed free conflicting port.
The check covers GRE Native (`ip_gre`), IPIP Native (`ipip`) and GRE/IPIP
FOU/GUE receive mappings (`fou`).

## Interrupted native and Spoof host transactions

For GRE, IPIP, L2TPv3, native WireGuard and Spoof, the current State writer
reserves exact intent and resources before dispatching host changes.
`stl link intent LINK_ID --json` reports `local_host_recovery` in
`pending_operations` if that reservation remains. The original committed
intent and protected credentials are preserved; a failed first creation is
not represented as a committed Link.

- A `prepared` operation that never crossed the durable dispatch boundary
  can be released on a normal retry or `stl link restore --all` without
  host cleanup.
- If normal in-process compensation succeeds, Engine re-observes the
  original scoped resources before releasing the journal. If the kernel
  acknowledged a creation but recording its completion failed, forward
  application stops; the live operation may still verify the exact created
  generation and compensate it under a new durable dispatch receipt.
  Firewall compensation verifies absence or the original rule position,
  without replacing unrelated rules.
- On the trusted original host, a versioned dispatch receipt distinguishes
  `issuing` before the first effect, a completed acknowledged effect, and an
  outstanding or uncertain effect. No-dispatch receipts permit release;
  settled receipts permit same-kernel release after complete fresh vacancy
  of both attempted and previous intent, or for a retained native
  original with no generation-changing dispatch, its exact original
  ifindex/configuration and committed resource plan independently verified.
  Ordinary Restore reapplies the prior active intent and managed tuning.
  For previously paused intent, recovery first verifies/reapplies the
  original Pause and any interrupted managed tuning edit under the
  existing reservation, before releasing it. It does not guess an old
  unmanaged setting or activate a paused intent.
  Native commands and netlink mutations record their dispatch and
  completion; Spoof helper
  lifecycle and restore-unit persistence use whole-operation receipts.
  Effects are recorded even when a trusted boot witness is unavailable.
  A definite read-only restore-unit admission rejection does not leave
  an unresolved persistence effect; correct the conflict and retry after
  verified backend compensation. An unresolved restore-unit write or
  undo is recorded separately from kernel effects. Inspect the prior
  trusted file contents and enablement; a reboot does not erase persistence
  effects. Recovery requires evidence
  of the prior persistence baseline as well as the applicable kernel proof.
- An outstanding or uncertain effect, legacy journal without these receipts,
  or occupied resource does not grant same-kernel recovery authority merely
  because a name, interface index, or momentary inventory looks familiar.
  Preserve the journal and inspect the exact original host. A later trusted
  host boot and complete fresh vacancy of both intents also allow release.
  STL does not reboot the host or automatically delete occupied residual
  resources. Without positive boot provenance (for example, a nested
  container), automatic issued recovery is unavailable. Do not manually
  edit State to bypass it.
- `restore --all` retains/reapplies the prior committed intent, not the
  interrupted new intent. A new uncommitted Link requires an explicit
  retry. Other independent Links remain eligible for restore.

## Read-only inspection after persistence failure

If Create or Import fails at persistence, or rollback reports
`rollback_completed_unverified`, the result does **not** prove which
systemd or backend operation failed. A missing newly created Link
in saved State does not prove the kernel/network is clean. A rollback
callback reporting success is not an independent service or traffic
attestation.

On the exact authorized affected host (never a control-plane
or unrelated production server), run read-only checks:

~~~sh
sudo stl link list --json
systemctl --version
systemctl is-enabled simple-tun-link-restore.service
printf 'is-enabled exit=%s\\n' "$?"
systemctl show simple-tun-link-restore.service --no-pager -p LoadState -p UnitFileState -p FragmentPath -p Result
stat -c '%U:%G %a %n' /usr/local/bin/stl /etc/systemd/system || true
stat -c '%U:%G %a %n' /etc/systemd/system/simple-tun-link-restore.service || true
~~~

A known systemd variation may represent an absent unit with empty
`is-enabled` stdout and exit 1, requiring independently confirmed
`LoadState=not-found` and missing unit-file/fragment identity. Neither
an incomplete read nor local callback return alone authorizes cleanup.
Do not overwrite, delete, enable or disable an ambiguous service or
foreign kernel resource; reconcile exact State/owned inode identity
before any retry. Read-only status and Link probes can narrow a
failure without taking additional network authority.

## Operator walk-through

1. Identify the exact stable Link ID from `stl link list --json`; this
   reports desired state, **not** peer reachability. If a failed create
   never committed its intent, the Link may correctly be absent.
2. Inspect the specific saved Link with `stl link status <link-id> --json`
   when it exists; then use `stl link diagnose <link-id> --json` or
   `stl link diagnose --all --json` for point-in-time identity and traffic
   observations. A failed inspection must **not** be treated as vacancy.
3. For module prerequisites, use read-only `uname -r`,
   `modinfo -n fou` (or `ipip`/`ip_gre`), and
   `ip -json fou show` on the intended host. **Do not automatically load
   modules or change host networking as part of diagnostics.**
4. Inspect `error.evidence` and the typed `reason_code` before any new
   explicit mutation. For incomplete rollback or uncertain commit, reconcile
   ownership on that specific host and Link first; do not overwrite another
   Link, firewall rule or service. A Link restore is **itself mutating**.
5. If saved Links need recovery on an authorized host,
   `stl link restore --all` invokes the same Engine and reports completed
   count plus validated **per-Link failure reason, next action and stage**
   where evidence exists. It does not silently ignore failed siblings.
   Shared State/lock/persistence uncertainty or an unclassified effect stops
   the batch. A failed operation with its exact committed prior owner and
   complete durable resource reservation verified can remain unresolved
   without preventing independent Links from restoring. Its original
   recovery requirements still apply, and affected dependent Links are
   not started. A nonzero exit with completed siblings is partial success,
   not authorization to erase a journal. For a missing committed local
   endpoint before effects, Restore observes local address assignment
   events within its configured operation budget; it neither selects a
   different local endpoint nor modifies network configuration. L2TPv3
   errors may additionally include the secret-free initiating stage and
   reason in `error.evidence` alongside the separate rollback outcome.
6. For IPsec/XFRM, run `stl doctor ipsec --json` first to inspect
   native-exclusive service prerequisites. When **not** admitted, the
   operational backend stays unregistered and status/diagnosis is blocked.
   When admitted, read-only `status` and `diagnose` can verify owned XFRM
   identity, installed SA and bounded Link Address responses. Exact-owner
   XFRM **interface packet** counters are reported only when a separate
   read-only kernel stats probe verifies identity and both values; otherwise
   RX/TX remain "not measured", not zero. A diagnosed SA or interface
   packet count does not grant activation permission, authenticate an
   untrusted peer or prove sustained encrypted traffic. See [diagnostic semantics](DIAGNOSTICS.md) and [release evidence boundaries](RELEASE-ARTIFACTS.md).

Safe failures may not contain `evidence` if they occur outside the canonical
Engine or in a legacy entry point; absence of evidence means **unknown**,
never a verified no-op. The menu shows the same human-facing Engine result
and must not be parsed by automation. There is no new network daemon, repair
engine or credential/debug-log collection in this package.

## Verification boundaries

Automated tests inject deterministic failure stages, nonmutating module
probes, cancellation, rollback success/failure, uncertain state publication
and independent sibling operations; they are **not** a substitute for
real privileged kernel/module, multi-distro or traffic/restart testing.
Release-level privileged E2E is separately reproduced through the [cross-backend runbook](operations/CROSS-BACKEND-REAL-E2E.md) and recorded against the exact candidate.

## Managed carriers: interrupted retained local activation

A retained activation journal records the original indexed WG and prior
committed lifecycle intent. Inspect the saved Link and host resources, then
use the corresponding explicitly confirmed operation:

- WSS: `stl link reconcile-wss-original LINK_ID --confirm LINK_ID --json`.
- QUIC: `stl link reconcile-quic-original LINK_ID --confirm LINK_ID --json`.

Each verifies the original provider, helper, ingress guard and credentials
before reconciling to saved intent, keeping a superseded WSS original
quiescent. QUIC requires the exact same kernel generation and namespace,
original material/executable pins, and verified guard handles. A missing
guard may be recreated through the retained journal; an unverified new
guard left after interrupted creation remains quarantined. If the attempt
kernel is demonstrably extinct and current resources vacant, the separate
`reconcile-quic-cold-boot` path can consume the attempt and preserve prior
saved intent. Do not remove the guard,
delete the interface or erase the journal to recover an interrupted Pause,
Resume or Restart. An unverified or missing original remains quarantined;
use the existing verified cold-boot or independent replacement path.
A successful retained recovery is not a host vacancy or retirement proof.
A surviving original without verified ingress protection is not fully
paused/reconciled. Safe quiescence and guard restoration may be attempted
through the existing owner-bound path; if guard restoration cannot be
verified, preserve the journal and inspect actual firewall coexistence.
For initial journal-publication errors, the typed reason distinguishes
`wss_activation_journal_not_published` (prior owner and absence verified),
`wss_activation_recovery_required` (matching journal observed), and
`wss_activation_journal_publication_unverified` (outcome unresolved).
QUIC uses the corresponding `quic_activation_journal_not_published`,
`quic_activation_recovery_required`, and
`quic_activation_journal_publication_unverified` reasons.
No backend Apply is admitted on any of these initial failures. Do not
delete an uncertain reservation; inspect protected State first.

## Managed WSS: unmarked pre-alias kernel staging quarantine

A managed-WSS Create can be interrupted after exclusive WireGuard
`RTM_NEWLINK` but before publishing the original owner `ifalias`.
The unpredictable, nonce-derived staging **name is not evidence of
creation**. An identical unconfigured WG interface may have been created
by another actor before STL dispatched `RTM_NEWLINK`, or may have
replaced the original interface later. Its empty/down state, type, name
and saved journal are not independently sufficient to delete it.

When `stl link reconcile-wss-original LINK_ID --confirm LINK_ID`
rejects an **unmarked staging object**:

1. Stop ordinary Create/Ensure/Restore retry for that Link. Preserve the
   exact protected original crash journal, the verified nft ingress
   guard, and the existing kernel object; do not adopt or re-label it.
   Read-only `stl link list --json`, `ip -details -json link show type
   wireguard`, `ip -json address show`, and public-only `wg show`
   can collect diagnostics, but **none establishes pre-alias creation
   provenance**.
2. This is a **separate, privileged, manual identity-attestation
   boundary**, not a weaker mode of `reconcile-wss-original`. Before
   any targeted manual kernel deletion, require independent,
   trustworthy evidence of the *actual original* exclusive NEWLINK
   creation and its exact network namespace plus ifindex/generation,
   and fresh evidence proving the currently addressed object is still
   that same object (no replacement or ifindex reuse). A log that
   merely records the requested staging name, or an ambiguous/missing
   ACK, is not this evidence. Have the Owner explicitly authorize the
   identified manual host effect and its impact on other active Links.
   STL does not currently create a durable pre-alias ifindex witness
   and **cannot ordinarily supply that proof itself**.
3. If this proof cannot be obtained, **do not delete the object**.
   Keep guard + journal quarantine. The implemented two-stage
   cold-boot recovery procedure below can establish the extinction of
   the old WG kernel generation across ALL namespaces without deleting
   a possibly foreign interface by name. It requires a separate
   Owner-approved full-host reboot, strict postboot readback, and
   checkpoint continuity; THIS command does not authorize any reboot.
   Never assume a reboot, teardown or absence from an unobserved effect.
4. The normal `reconcile-wss-original` command cannot retroactively
   prove a kernel deletion made outside its original, trusted
   nonce/ifindex-verified transaction. It must refuse to consume the
   journal merely because an earlier ambiguous or unmarked kernel effect
   has disappeared. The implemented and owner-gated
   `arm-wss-cold-boot` / `reconcile-wss-cold-boot` pair is
   the positive-evidence whole-kernel-reset alternative below; it never
   accepts a token, a fabricated boot ID or a namespace-local empty
   inventory as deletion provenance.
   Never remove a durable reservation or fingerprint from State based
   solely on a name or empty inventory. Foreign resources and
   unrelated nft/firewall objects remain out of scope.

When the original WG alias *was* published, the existing command can
verify its nonce and ifindex and compensate only intended original
intermediate configuration; extra keys, peers, AllowedIPs, addresses
or unexpected UDP listeners are refused. For a committed LEGACY repair
without trusted original birth, even verified exact original-object
compensation must preserve the ORIGINAL crash journal and protected
credentials as the continuation checkpoint. The command's JSON result
reports `journal_cleared:false` and
`manual_cold_boot_required:true`; the host resources may already have
been safely removed, but this alone cannot prove every hidden
same-kernel WG extinct. Do not repeat original compensation on empty
inventories, treat this as a credential retirement authorization or run
ordinary RestoreAll. The operator must use this retained journal with a
trusted native-host Arm, separately authorized actual whole-kernel
reboot and cold-boot Reconcile to obtain one-use restore authority. This manual pre-alias gate is
an honest limitation of the managed WSS runtime, not a promise that
all pre-commit crash objects are automatically recoverable.

## Managed WSS dialer restart reliability (Stable v0.1.12+)

A running WSS helper and an established authenticated private Link are
different observations. On a prior DE dialer-only restart, real IR private
half-second probes missed 30–31 consecutive packets (~15–15.5 seconds) and
later recovered automatically. The upstream UDP forwarding session is started on
a local WireGuard datagram; a 25-second keepalive can leave a variable idle
reconnect gap after a helper restart. Inspect the original field evidence in
GitHub Issue #93 rather than treating process startup as traffic readiness.

The merged and field-tested dialer startup wakeup sends only eight small private ICMP
probes at 250 ms intervals with an explicit three-second total deadline
(`ping -w 3`) from the existing WireGuard interface. It changes no Link ID,
credentials, State, route, firewall or kernel WireGuard settings, and does
not run on the WSS listener. Failure of the wakeup cannot make the helper
fail; inspect real traffic to judge whether reconnection improved.
Before an STL-owned WSS helper can be stopped or restarted, exact systemd
readback must find no additional executable lifecycle hooks (Condition,
StartPre, Reload, Stop, StopPost and the supported extended variants); only
the exact verified main command and optional dialer wakeup are permitted.
Unset hooks on older supported systemd versions remain compatible.

**Existing v0.1.11 transient units do not gain new post-start commands by
updating their CLI executable, nor by simply restarting the already loaded
legacy unit.** The source candidate was actually exercised on the authorized
IRPT-101 ↔ DE-Hamed-Test pair: the legacy baseline lost 31/105 probes
contiguously (~15.5s); after a separately approved identity-verified Dial
Helper collection/recreation, two independent candidate restarts each lost
1/105 probes (nominal 0.5s). Direct bidirectional 8 MiB TCP integrity and
100/100 UDP payload echoes passed. Both physical hosts were subsequently
reverted to exact public v0.1.11 and their original managed units; see
[the verified physical evidence](https://github.com/ach1992/simple-tun-link/issues/93#issuecomment-6454853897).

The canonical installer must not implicitly restart Links or units. To
activate the new one-shot behavior on a running old Dial helper, obtain
separate bounded maintenance approval and follow the exact verified-unit
collection, full persisted-Link restore, version/readback and live traffic
checks in [INSTALL.md](INSTALL.md#existing-managed-wss-dial-helper-after-updating-to-v0112).
A multi-Link host requires explicit full-restore scope; do not blindly use
`restore --all`. When rollback is needed, stop and **confirm collection of
only the candidate-created unit** before restoring the original v0.1.11
binary/installer record and recreating its verified original helper through
the normal Engine restore; otherwise binary-only rollback could leave a
new wakeup unit loaded under an old executable. Preserve exact Link,
State, credentials, guard, routes and SSH throughout. No zero-packet-loss
guarantee, unapproved host reboot, or silent service migration is implied.

## Managed WSS: namespace migration and kernel deletion witnesses

A Linux WireGuard interface may be created in network namespace A and
moved to B while its UDP socket remains in its **birthplace** A. When
the moved interface is DOWN the UDP listener in A also temporarily
vanishes; bringing the same object UP in B recreates that socket in A.
Thus neither `wg show all` in A nor `ss -u -l -n` in A can attest that
the original kernel object was actually destroyed.

In the Stable managed WSS runtime, removing the WSS nft ingress guard
requires the same-transaction original nonce/ifindex verification and a successful
index-targeted kernel deletion **in addition** to a fresh, bounded
birthplace UDP socket readback. This also applies to Ensure rollback.
A separate read-only crash reconciliation cannot invent this witness;
a previously interrupted transaction with no trustworthy deletion
witness stays quarantined, even if its local inventories look empty.
The same restriction protects original receipt/credential retirement,
including the otherwise dangerous case in which nft guard and WSS helper
were removed externally BEFORE the first ordinary Remove. With a moved-
DOWN original the State, claims and protected credentials remain reserved.
Legacy retirement receipts without an exact-index deletion or trusted-
old-generation extinction marker remain readable but cannot retire files.
Do not temporarily drop the nft guard, move a foreign WG object,
recreate its listener, force-delete the journal, or retire private
material to make automatic reconciliation appear successful.

An externally moved or ambiguously deleted original WG object requires
a separately scoped, Owner-approved manual identity/recovery procedure
with proof of the actual original generation and all affected network
namespaces. Do not try to fix an unreleasable guard/journal by restarting
or modifying production networking; neither a reboot nor this command
is blanket authorization. The disposable real-kernel namespace tests
cover both moved-UP and moved-DOWN cases; physical host namespace
coexistence remains a distinct operator acceptance gate.

## Managed WSS: ordinary missing-original quarantine

For an already committed WSS Link, a missing local WireGuard interface or
empty birthplace UDP-socket inventory is **not** proof its original kernel
object died: it may have moved into another netns and been left DOWN. This
risk applies BEFORE the very first ordinary `link remove` and without any
Crash Journal, even if the original WSS helper and nft guard were externally
stopped or deleted. Ordinary `ensure`, `restore --all`, and `remove` now fail
closed instead of creating a second WG, erasing the committed owner State
or issuing a credential-retirement receipt. No automated remediation should
install a new original, delete a potentially foreign guard, or discard the
protected original key, TLS certificate or bearer material.

An Ensure that verifiably CREATES a NEW WG original on a trusted native
host records its observed `wss_kernel_boot_id` and versioned
`wss_kernel_boot_source` in the exact Link record (no operator
override). Successful ordinary no-op Ensure or sidecar-only repair of
a visible legacy original NEVER invents or upgrades historical birth
provenance. Its unchanged result does not conceal a new authority. On a **genuine full host reboot**,
ordinary RestoreAll may recreate an absent original only if the protected
record contains those trusted pre-reboot fields, the same host's current
source is independently trusted and different, and strict fresh current-
boot vacancy confirms no foreign replacement/guard/helper. An absent or
legacy/untrusted birth marker is not retroactively certified. Original
objects still visible can be managed under the usual full nonce/ifindex/
configuration attestation, but missing originals remain quarantined.

Ordinary successful Remove publishes a receipt with versioned
`wss_original_termination` provenance for an exact original-ifindex delete
or a trusted old-kernel extinction plus strict current-host vacancy.
Original-object crash compensation and separately armed manual cold-boot
recovery have distinct verified termination reasons. `retire-wss` refuses
legacy receipts without proof, even when the local interface, guard and
helper all appear absent. Preserve the exact State root and encrypted
backups; physically moving this State to a DIFFERENT still-live host does
not prove the original host kernel stopped. Establish an Owner-approved
manual recovery when the trusted generation is unavailable, and do not
manually edit or backfill UUIDs/receipts. The separate manual journaled
recovery below applies only when its own admission gates can be met.

## Managed WSS/QUIC: firewall admission rejected before Apply

The reasons `wg_firewall_pre_guard_conflict` and
`wg_firewall_inventory_unverified` distinguish an active, unproven
early firewall hook from incomplete or unsupported inventory. The
diagnostic reports safe hook/family/type/priority or a fixed readback
stage; raw rules, comments and credentials are not public output.
Never flush a foreign firewall or disable the managed ingress guard.
Ordinary unrelated NAT port publication can coexist when its effect is
proved disjoint from all managed UDP listeners.

For an initial WSS receiver rejected with `stage=validate`,
`host_mutation=not_attempted`, and `credential_provision=attempted`,
retain the exact original private handoff and its verified digest.
Check the exact Link ID, saved State, crash journal, protected material
identity and owned resources before retrying. If there is no pending
journal, committed Link or removal receipt and the staged material
matches the original, correct the firewall admission problem and retry
the original confirmed `import-wss` handoff. Staging is no-replace:
a mismatched existing key or TLS file is an error, not permission to
overwrite it. Do not manufacture an ordinary Remove receipt, regenerate
credentials, or delete files solely because the Link is absent from State.
If a WSS journal exists, follow its specific recovery procedure instead.
If the original unjournaled WSS attempt must be abandoned, there is no
automatic receipt-bound retirement for that case; preserve the material
until exact owner-scoped reconciliation is reviewed. For QUIC, follow
the existing journal and abandonment receipt procedure below, rather
than applying the unjournaled WSS retry procedure.

## Managed WSS: no-reboot, fully independent replacement

The normal objective is to **restore the original when safely possible**.
If the original remains indeterminate, the operator need not keep the
application offline merely because an unsafe in-place replay is denied.
First run the read-only `stl link plan-wss-replacement OLD_LINK_ID --json`.
It reports saved journal/commit/receipt status without claiming that a
missing source-namespace WG, absent UDP listener or a dead peer proves
the original kernel object is gone. Follow ordinary owner-attested
repair or `reconcile-wss-original` only where its exact provenance and
host mutation gates can be met.

Ordinary lifecycle calls that encounter a pending crash journal or a
committed original that vanished from the local namespace return the
versioned reason `wss_crash_quarantined` or
`wss_original_unverified` (before backend Apply) with a specific
`plan-wss-replacement` next step. These reasons do not certify that
an old kernel interface is dead, and do not imply permission to delete.

When recovery is blocked, use a new WSS Link with a NEW ID, fresh
credential issuance, separate private-IP subnet and disjoint exclusive
UDP/TCP/forwarding/interface/guard/helper identities. The existing
`create-wss` and recipient `preview-wss` / `import-wss` workflows
are the only new-Link writers; their normal Engine resource collision
and protected-credential admission must pass. The new peer handoff
still requires separate authenticated operator delivery, bilateral
verification and private-IP traffic proof before switching workloads.

For an **already committed original**, do not leave it as an ordinary
desired active Link just because its independent replacement now works.
After verifying both endpoints and the replacement's private-IP
traffic, explicitly confirm the durable logical quarantine separately
on each server:

~~~sh
sudo stl link supersede-wss OLD_ID --replacement NEW_ID --confirm OLD_ID --json
sudo stl link plan-wss-replacement OLD_ID --json
~~~

Only a *committed, independent, disjoint* replacement permits this
State-only transition. The old WSS record gains immutable
`wss_superseded_by: NEW_ID`; all original claims, issuance fingerprints,
credentials, original birth provenance, and pre-existing crash journal
remain as before. This is `quarantined_old`: not original deletion,
credential retirement, a successful connectivity check, an automatic
switchover or host mutation. RestoreAll and ordinary Ensure will not
resurrect the old original, even after a new kernel generation; status,
diagnostics and list distinguish it from an active Link. For initial
Ensure failures with **no committed** original, there is no desired
State to supersede, so retain the original crash journal instead.

This is **independent operator-driven replacement**, not a generic
automatic failover controller. No physical reboot is executed or presumed.

For an unresolved original, leave the old crash journal, reserved claims,
historical fingerprints, protected files and possible hidden host
effects untouched. Do not reuse original WG/TLS keys, Link ID or
possibly occupied ports/addresses; do not forge old termination receipts
or call `retire-wss` on an indeterminate original. The original may
still be live in another namespace. Existing independent Links continue
to operate, but unresolved originals remain visible as protected
configured or journaled work until independently reconciled. If no
disjoint safe resources or peer admission are possible, report the
failure accurately; no-reboot replacement cannot be guaranteed under
all provider/kernel configurations.

## Managed WSS: executable manual cold-kernel-reboot recovery

**Use only for an unresolved original WSS Crash Journal whose ordinary
nonce/ifindex compensation cannot prove success**: guard-only initial
Ensure, interrupted committed repair, post-original-WG-deletion Remove,
or unmarked/possibly moved original. This procedure is a new, explicit
**whole-host operational maintenance gate**, not automatic crash
replay, not arbitrary State editing, not permission to reboot production.

A real Linux **kernel reboot** destroys every old-generation WireGuard
interface and socket, including interfaces moved to any network
namespace (UP or DOWN), and ephemeral nft/kernel resources. A process,
container or systemd-unit restart is **not** a kernel reboot. STL now
accepts `/proc/sys/kernel/random/boot_id` **only** from the original,
unshadowed kernel `procfs` mount in the **initial host PID namespace**
(Linux `PID_NS_INIT_INO`). It checks real filesystem type, complete
`/proc/self/mountinfo` coverage, absence of any bind mount/submount on
`/proc/sys/kernel/random/boot_id` or its ancestor path, and namespace/
mount stability around the read. A virtualized UUID (including
`systemd-nspawn`'s independently generated container boot ID), nested
PID namespace, missing procfs evidence, or ambiguous host setup is
**not** evidence of a kernel reboot. Such environments cannot arm or
reconcile via this manual path; original journals and credentials stay
quarantined. The same verified host-kernel source must yield a DIFFERENT
canonical UUID from the protected State checkpoint committed **before**
the actual full-kernel reboot. The checkpoint must also record the
versioned trusted-source admission marker `cold_boot_source` =
`linux-initial-pid-unshadowed-procfs-v1`, written in the SAME durable
transaction as the old boot UUID. A UUID alone from a previous STL
candidate is not authenticated host provenance and cannot be used by
this recovery route. This is old-generation extinction evidence, not
proof that other managers did not create NEW objects after reboot.

1. **Owner authorization and impact plan (outside STL):** obtain
   explicit approval for the affected host's full reboot, list other
   Links, SSH/out-of-band rescue access, web services, active namespaces
   and privileged network managers; reserve a maintenance window.
   Record a restore-tested, access-restricted backup of the canonical
   State root **including original journal, receipts and protected
   credentials**. Record all relevant namespace managers and prevent
   privileged concurrent replacement of the reserved WSS resources.
   Do not infer a safe restart from a green rootless test.
2. **Arm checkpoint on the currently running kernel (no host effects):**

   ```sh
   sudo stl link arm-wss-cold-boot LINK_ID --confirm LINK_ID --json
   ```

   Require `checkpoint_persisted:true`,
   `journal_cleared:false`, `host_mutated:false` and
   `reboot_performed:false`. This atomically writes the current kernel
   boot UUID **and the v1 trusted-source provenance marker** to the exact
   original, fsynced journal under canonical Engine maintenance/Link/
   resource locks. It does NOT remove the guard,
   alter kernel interfaces, touch systemd, reboot, remove private
   files, or release any reservation. A repeated arm on the SAME boot
   is idempotent only for a checkpoint already bearing the trusted-source
   marker; a subsequent re-arm in a different boot is refused.
   A checkpoint cannot be manufactured by CLI arguments, environment,
   uploaded evidence, empty WG/UDP observations, or operator text.
   If the process is containerized or its procfs origin cannot be
   verified, **stop**: re-running as root inside that container does
   not bypass admission and no synthetic boot ID may be substituted.
   A native, attested host execution environment is required before
   using this recovery path.
   **After successfully arming, make an additional private, verified
   backup of the now-checkpointed protected State**; a backup made
   before arming does not contain the checkpoint and cannot by itself
   authorize postboot reconciliation if restored. Protect access to
   both backups and reconcile any intentional restoration under the
   original recorded Owner maintenance plan. If the host had already
   rebooted before any checkpoint was armed, the CLI cannot backdate
   a lost boot identity: a further separately authorized full-kernel
   reboot is required for this conservative manual route.
3. **Separately approved full-host kernel reboot:** perform it using
   the Owner's established out-of-band change/rollback mechanism;
   STL intentionally offers **no reboot button or command**. A host
   reboot affects independent services and Links; include their
   reinstatement in the maintenance plan. Do not delete a guarded
   or unmarked original WG manually as a substitute.
4. **After restart, read-only verify first:** confirm the expected host
   and physical connectivity; inspect original Link/journal, loaded
   systemd helper unit, nft ingress guard, public-only WireGuard and
   UDP socket inventories, and privileged managers. Any NEW occupied
   resource matching a reserved port, identity or unit must be
   investigated rather than deleted or adopted by STL.
5. **Atomic protected State reconciliation only AFTER proof:**

   ```sh
   sudo stl link reconcile-wss-cold-boot LINK_ID --confirm LINK_ID --json
   ```

   The actual CLI reloads the exact journal and original committed
   Link/claims, checks original issuance-time private file SHA-256
   identity for committed operations, compares the current trusted
   boot ID with the durable pre-reboot one, refuses an unarmed or
   same-boot journal, and independently inspects helper, nft, WG,
   reserved key/listen port and UDP sockets for conflicting
   current-boot resources. With all proofs valid it performs ONE
   atomic State update and **no host changes**. For initial Ensure
   it consumes only that journal. For committed Ensure/repair it
   retains the identical committed Link, nonce, claims and protected
   credentials. A LEGACY/untrusted committed original has no trusted
   historical birth source: the reconciliation instead durably issues
   one `wss_cold_boot_restore` proof bound to the original journal's
   trusted pre-reboot Arm and the independently attested post-reboot
   generation, never silently backfills `wss_kernel_boot_*`. With a
   freshly trusted kernel source, no visible original and verified
   complete current-host vacancy, approved `link restore --all`
   can create one NEW WG original with the existing nonce, claims and
   private issuance. Before the first host effect its witness is
   atomically marked SPENT with a NEW pre-effect journal. Only a
   successful original creation clears it and records the honest new
   birth source. If interrupted, preserve the spent proof and journal;
   even after an apparently successful rollback, automatic repeated
   restore is NOT authorized. Arm that NEW journal and follow a
   separately approved full-host reboot before retrying. Without the
   manual verified generation, legacy committed repair-only
   `reconcile-wss-repair-vacant` refuses to consume its last journal;
   an ordinary no-op Ensure cannot promote a healthy legacy Link.
   For committed Remove it deletes only the original
   committed State Link and creates its immutable original credential-
   bound receipt; credential removal is still a SEPARATE
   `link retire-wss LINK_ID --confirm LINK_ID` operation after
   a fresh full-host absence and file identity check. Never reuse
   an already retired Link ID.
6. **Failure and rollback:** if the reboot did not actually occur,
   the boot-ID read fails, journal/owner/claims change, original private
   fingerprint mismatches, a helper/guard/WG/socket reappears, the
   original checkpoint has only a legacy UUID without trusted-source
   provenance, or the State commit is uncertain, preserve the original
   journal, reservations and credentials. Do **not** re-arm over a different
   checkpoint, remove a guard, edit State JSON, scrub secrets, blindly
   rerun RestoreAll for the blocked Link, or claim success. In a legacy
   committed repair, an interrupted first Restore leaves a spent
   recovery witness and NEW crash journal; the prior old-kernel proof
   cannot be reused to create another potentially hidden WG. Another
   explicitly authorized full-host reboot with a newly armed checkpoint
   is required to certify that interrupted NEW kernel generation extinct. Maintain
   the old protected backups for forensic restore with a separately
   authorized reconciliation plan. Reboot-before-reconcile is
   reversible at the control-plane checkpoint level only;
   reinstating unrelated host services is the Owner's explicit
   operations rollback responsibility.

**Legacy checkpoint quarantine (pre-provenance candidate):** an
original State journal with a valid `cold_boot_armed_from` but no
`cold_boot_source` remains fully readable for diagnostics and
strict original-object workflows; it does **not** authorize cold-boot
Reconcile. Even re-running `arm-wss-cold-boot` in a trusted environment
on the same observed boot will refuse to stamp a legacy checkpoint.
Do not erase, edit or manually add the marker, copy a fresh checkpoint
onto it, reissue credentials, force-delete guards or claim that another
reboot alone can unlock a legacy record. Preserve the exact State root
and protected backups and arrange a separate Owner-approved original-
object/State reconciliation plan. The normal two-phase cold-boot route
requires an initially unarmed journal and a fresh trusted Arm **before**
a separately approved actual kernel reboot.

**Coexistence/race limit:** this recovery proves old-kernel WG
generation extinction across ALL old namespaces without enumerating
each one. It does NOT grant exclusive control of the NEW kernel.
A privileged actor who replaces a resource, spoofs a nonce or swaps
an ifindex between readback and deletion can defeat the normal host
ownership assumptions. Establish exclusive scoped privileged host
ownership/maintenance and verify newly created namespaces separately.
A forged/mounted procfs boot UUID by malicious root is outside the
local-root trust boundary and not an attestation by an external verifier.

The disposable E2E attempts a **virtual Boot ID change** through a
bind mount strictly inside private rootless namespaces. The production
CLI must now reject both cold-boot Arm and Reconcile in that untrusted
PID/mount environment, leaving the actual crash journal, kernel guard
and/or private issuance untouched. Separate deterministic Engine tests
exercise post-reboot State transitions using injected boot-generation
values; these **do not** authenticate a physical host reboot.
No actual PID1/kernel reboot, service restore or provider WAN
acceptance is claimed.


## Managed QUIC: interrupted operations and kernel extinction

Plain and Salamander use the same recovery commands and original-generation
proof. For Salamander, preserve `obfs-secret` together with the original
WG/TLS/bearer files, helper configuration, State and receiver offer. The
optional secret fingerprint is part of the generation; matching the bearer
alone does not authorize replacing or reissuing it. Do not regenerate the
secret, change modes or hand-edit `helper.json` to repair a pending operation.
A fresh mode requires a fresh paired Link.

Valid legacy v5 Plain and v6 QUIC-obfuscation records remain readable
under the [current State compatibility and rollback rules](INSTALL.md#current-state-compatibility-and-rollback).
A binary-only rollback to v0.1.17 cannot consume newer State. The canonical
historical [v6-to-v5 empty-State downgrade](INSTALL.md#state-v6-explicit-quic-obfuscation-and-rollback)
does not support a direct v7 or newer downgrade. Retained receipts and
journals must never be discarded to manufacture compatibility.

Managed QUIC uses the same canonical Engine, protected State and resource
locks as ordinary Link operations. A failed operation may retain a complete
pre-effect journal and protected material even when rollback returned
success. Preserve that evidence. A current missing interface or UDP socket
does not establish original termination: a WireGuard interface may have
moved to another network namespace. Neither a matching resource name nor
an old source-only creation receipt grants recovery authority.

First distinguish a **committed Link with no pending operation** from a
**pending managed attempt**. Local status and dedicated QUIC diagnostics
are read-only; failures never authorize manual deletion. For a committed
Link, ordinary Ensure/Restore may repair only the verified original host
generation. A legitimately different trusted host kernel plus current
vacancy can restore that same committed Link and credentials. Certificate
expiry blocks new activation but does not prevent exact recorded-generation
Remove or receipt-bound retirement.

### Exact pending-attempt recovery

A new managed attempt records its actual trusted host-kernel boot ID and
source **before** protected staging or host effects. If its journal remains
pending, ordinary Ensure, Resume, Restore and Remove refuse replay. The
explicit recovery command is:

```sh
sudo stl link reconcile-quic-cold-boot YOUR_LINK_ID --confirm YOUR_LINK_ID --json
```

This command does **not** reboot, restart a service, delete a kernel object,
change firewall rules or adopt matching objects. It succeeds only when all
of the following can be independently verified under canonical locks:

- The exact new managed journal, original public intent, resource claims and
  prior committed owner have not changed.
- The current genuine host-kernel generation differs from the **attempt's**
  trusted generation. An older committed birth does not satisfy this check
  for an attempt made in the current kernel.
- The complete original protected material receipt and recorded file identity
  remain intact. Expiry alone does not invalidate recorded removal evidence.
- Current helper, WG identity, ingress guard, selected UDP sockets and
  conflicting private interface/address/subnet resources are strictly vacant.
- Boot, network namespace and original material remain stable through the
  final State publication.

If the required full-kernel reboot has not occurred, the command refuses.
A container restart, namespace change or edited Boot ID is not a substitute.
A whole-host reboot affects unrelated workloads and must be planned and
approved separately by the host owner, with a restricted consistent backup
of State, credentials and original handoffs and a recovery access path.
STL never performs that reboot as part of reconciliation.

| Pending operation | Successful State-only result | Following action |
| --- | --- | --- |
| Ensure of an already committed Link | Consume only that journal; keep the exact owner and credentials | Ordinary Restore, then verify peer traffic |
| Remove of an already committed Link | Remove owner and journal atomically; record original-kernel extinction | Exact `retire-quic` cleanup |
| Complete initial Ensure that never committed | Replace journal with an immutable abandonment receipt; never synthesize a committed generation | Exact `retire-quic`; use a new Link ID for any future setup |

An abandoned Link ID remains permanently reserved. To retire original
material after a successful removal/abandonment receipt:

```sh
sudo stl link retire-quic YOUR_LINK_ID --confirm YOUR_LINK_ID --json
```

Retirement rechecks the exact receipt, host/State absence and remaining
original files. Partial deletion is retryable only with that evidence;
a reappeared or substituted file is never deleted using the old receipt.
Uninstall may preserve validated fully retired historical receipts, while
Downgrade requires genuinely empty State including no such receipts.

### Cases that deliberately remain quarantined

Same-kernel vacancy, untrusted boot provenance, a source-only historical
journal, changed owner/material, a foreign occupied resource, or incomplete
initial staging without its complete original generation receipt cannot
satisfy this recovery contract. The command preserves journal, claims and
files. Do not strip fields, copy matching receipts, overwrite keys or clear
State to force a retry. These cases require separately reviewed host-owner
resolution of the specific uncertain resources; the CLI does not manufacture
proof. If State publication itself is reported uncertain, reload and inspect
the exact protected result before another action. A successful reconciliation
is not a claim of private connectivity or released-artifact acceptance.


## Interrupted staged transport replacement

Use `stl link list --json` and `stl link replace status OLD_ID --json`
to identify the exact recorded participants, phase and token. Never
replace or discard the original journal just because its last command
failed. A visible State write after a publication error is not proof of
durable publication; continuation reconfirms it.

- **staged:** original intent is retained. Recheck both endpoints and
  cut over explicitly, or cancel with rollback. If the plan/dependencies
  changed, cancel and preview the new plan.
- **switching:** original Pause or successor Ensure may be incomplete.
  Use continue or rollback with the recorded token. The ordinary
  exact-owned MASQUE journal reconciliation remains available when a
  pending source effect has a positively verified absence:
  `stl link reconcile-masque OLD_ID --confirm OLD_ID --json`.
  If the fresh successor has an uncommitted/ambiguous kernel object,
  automatic adoption or deletion is not authorized. Inspect its
  ownership and the actual conflicting resources; preserve the journal
  and obtain exact-owned reconciliation before retrying.
- **trial:** verify local state, test bilateral private traffic, and
  choose commit or rollback. Continue may repair the committed successor
  without retiring the original.
- **committing:** the decision is already recorded. Continue retries
  the exact retirement/finalization, not another cutover. Once the
  original removal receipt is committed and its material retired, a
  failure of the separately saved menu offer cleanup can be retried with
  `stl link retire-masque OLD_ID --confirm OLD_ID --json`. Operator-owned
  exported files remain untouched.
- **rolling_back:** continue only after any reported foreign address,
  unresolved source journal or ambiguous target effect is reconciled.
  The original credentials are retained; absence of the target name
  alone does not prove safe restoration of the original's addresses.

If the terminal write fails, keep the returned `terminal` object and
`recovery_token`. The canonical effects may already be complete even
though `completed` is false. A definite pre-publication failure leaves
the journal present; a post-rename failure may leave it visibly absent.

- If present, use the recorded confirmation and action: staged
  cancellation uses rollback, committing/rolling_back use continue.
  Do not change the recorded decision.
- If absent, run the exact command from `error.next_step`, using
  `stl link replace continue OLD_ID --confirm RECOVERY_TOKEN --json`.
  Under the existing participant locks this matches the exact surviving
  records and original retirement receipt, then republishes the
  unchanged State. A changed participant or present journal is rejected;
  this cannot authorize a new host effect or delete a live journal.
  A confirmed result attests State durability, not current connectivity.
- For a committed original MASQUE removal, the existing exact receipt
  governs any remaining private menu handoff cleanup. Re-attestation
  retries that cleanup; if it fails use `stl link retire-masque OLD_ID
  --confirm OLD_ID --json`. Operator-owned exports are untouched.
- If the recovery token was lost or the participant State changed, inspect
  the actual current records and receipts. Journal absence alone is not
  proof of the earlier transition or its publication; do not invent a
  historical result or replay the old transition.

Do not infer remote completion from local success; coordinate the
independently recorded decisions on both endpoints. Keep a management
path independent of the tunnel being switched. This workflow does not
promise atomic two-host cutover or zero packet loss.
