# Security Model

This document describes STL's **operational security boundaries**. The
[PROJECT-SPEC](PROJECT-SPEC.md) owns product intent;
[ARCHITECTURE](ARCHITECTURE.md) and
[ADR-0005](decisions/ADR-0005-scoped-vici-ipsec.md) own the Engine and
IPsec runtime design. Historical source-only implementation stages are
recorded in Git/Issues, not as contradictory live requirements here.

## Transport guarantees and operator choice

The Link abstraction is an IP connectivity abstraction, **not** a
promise of confidentiality, authentication, evasion or universal reachability.

| Backend | Confidentiality and peer authentication |
|---|---|
| GRE, IPIP, Native/FOU/GUE | None provided by the tunnel itself; a GRE key is an identifier, not cryptography |
| WireGuard | Encrypted/authenticated transport when properly configured |
| IPsec/IKEv2/XFRM | Encrypted/authenticated transport when properly configured |

STL must accurately expose these differences and allow informed
operator choice. Do not claim that any transport is "undetectable" or
will automatically traverse every provider firewall/NAT.

## Credentials, private files and sensitive Setup Links

Ordinary State, inventories, status, diagnostics, human errors,
structured logs and generic JSON must never reveal WireGuard private
keys, IPsec PSKs, raw private Setup Links or arbitrary untrusted
daemon/kernel output. No credential is recovered from display names,
filename patterns or logged command-line arguments.

An authenticated administrator who explicitly starts the canonical installer,
Update, PREPARE, Uninstall or companion installation sees the **complete**
installer and package-manager stdout/stderr in that local terminal, plus a
typed status/exit summary. Suppressing actionable APT or installer diagnostics
is not a substitute for proper handling of private Link credentials.
Package manager output can include operator-configured repository URLs or
host details: do not publish terminal transcripts to Issues, CI logs or
shared troubleshooting channels without checking their contents. STL does not
automatically persist those raw installer streams or insert them into
machine/JSON Link diagnostics.

- Each local WireGuard private key and each IPsec PSK belongs in its
  backend-specific owner-private credential store under STL's private
  State root. Reject symlinks, unsafe ancestors, wrong ownership,
  unexpected inode/link type, incorrect mode or mismatching key identity.
  Files are published no-replace and durably synchronized; a failed
  write/activation is not permission to delete an orphan credential.
- WireGuard local keys are provided to `wg` through a verified private
  file descriptor, not a process argument or arbitrary shell text.
  Never store a generated **recipient** private key in the
  initiator's ordinary desired Link State.
- IPsec uses a fresh 256-bit, Link-scoped PSK for supported operational
  Quick Links. It remains in a protected `0600` credential file and
  in intentionally sensitive pairing only; generic JSON has public
  identity/configuration, not PSK bytes.
- Guided WireGuard/IPsec sender creation retains the **original**
  receiver Setup Link separately under STL-owned
  `receiver-handoffs/` (`0700` parent, `0600` verified per-Link
  file). Retention lasts through import and reboot until an independently
  confirmed DELETE or a successfully verified Link Remove. On successful
  Remove, STL deletes only the exact original menu-owned receiver offer
  after committing Link and credential retirement. User-specified CLI
  `--output` files remain outside this scope: public Create rejects
  destinations inside the reserved menu-managed directory. Guided Create
  records a private, nonsecret, exact file-inode/digest origin receipt.
  Automatic removal requires both that receipt and the original file's
  matching device/inode/metadata; unknown older files without a receipt
  remain for explicit inspection rather than being adopted or deleted.
  Cleanup reacquires the canonical per-Link lock for State-absence and
  file retirement; failed cleanup reports a *committed* Link removal
  separately from remaining private artifacts. Incomplete or uncertain
  Engine removal preserves the offer for recovery. A later SHOW
  requires a real interactive terminal, fresh consent and exact
  matching of the still-committed sender identity. SHOW necessarily
  exposes the secret on the screen/scrollback; disclose this clearly.
- A saved receiver handoff is not regenerated from public State.
  Missing, altered or deleted sensitive originals require controlled
  recovery or a fresh authorized setup, not silent rekey or adoption.
  `recover-handoff` may republish only an original, safely retained,
  digest-matching crash-staged private offer with matching pending
  intent/credential; it performs no kernel/daemon activation. Public
  recovery never writes into the menu-reserved handoff namespace. A
  genuine historical menu crash temporary can be moved to a separate
  owner-private file on the same filesystem, without inventing menu
  ownership; that independent output is never auto-deleted.
  After a confirmed interrupted MASQUE Remove, material retirement
  failures keep the original offer untouched and report the committed
  removal; the existing receipt-bound `retire-masque` can finish
  credential and exact-menu-offer cleanup without replaying Remove.
- A Quick Link can contain the **receiver credential**. It is
  explicitly **SENSITIVE**, not encrypted merely because it is
  encoded and checksummed. Deliver it over a trusted channel and
  verify the sender independently. Import preview reports presence
  of credentials, not their value.

### Credential lifetime and removal

A successful local `remove` is not authorization to indiscriminately
destroy key material. WireGuard/IPsec key retirement is separate and
bound to the precise, durably successful canonical Remove receipt,
corresponding original credential identity and absence of active
owned Link resources. A failed/uncertain Remove, matching filename,
or missing saved Link does **not** authorize retirement. Removal and
retirement must be idempotent and fail closed on inode/credential
mismatch; file deletion does not mean physical-media sanitization.

WireGuard protected sender staging and IPsec protected pending intent
use public-only durable reservations and exact handoff digests. Resume,
activation and recovery revalidate the original complete Link identity.
An IPsec removal/retirement receipt reserves the old Link ID across
backends; neither a new WireGuard sender nor a new IPsec stage may
resurrect that retired identity. Orphan keys, receipts or unfinished
journals require deliberate operator reconciliation, never wildcard
cleanup or guessed consent.

## Untrusted input and machine output

- All `stl://` payloads are untrusted data. Validate scheme/version,
  bounded decoded size, known fields, mode/backend compatibility,
  checksums and exact sender/receiver inversion. Never evaluate shell
  text, process arbitrary paths or mutate the host during preview.
- Import is a separate, explicitly confirmed effect. Its digest/token
  binds the reviewed *exact* payload; it does **not** authenticate who
  sent that payload.
- Reject invalid/unsupported versions and unsafe or duplicate fields;
  neither unknown JSON nor a future schema silently changes the
  semantics of an existing consumer contract.
- Human terminal formatting must not modify, wrap or log opaque IDs,
  commands or sensitive URL bytes. Machine `--json` stdout is reserved
  for safe versioned data; raw subprocess output does not enter it.
- Machine lifecycle errors report bounded reason codes, stage and
  uncertainty rather than private desired state, credentials, raw
  command output or unexpected host paths.

## Canonical host-change authority

Only the canonical Engine and its qualified installation/service
adapters may change the host. Local diagnostics, `status` and
`doctor` do not install packages, load modules, start daemons, repair
configuration or assume remote connectivity. Explicit throughput and
quality diagnostics may transmit bounded traffic, but never silently
alter routes, MTU or firewall state.

Before mutation, inspect intended resources, independently verify
their identity, take relevant locks, re-inspect where state can change,
preview material effects and obtain the required operator approval.
Rollback and Remove affect **only proven STL-owned objects**. Unknown
or partially applied work must report an unconfirmed result and a safe
reconciliation route, not optimistic success or a blind retry.

Ordinary host-to-host Links do not justify a default-route rewrite,
firewall flush, global IP forwarding, silent globally disabled `rp_filter`,
takeover of a primary network manager or deletion of sibling/foreign
Link objects. A confirmed Spoof Link may explicitly change Linux `rp_filter`
to Loose or Off (including `all=0` if needed), after showing prospective
shared-interface/global impact. It journals original values and remaining
Link owners, verifies kernel readbacks, restores approved deltas on Remove,
and reconciles reboot/crashes. Non-STL sysctl changes that cannot be
attributed are not silently overwritten. Valid user-approved advanced
settings are not prohibited for arbitrary policy reasons, but they still
require technical and ownership validation.

## IPsec runtime and strongSwan safety

IPsec is conditionally available only after verifying the complete
STL-owned native-exclusive strongSwan runtime, **not** merely finding
`swanctl` or observing no UDP listener:

1. Verify protected, exact-origin native config/systemd publication
   and provenance (root-owned paths, secure inodes, xattrs and
   receipts), actual loaded unit with effective overrides,
   trusted root executable and process identity.
2. Verify exclusive process/VICI peer/socket ownership, IKE UDP
   500/4500 ownership, VICI namespace and Linux XFRM claims.
   Name-shaped objects, aliases and partial inventory are not proof
   of ownership; an absent/not-found private-unit placeholder is
   not itself a real foreign service.
3. Prove the **effective** running strongSwan logger configuration
   disallows secret-bearing CFG debug before PSK transfer. A
   byte-identical config file or read-only doctor result alone is
   insufficient; uncontrolled `DBG4` PSK traces are unacceptable.
4. Use per-Link VICI operations under the Engine's canonical
   maintenance/Link/resource locks and durable journals. Never bulk
   load/reload/unload another tenant's daemon credentials, terminate
   unrelated SAs, delete a name-matching unowned XFRM interface, or
   infer original ownership from an alias or `if_id`.
5. Before effectful package preparation, attest the supported trusted
   distro APT index and signature against the official archive keyring,
   and reject unverified systemd alias/drop-in/service ownership that
   could run during package hooks. Disclose that packages, unit state
   or interrupted dpkg may persist after cancellation/failure.
6. A verified **newly installed** vendor unit introduced by STL's
   exact authorized package transaction can be disabled only under
   matching provenance and verified admission. An independently
   verified **pre-existing official distro** `strongswan.service`
   may be stopped/disabled only with a *separate exact*
   `STOP strongswan.service` confirmation, an explicit
   warning that active VPNs may disconnect immediately, and fresh
   eligibility/identity checks under the exclusive maintenance
   gate. Generic `PREPARE` does not authorize service disruption.
   Other pre-existing, ambiguous or foreign services, ports and
   configurations must not be adopted, stopped, masked or overwritten.
   Offer manual remediation and explicit `RECHECK` when needed.
7. On interruption, VICI issuing journals, XFRM original-ifindex
   ownership and per-Link Remove receipts decide what can safely
   be reconciled. Incomplete provenance is a blocker for that
   IPsec operation, not a reason to disable GRE/IPIP/WireGuard.

Operational details and rationale belong to
[ADR-0005](decisions/ADR-0005-scoped-vici-ipsec.md) and
[ARCHITECTURE](ARCHITECTURE.md), not duplicate implementation
chronologies. `stl doctor ipsec --json` is a safe first inspection,
not proof of current IKE/ESP traffic.

## Failure output and diagnostics

Keep one backend-neutral, concise operator model: what happened,
what was verified versus unknown, what may have changed, a safe reason
code and one next action. Logs may include safe operation, Link ID,
backend, stage, duration and result; they must not include raw `argv`,
PSK/private keys, full Quick Links, VICI payloads, XFRM SA key material,
untrusted daemon stderr or unvalidated configuration contents.
Optional verbose/support modes obey the same exclusions.

A failed or ambiguous service read is not equivalent to a detected
foreign daemon. The operator must be able to distinguish absent,
unprovisioned, blocked, unknown and partly mutated situations without
turning read-only diagnosis into a privileged repair operation.

## Privilege, dependencies and vulnerability reports

Kernel interfaces and owned systemd services ordinarily require root
or equivalent capabilities; keep the privileged surface small and
explicit. A future network-facing integration must authenticate and
authorize its caller and enforce local permissions rather than
treating API access as an unconditional right to mutate the host.

Keep Go modules, third-party binaries and CI/installer dependencies
minimal and provenance-checked. Use GitHub **private vulnerability
reporting / Security Advisories** for suspected security defects,
rather than disclosing exploit details in a public Issue.

## WireGuard over WSS/TLS (Stable v0.1.10+ security boundary)

WSS is a link-scoped carrier around the **real kernel WireGuard** backend,
not a second VPN engine or a generic bypass route. The default listener requires
trusted mTLS: separate 2-month leaf certificates (server/client purpose),
a 3-month Link-specific CA, exact server identity/SAN and verified private
keys. One independently generated 256-bit per-Link bearer and fixed destination
restrictions protect each authorized WSS forwarding path. Do not assert
strict leaf-CN pinning: the per-Link CA **plus independent bearer/path scope**
is the accepted security model. CA signing material is never persisted.

**Opt-in public-TLS WSS (Stable v0.1.29+; Issue #243):** the pinned
wstunnel v11.0.0 listener can accept anonymous TLS handshakes on its **same
TCP endpoint** without requesting a client certificate. It still presents
a CA/SAN-verified server certificate, accepts only the exact protected
per-Link `PathPrefix` + `Authorization: Bearer` for WebSocket Upgrade,
and may forward only to the selected loopback WG UDP port. Unrelated HTTP/1.1
GET returns **400 Bad Request**, not a realistic web page. Browser-trusted
public certificates, Chrome-matching TLS fingerprints and active-site
masquerade are not provided. Current private per-Link CA must be explicitly
trusted; public TLS admission does not enable an anonymous UDP relay.
Default mTLS keeps its original behavior. Do not equate an anonymous HTTP
response, Helper active state, or successful TLS handshake with verified WG
peer authentication or private ICMP/TCP/UDP traffic.

All private keys/authorization files are owner-private 0600 beneath
verified descriptor-traversed directories; bearer values must never reach
argv, ordinary State, public diagnostics or normal logs. Wstunnel v11.0.0
must match the release archive and executable digests pinned in the installer;
foreign executables are never adopted. Installer ownership and path admission
are rechecked at runtime. Systemd starts exact link-owned transient processes
with bounded readiness and scoped stop; process running is not proof of
successful mTLS handshake or end-to-end traffic.

Before the kernel WireGuard UDP port is created, a Link-specific nftables
ingress guard drops non-loopback direct UDP to that port; only the loopback
forwarder may reach the socket. Host firewall coexistence, foreign services,
UDP/TCP port collisions and owner claims must be checked before mutation.
No global firewall flush or system-wide service restart is allowed. The
Engine journals/verifies its one Link; rollback/Remove can affect only
resources attributable to that identity. WSS Remove writes a nonsecret,
exact Link-specific credential-retirement receipt in the same durable State
transaction as Link deletion. It then verifies all host resources absent,
retiring the credential files; if interrupted, receipt-bound retire-wss is
the explicit recovery action. External user-chosen exported copies remain
the operator's data-retention responsibility.

Security is not bypassed by CLI/menu success messages. Real accepted mTLS,
kernel WG handshake, scoped ingress, private ICMP/TCP/UDP and cleanup must
be independently tested. In isolated tests the actual transport, kernel
networking and nft guards operate in rootless namespaces; a disposable
process supervisor **simulates systemd control only**, so those tests do not
prove a real host's systemd reboot restore. Physical two-server testing,
independent review, Main merge and publication remain distinct gates.

### R2 WSS crash-journal security boundary

The pre-effect journal records a public transaction reservation, **not
proof of original host ownership**. Neither a table name, ifalias,
systemd unit name, public WG key nor journal nonce alone authorizes
cleanup. A failed/uncertain journal fsync prevents Backend Apply.
Automatic Ensure/Remove/reboot replay cannot cross an unresolved
transaction. Vacancy-only reconciliation is read-only until an
exact journal-only State commit; any observed or uncertain host effect
blocks it. It preserves all private credentials and never changes
firewall, network or systemd state. A committed interrupted Remove may only be finalized by
`reconcile-wss-removed` after exact original owner/claim verification
and read-only proof the helper, nft guard and kernel WG are ALL absent.
It durably commits the original issuance-time fingerprint-bound retirement
receipt without modifying any host object. Retirement requires absence of
any **loaded**, including failed/inactive, helper unit, and SHA-256 matching
each originally issued TLS/authorization private file. Same-name/mode
replacement material must survive, even when a receipt remains pending.
The Stable WSS recovery flow includes explicitly confirmed
`reconcile-wss-original`: original 128-bit creation nonce must match
nft rule and systemd unit description, while Linux WireGuard creation
uses an unpredictable nonce-derived staging name followed by ifindex-
targeted alias publication and rename. An unmarked staging interface
has no independently attested origin: its random name and empty/down
appearance are never delete authority.
STL quarantines it along with the journal and ingress guard.
A dispatched RTM_NEWLINK whose ACK/timeout/cancellation cannot prove
whether the staging object was created is treated as an indeterminate
host effect. Its original ingress nft guard and durable crash journal
MUST survive; normal rollback is prohibited until original staging
ownership is independently attested outside the unsafe name-only path.
The ordinary `reconcile-wss-original` command rejects untagged staging,
including an actual pre-alias crash. See `OPERATOR-RECOVERY.md` for the
separate manual identity-attestation gate; never delete on heuristic
name/configuration evidence. This ordering is exercised by the rootless
kernel-creation-then-lost-ACK test.

Retained WSS and QUIC local activation and recovery never use deletion as an
administrative transition. The existing journal must bind original ifindex,
nonce and prior committed intent; helper collection and guarded index-pinned
WG changes retain the ingress guard and protected material. QUIC also
requires the same boot/namespace, exact guard-handle evidence, and original
material/executable pins; missing protection can be recreated only through
the existing journal-bound guard admission. A superseded WSS original
is not reactivated by recovery. A successful retained-activation
reconciliation is not proof of kernel termination or permission to retire
credentials.

The helper is collected before deleting a rechecked, nonce-tagged
original WG ifindex. Complete and consistent namespace-local WireGuard
interface/public-key/listen-port readback, plus a bounded UDP socket
readback in the guarded birthplace namespace, is mandatory before EVERY
protective guard deletion, including ordinary Remove and Ensure rollback.
Linux can move WireGuard interfaces into another network namespace while
retaining the original UDP socket; when the moved interface is DOWN,
even the socket disappears until it is brought UP again. Therefore
these readbacks do not establish whole-host vacancy. A fresh
original-nonce-bound, index-targeted **successful kernel deletion**
witness is additionally required before lifting a live nft guard or
consuming a WSS crash journal to authorize credential retirement.
Missing provenance, even if the namespace appears empty, retains the
guard/journal/credentials for independently authorized manual recovery.
No namespace-local inventory is labeled a complete host-wide proof.
Partial compensation preserves its journal and conservative host
protection.

**Ordinary WSS original-generation safety:** a committed Link may have its
original WG interface moved DOWN to another netns, so no source-namespace
interface or UDP socket appears. `Ensure`, `RestoreAll` and FIRST `Remove`
MUST NOT infer vacancy or old-kernel extinction from those local reports,
even if a foreign actor previously removed the original nft guard and
stopped the helper. A new per-Link durable trusted-kernel-generation birth
record permits an absent original only after a different, independently
trusted host boot and strict current-host vacancy. Legacy/untrusted birth
records cannot unlock that route. The original State, resource claims,
credentials and existing ingress guard are otherwise retained untouched.
Successful Remove publishes a versioned `wss_original_termination`
provenance field only after exact-original ifindex deletion or trusted old-
kernel extinction; legacy receipts without such proof never authorize
`retire-wss`. A receipt or local-only empty inventory cannot make a moved
WG disappear. Guard deletion still requires the fresh exact-index witness,
not merely kernel-generation proof. See the operator runbook for quarantine
and full-host reboot Owner decisions.

A separately confirmed `arm-wss-cold-boot` checkpoint writes
the real kernel-provided boot UUID into the original, durable WSS
journal under canonical locks, without changing host resources.
Host-kernel provenance is checked before Arm, Reconcile and the final
commit: **initial PID namespace**, unshadowed procfs mount root and
boot-ID path, live procfs file type and stable mount inventory.
Successful Arm atomically persists both the Boot ID and a versioned
`cold_boot_source` witness (`linux-initial-pid-unshadowed-procfs-v1`).
Reconcile requires this ORIGINAL recorded witness in addition to a
currently trusted, different host-kernel Boot ID. A legacy UUID-only
checkpoint is still readable but never auto-upgraded, re-armed or
accepted as extinction proof, even if a subsequent process runs in a
trusted host environment. Original journal, reservations, guard and
private material remain quarantined for Owner-gated manual resolution. A
container-restart UUID (including systemd-nspawn's bind-mounted one),
synthetic procfile, missing/ambiguous procfs evidence or nested PID
namespace never authorizes generation extinction. Journal, guard,
claims and private credentials remain quarantined in these cases.
After a **separately Owner-approved full kernel reboot** destroys
the original WG generation across all network namespaces,
`reconcile-wss-cold-boot` compares the new kernel boot ID
against that immutable pre-reboot checkpoint, authenticates
the original committed owner and issuance-time fingerprints, and
verifies strict CURRENT-boot helper/nft/WG/socket vacancy. It may
then atomically consume only the exact journal and publish the
original receipt for a committed Remove. It neither restarts the
host nor removes kernel/firewall/service objects and can never
infer a reboot from a missing local interface/socket. An unarmed,
same-boot, tampered, unknown or competing-resource case retains
all journal/resource/credential quarantine. Read the explicit Owner
authorization, backup, namespace and rollback procedure in
`docs/OPERATOR-RECOVERY.md`. The local malicious-root
threat boundary remains unchanged.

A separate `reconcile-wss-repair-vacant` operation verifies all
original issuance-time private fingerprints AND host vacancy before
clearing a committed Ensure/repair journal while preserving the Link.
No automatic reboot RestoreAll may bypass a pending journal.
Staging names and public nonce markers are not intended to defeat a
malicious local root administrator who can rewrite protected State and
forge kernel objects; actual systemd, two-host and ARM64 WSS field
acceptance and independent review remain separate gates.

## Managed QUIC/TLS security boundary

The managed QUIC carrier uses real kernel WireGuard inside the fixed
Hysteria app/v2.13.0 UDP forwarding configuration. Admission pins the exact
architecture-specific official executable digest and protected canonical
path. TLS 1.3, exact server SAN verification, and an independent per-Link
Hysteria password are mandatory. Traditional Plain and Salamander require
client-CA mTLS. Explicit Plain + public HTTP/3 allows anonymous real HTTP/3
GET on that same UDP listener, with no client-certificate request. The actual
tunnel still requires its per-Link password plus kernel WireGuard peer
authentication; the listener ACL admits only its exact loopback WireGuard
destination and ends with deny-all. No public WG fallback, unrestricted
proxy, TCP decoy sidecar or disabled server-certificate verification is exposed.

Traditional Plain with mTLS remains the default menu selection. Public HTTP/3
is a separate explicitly selected Plain mode, not Salamander. Salamander is an explicit
per-Link choice using the same fixed pinned helper and the original TLS/WG
authentication requirements. Its independent 256-bit secret is present only
in a protected `obfs-secret` file, the exact private helper configuration and
the sensitive receiver handoff. Both peers must agree on mode and secret.
The expected file set, fingerprints, pinned-generation inspection, Restore,
rollback and retirement bind that optional file to the same generation.
Ordinary State/status/diagnostics expose only the mode and public identity
fingerprints, never the secret. Packet obfuscation is not a reachability or
undetectability guarantee and never authorizes automatic fallback.

The canonical Engine holds maintenance, Link and resource locks, persists
a managed pre-effect journal before private staging or host effects, and
retains executable/material descriptors through verification and State
publication. The ingress DROP guard precedes WG creation; helper shutdown
and positive original WG termination precede guard removal. The committed
State v6 generation retains the v5 original-ownership contract and binds trusted boot/source, namespace, original ifindex,
nft handles, creation/material nonces and protected executable/file identity.
Public names, shape, hashes, nonce markers and source-only birth receipts
alone never authorize adoption or deletion. Historical source-only journals
are immutable and nonpromotable.

These checks retain the documented WSS local-root boundary: a malicious
administrator able to rewrite protected State and forge kernel resources
is outside the provenance guarantee. A retained descriptor prevents ordinary
inode recycling while held; it does not prevent privileged in-place writes.
A successful process launch is not evidence of peer trust or private traffic.

Managed helpers execute the durable canonical path under the exact admitted
systemd policy with `Restart=on-failure`. The legacy creator-process FD path
is never used for managed restart. Current executable, argv, environment,
unit policy, activation edges, process/cgroup/namespace and material identity
are verified before lifecycle effects. Foreign hooks, aliases, restarters or
ambiguous manager observations cause refusal. Dial connects lazily when
forwarded traffic arrives so the first endpoint can be configured before
peer import; authentication and transport failures remain observable.

TLS keys, WG keys, bearer, obfuscation secret, helper configuration and the receiver handoff are
sensitive. Ordinary State contains public fingerprints and provenance only.
Managed process output goes to the existing journal; its actual stderr FD
must match any `JOURNAL_STREAM` identity. Public diagnostics allow only bounded
records attributed to the trusted boot, unit and invocation, then project
recognized events and safe exit/process facts. Raw `MESSAGE`, remote error,
peer address/ID, URI, environment and configuration never become public
error detail. Errors retain lifecycle stage, uncertainty and the next safe
action without echoing input secrets. Do not upload raw protected files or
journal transcripts to an Issue.

Removal verifies the recorded generation even if certificates have expired;
new activation still requires current TLS trust. Retirement requires the
exact successful termination receipt and fresh host/State absence, and
refuses substituted files. A copied receiver handoff outside STL's private
store remains operator-managed. Uncertain operation journals are retained;
neither successful-looking undo nor local namespace vacancy establishes
extinction of an original interface. Explicit recovery must bind the exact
managed attempt and independently prove its required original-termination
or changed-host-kernel condition. A namespace or container restart never
supplies host-kernel extinction. Physical reboot and two-peer acceptance
remain separately authorized deployment activities.

## MASQUE CONNECT-IP authentication modes and owned material

MASQUE private mTLS remains the default: the exact peer certificate SPKI
must pass TLS authentication before CONNECT-IP. Explicit
`public_tls=true` does not require a TLS client certificate; instead
a random 256-bit per-Link bearer is mandatory on the extended
CONNECT-IP request together with exact authority, path and
capsule-protocol verification. The native H2 listener additionally checks
that the raw `:scheme` pseudo-header is `https`. Missing, wrong or duplicate request
authorization never opens the private TUN. First-party GET/HEAD can
return public responses without granting tunnel access. The dialer always
checks the intended server name and the selected trust policy (dedicated
Link CA by default). A self-issued CA is not normally
trusted by public browsers, and HTTP responses alone do not demonstrate
browser-fingerprint parity, website camouflage or censorship resistance.
Both modes reuse the existing owner-scoped protected materials, State,
Engine, receipt-bound retirement and no-silent-mode-transition guards.

The native H3 transport (v0.1.37+) uses the same admission policy over TLS 1.3
and negotiated HTTP/3 DATAGRAM; no early-data tunnel admission. The
pinned quic-go v0.66.0 extended CONNECT parser requires a nonempty scheme
but does not expose the raw `:scheme` in the handler's request object.
STL verifies the HTTPS/TLS transport, exact authority, path and CONNECT-IP
admission; it does not claim a separate H2-equivalent raw scheme check in
H3. Retain the supported upstream interface rather than duplicating the
HTTP/3 parser. Explicit
`server_trust=system` is independent of client authentication. Certificate
manager-owned chain/key references are local to the listener, not part of
the receiver offer; validated renewal does not alter the original Link
identity. External files are not owned by STL and are not retired by Remove.
Invalid renewal cannot disable certificate verification or permit an expired
certificate. A separately configured first-party H3 web origin does not
receive CONNECT or tunnel credentials. See the carrier guide for its local
ownership and request-admission boundaries.

## MASQUE protected material and authentication boundary

The MASQUE private mTLS mode (Stable v0.1.28+) authenticates
CONNECT-IP using TLS certificates with pinned CA/peer identity; the
PublicTLS bearer mode (Stable v0.1.29+) is described above. The public Link
State carries only topology and an immutable exact protected-material SHA256,
not TLS keys.
Root-owned `masque/<link-id>/` files use `0700` directories, `0600` files and
no-clobber writes. Reuse after an interrupted provision requires the complete
original bytes, owner, identity and closed filename set; incomplete/altered
credentials remain quarantined, never silently repaired or adopted. A failed
operation is not permission to delete those files or change unknown services.
Receiver import also verifies the intended local physical underlay *inside*
the Engine Link lock before staging sensitive material. The menu uses hidden
terminal paste and an explicit confirmation; its original sender handoff may
be shared only with live TTY consent and exact committed generation binding.
No CONNECT-IP stream, latency, confidentiality against endpoint compromise,
provider access or censorship invisibility is claimed from local Status alone.
See [MASQUE Carrier](MASQUE-CARRIER.md).
