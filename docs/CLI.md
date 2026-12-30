# CLI, terminal operator workflow and machine contracts

`stl` supports both human-guided local administration and **non-interactive
automation**. The terminal menu is not a machine API. This file is a command
reference, not a timeline of UI iterations, Issues or releases.

For first use start with [README](../README.md). This long reference is
organized into **interactive operation**, **exact CLI commands**,
**machine-readable contracts** and method-specific advanced operations.
Do not read every carrier section to perform a common task.

For Setup Link versions, inversion and payload security use
[PAIRING.md](PAIRING.md); for credential retention/retirement use
[SECURITY.md](SECURITY.md). Actual support on a host is subject to
[SUPPORTED-ENVIRONMENTS.md](SUPPORTED-ENVIRONMENTS.md).

## Interactive operation

**Direction is optional in ordinary guided creation.** For WSS and
QUIC/Salamander, Enter accepts STL's **provisional public Dial/Listen
suggestion**; typing `1` (Listen) or `2` (Dial) at that same prompt
overrides it, so either server may be the public initiator. The suggestion
uses endpoint address scope, with canonical IPv4 ordering when both
addresses have the same scope. It is **not** a peer-authenticated reachability probe, cannot
detect firewall/NAT asymmetry, and does not silently fall back to the other
direction. Review shows both concrete endpoint roles and the selected physical public
listener (address, port and protocol) before fresh `YES` and peer handoff.
An invalid direction entry is explained and re-prompted in place; `q` cancels.
If the listener cannot be reached, inspect both peer diagnostics and safely
retire/recreate the incomplete Link with a different orientation; do not
assume the existing Link will switch roles automatically. The Setup Link
creator may be `Dial` or `Listen`; its imported peer gets the complementary
role. Private application traffic may start
from either end once the Link is usable. Noninteractive versioned request
schemas continue to accept concrete explicit roles: there is no new JSON
`auto` mode or runtime role-switching contract.

GRE/IPIP Native/FOU/GUE and L2TPv3 Direct-IP use reciprocal physical endpoint configuration,
not Dial/Listen. Native WireGuard uses peer endpoints and keepalive;
IPsec/IKEv2 can be explicitly connected from either prepared peer. Check
the selected backend's own prerequisites, connection and diagnostic
semantics rather than interpreting these methods as a compulsory
client/server topology.

On builds with the current five-source Update selector, `sudo stl menu`
→ **Update** chooses the source **before any official GitHub API lookup**:

1. **Official GitHub releases:** browse the immutable official release
   catalogue (`api.github.com`).
2. **Verified local file:** select an original file in `/root/stl/` and
   provide its independently verified whole-file SHA256
   (`stl update --local FILE --sha256 HASH`).
3. **HTTPS release file:** give an original architecture-matched
   `*_local-install.sh` URL at an explicitly trusted HTTPS origin
   (`stl update --url HTTPS_RELEASE_ASSET_URL`); **no manual SHA256,
   publisher-key enrollment or GitHub API is required**. The chosen
   HTTPS origin and its HTTPS redirects are trusted as the source;
   embedded integrity checks alone cannot independently prove GitHub
   publisher identity if the entire launcher has been replaced.
4. **Pinned HTTPS bootstrap:** advanced `install.sh` Mirror with an
   independently obtained bootstrap SHA256
   (`stl update --mirror URL --sha256 HASH`).
5. **Publisher-signed HTTPS bootstrap:** advanced signed Mirror
   (`stl update --signed-mirror URL`), requiring prior **independent
   publisher-key enrollment** and signed metadata rather than a typed
   per-update SHA256.

The **Offline instructions** choice is read-only. Non-catalogue source
choices do not require `api.github.com`. All Update execution paths
retain the installed-root/real-TTY menu gates, source validation,
operator review and fresh exact `UPDATE` confirmation. The selector
persists no Mirror preference or digest and never silently falls back
to another source. The in-memory menu exits after a confirmed Update
attempt, including one with uncertain partial effects.

Published `v0.1.22` has neither this selector nor the short `stl update`
CLI. Published `v0.1.23` through `v0.1.25` have the earlier selector
(official GitHub releases, independently pinned local file, and
independently pinned **Trusted HTTPS mirror** `install.sh`) but **not**
the ordinary `--url` release-file mode. On older installed versions,
download the new complete original one-file installer through the
failure-gated procedure and invoke it with explicit `--update` as
described in [Install/Update](INSTALL.md) and [Mirror](MIRROR.md).

Run `stl` in a real terminal or invoke `stl menu`. Without an
interactive terminal, `stl` prints help instead. The principal tasks are
Create, Import, My tunnels, Test connectivity, Settings, Update and
Uninstall. GRE Native is the default guided Create choice; WireGuard,
IPIP, L2TPv3 Direct-IP (option 8), manual configuration and advanced
encapsulations/IPsec remain discoverable.

- An IPsec readiness error can be inspected using **read-only**
  `stl doctor ipsec --json`. Inspect `provisioning_readiness`:
  only a fresh, qualified exclusive preflight permits **Create tunnel →
  Advanced types → IPsec → PREPARE**, with separate consent for
  actual Link creation. The doctor never repairs an unowned VPN.
  If `ipsec_native_executable_stale` is reported, the running process
  references an unlinked original `charon-systemd` executable after a
  possible package replacement. Admission remains blocked. Verify the
  exact STL service and installed package, review all active IPsec sessions
  and pending operations, and arrange maintenance before any manual
  service restart. Follow the doctor's conditional restart and recheck
  guidance; STL never restarts it automatically for this diagnostic.
  The separate, exact `STOP strongswan.service` restriction is
  documented in [installer ownership](INSTALL.md#installation-and-runtime-ownership).
- When **WireGuard/WSS** or **WireGuard/QUIC** is selected in Create
  or Import, the menu first checks the exact supported pinned companion.
  If absent, installed root operators may choose **Install online**
  (download from the fixed official upstream HTTPS release and validate the
  pinned SHA-256) or **Install local** (reuse an already transferred asset in
  root-owned `/root/stl/`). Both require a fresh exact `INSTALL`
  confirmation and delegate publication to the existing canonical
  companion installer. If the official download is unreachable or fails
  verification, the menu offers the local fallback and exact filename;
  it never downloads arbitrary mirrors or silently installs all helpers.
  Reuse requires BOTH the pinned executable and the original trusted,
  root-owned canonical companion record (exact component, version and
  executable/archive SHA-256 as applicable). A byte-correct executable
  with a missing, changed or unsafe record is NOT adopted or silently
  repaired. Foreign or partially installed identity requires operator
  inspection/reconciliation. The Create/Import Link confirmation remains
  separate. The installed core does not need to be replaced merely to add
  an approved optional companion.
- Creating a Link selects the **other server's** intended underlay IPv4
  (the remote server may be offline). STL uses a local kernel route lookup
  only to suggest THIS host's assigned IP and interface; **no Ping,
  handshake, TCP connection or peer connectivity test is required before
  Create or Import**. If local route/source detection fails, it lists
  assigned local IPv4/interface pairs from `ip -json address show` and lets
  the operator select a uniquely assigned pair. If there is exactly one
  usable local pair, Enter accepts it. On a multi-homed host, even an
  otherwise verified kernel route suggestion offers `m` to explicitly
  choose another uniquely assigned local IPv4/interface. The Engine rechecks the selected
  local address/interface, committed identity, credentials, and conflicts.
  The wizard also suggests an unused private Link Address pair or permits
  manual local/peer tunnel addresses (adjacent /31 and usable /30 by default;
  Advanced accepts explicit IPv4/CIDR including /32 and different valid
  endpoint prefix lengths). IPsec requires matched /31; L2TPv3 needs a
  same-subnet non-/32 pair. Non-on-link GRE/IPIP and WireGuard-family
  prefixes (native WireGuard, WSS, QUIC) may require independently configured
  peer routes. These are not installed by the guided workflow, and the
  review warns before confirmation; saved local State does not prove
  bilateral reachability.
  An unassigned or multiply-assigned local underlay cannot silently become a valid Create/Import source.
- Guided WSS/QUIC uses a 25-second WireGuard keepalive default on each
  peer, now independently configurable from 0 (disabled) to 65535 seconds.
  Invalid input retries without restarting Create. WSS/QUIC TLS SAN
  selection also validates against the chosen physical listener IP and
  that carrier's accepted canonical DNS spelling before confirmation.
- Preview before mutation shows selected backend, both endpoints,
  encapsulation/ports, endpoint-local MTU and effects. Selected missing
  trusted prerequisites can be prepared through one scoped, freshly
  confirmed `PREPARE` plan; actual Create/Import still needs a separate
  `YES`. The installed root-terminal Quick Link import reuses the same
  selected preparation after receiver validation, and repeats the redacted
  Link review before YES. If the receiver inspection executable is positively
  missing, only signed iproute2 preparation is offered first; fresh positive
  receiver assignment is still required before any backend preparation or
  Import. Active saved-Link Repair reuses selected PREPARE for every committed
  mode (including the saved Spoof ingress choice) before its separate REPAIR
  confirmation; paused Links and MTU-only edits do not trigger preparation.
  Restore does not install packages or provision private services unattended;
  resolve missing prerequisites through selected PREPARE/Repair and retry. A real existing official
  `strongswan.service` may be
  stopped/disabled only through the **separate** exact
  `STOP strongswan.service` prompt, warning about immediate VPN
  disruption and independently verified ownership. Foreign or unknown
  services require manual remediation and `RECHECK`.
- After successful local Create, show saved/local success separately
  from measured peer traffic. GRE/IPIP/L2TPv3 plaintext offers can be exported
  again. The original SENSITIVE WireGuard/IPsec/WSS receiver handoff is
  shown after successful menu creation in a real terminal, and retained
  separately for future Share with fresh `SHOW`. Explicit `DELETE`
  removes only that saved handoff, not the active Link or local key.
- For WSS Links, **Local status** uses the same read-only per-Link
  status contract as Native (with WSS helper/guard/kernel state), while
  **Check connection** sends five short private-IP ICMP probes after
  verifying WSS ownership and private route. All-Link diagnostics
  likewise include ordinary active WSS Links. WSS-carrier path MTU is
  **not measured**, so the display never invents a PMTU suggestion.
  The separate `link diagnose-wss` command remains available for
  detailed helper/guard/handshake observations.
- WSS **Share Setup Link** never recreates credentials. On the
  original **sender**, the original menu-saved offer is available
  after a fresh `SHOW`; when created via CLI with an independent
  `--output` file instead, the sender may specify that existing
  root-private original file path after `SHOW`, subject to exact
  sender-Link binding, ownership, anti-symlink and private-mode checks.
  An **importing receiver** does not automatically own or reconstruct
  the original sender's offer. Missing originals are explained
  without calling an absent directory unsafe or exposing secrets.
  Delete receiver link removes only a verified **menu-saved**
  receiver offer while the Link remains active. A successful confirmed
  Remove also automatically deletes only an origin-attested original
  menu-saved offer and its exact nonsecret owner receipt. Public
  `--output` cannot publish into STL's reserved `receiver-handoffs/`
  namespace; ordinary independent private paths remain permitted.
  Older unmarked reserved originals are preserved for explicit inspection
  rather than guessed ownership. Interrupted MASQUE Remove reconciliation
  applies the same cleanup only after verified absence and committed
  recovery. An uncertain Remove preserves the original, and a
  cleanup error reports the committed Link removal as
  `outcome=removed_cleanup_incomplete` with an exact cleanup reason and
  `partial_result.removed=true`, without claiming the private file vanished.
  Status, diagnostics, noninteractive/JSON output and cancellation never
  disclose the private Setup Link.
- Selected-tunnel and replacement-progress action numbers follow the current visible list in display order, from 1 without gaps; 0 returns. Choose by the displayed label and current number. Numeric menu choices are not an automation interface.
- My tunnels offers local Status, Link-scoped Test, Share, details and
  identity-bound Remove. For saved IPsec Links only, **Connect IPsec**
  starts IKEv2 through the canonical locked `connect-ipsec` Engine after
  a fresh exact `CONNECT` confirmation. IPsec Create/Import provisions
  both peers locally but never starts IKE automatically; after import
  on the other server, use Connect IPsec on either peer, then test.
  An already verified matching SA never triggers a second IKE initiation.
  **Test connectivity** never creates an SA, changes services or silently
  repairs. A human Remove requires a fresh `REMOVE`
  after preview. **Remove does not need an online peer, a working Link,
  a current underlay route, or creation-only readiness** for GRE, IPIP,
  L2TPv3, WireGuard, WSS, QUIC or IPsec. It still checks saved ownership
  and verifies the absence of actual host resources before committing.
  Foreign or uncertain local state requires exact owner-scoped recovery;
  it must never be silently forgotten or marked removed.
  **Test connectivity → A Check all tunnels** uses the
  existing versioned all-Link diagnostic report, presented as a compact
  table of peer IP, Ping replies and time-local results. Unverified or
  blocked checks retain their reason/next step; detailed MTU, counters
  and latency remain in the one-Link view. Test connectivity and
  ordinary Status are not repairs.
- Protected Import tolerates only exact `Setup link:` clipboard labels
  and terminal bracketed-paste framing; the encoded URL remains strictly
  decoded and private, and unexpected/incomplete controls are rejected.
  The paste itself is never echoed or displayed.
- A verified IPsec SA requires BOTH inbound/outbound ESP tunnel states
  with the expected scoped XFRM ID, exact peer underlay endpoints, valid
  SPI and a common CHILD reqid. Partial, foreign and unreadable inventory
  remains unknown and cannot initiate IKE or authorize peer probes.
  Verified SA absence is reported as `ipsec_sa_not_established`, with an
  explicit Connect action rather than a generic ping outage.
- The interface presents short, actionable errors with distinguished
  missing, unknown, foreign and partly-mutated outcomes; no automatic
  retries of uncertain host effects. Color is semantic only. Preserve
  `NO_COLOR` (no styling without disabling TTY screen replacement),
  `TERM=dumb` (no ANSI), redirected output, exact copyable opaque values,
  and no secret-bearing or ANSI-contaminated machine output.
  `STL_NO_CLEAR=1` retains an append-only interactive display for
  troubleshooting.
- On installed builds that implement `stl update --url`, the ordinary
  **operator-trusted HTTPS release-file** entrypoint is
  `sudo stl update --url https://YOUR_MIRROR/releases/vX.Y.Z/stl_vX.Y.Z_linux_ARCH_local-install.sh`.
  It consumes the unchanged official self-contained release file from the
  explicitly trusted HTTPS source without a manually supplied SHA256,
  publisher key or GitHub API query. HTTPS/TLS and the embedded archive
  integrity checks are **not** independent proof of GitHub publisher
  provenance for an operator-hosted copy. The **optional independently
  pinned** entrypoints remain:
  `sudo stl update --local /root/stl/EXACT_LOCAL_FILE --sha256 TRUSTED_FILE_SHA256`
  and `sudo stl update --mirror https://operator.example/install.sh --sha256 TRUSTED_BOOTSTRAP_SHA256`.
  Only these pinned paths require a separately authenticated full-file
  or bootstrap digest, never obtained solely from the destination Mirror.
  The optional `sudo stl update --signed-mirror https://operator.example/install.sh`
  uses previously enrolled independent publisher trust and signed metadata.
  Each supported non-catalogue entrypoint validates its source and stages
  a bounded root-private snapshot (a local copy or complete HTTPS transfer)
  before executing installer code; the same
  canonical installer decides ownership, version compatibility, signed
  APT and rollback. No implicit source fallback, remembered Mirror
  preference or companion selection occurs. Published `v0.1.23` through
  `v0.1.25` support the pinned CLI methods but not `--url`; installed
  `v0.1.22` supports neither. Older installations use the guarded
  one-file installer with explicit `--update` in
  [Install/Update](INSTALL.md#update).
- The **Official GitHub releases** Update-menu choice delegates only
  to an independently verified **immutable** published installer for
  forward same-line Stable patch or forward RC releases, under the
  installed-root/TTY and fresh `UPDATE` gates. The other four choices
  use their explicit operator-selected source and their respective
  trust requirements; they are **not** automatic GitHub catalogue
  fallbacks. Major/minor migration, RC-to-Stable, mutable or unknown
  official release artifacts require independent manual verification.
  Uninstall is a guided, individually
  authorized cleanup—not a mass Link or credential purge. Its read-only
  preflight distinguishes active/pending Links and incomplete credential
  retirement from fully retired historical receipts (including MASQUE,
  QUIC, WSS, WireGuard and IPsec). Verified retired receipts remain in
  private State after core Uninstall; they are not authority for an
  empty-State downgrade. Unknown or duplicate JSON fields still block
  destructive maintenance rather than being silently discarded.
  Operator failure pages for selected packages and official releases
  give an authored, non-secret reason category and a read-only next check.
  Confirmed package PREPARE, Update, Uninstall and optional companion
  installation show the **full canonical installer and APT output** in the
  authorized operator's terminal. The normal summary retains a typed
  stage, reason, real child exit code and next action, but does not replace
  the detailed diagnostic text. Never forward protected Link private keys,
  PSKs or Setup Links to ordinary status/machine/JSON output. The reported
  stage alone is not proof of completed host effects.
  APT/installer failures can leave partial package or executable effects;
  neither a failed PREPARE nor a failed update grants permission for a blind
  retry. Machine-readable JSON and protected handoffs remain unchanged.

### Manual GRE/IPIP Native pairing (no Setup Link)

The interactive menu also supports configuring the pair **manually**
when the operators do not want to transfer a Setup Link:

1. On **each** server choose **Create tunnel → Manual connection →
   GRE Native** (or **IPIP Native**) and enter the **other** server's
   reachable underlay IPv4.
2. Set two non-overlapping private Link IP addresses. The values are
   **reversed at the peer**: if A's local/peer are
   `10.235.1.1/30` and `10.235.1.2/30`, then B's
   local/peer must be `10.235.1.2/30` and `10.235.1.1/30`.
3. For **GRE Native**, both sides must have the **same receive key**
   when keyed (including an explicit numeric key of zero).
   Press Enter at the manual key prompt on **both** ends for
   unkeyed GRE. Retrieve an existing peer's **nonsecret**
   key via **My tunnels → Connection details**. A GRE key
   is **not** encryption or authentication.
4. Permit **IP protocol 47** for GRE Native or **IP protocol 4**
   for IPIP Native on the respective provider and host firewalls;
   these are not TCP/UDP port numbers. Apply each local Link
   through its own preview and fresh `YES`, then test
   peer Link Address connectivity.

The manual menu is for **Native** GRE/IPIP. Use the canonical
**Share Setup Link → Import** flow for FOU/GUE and **L2TPv3 Direct-IP**.
For IPIP FOU/GUE the automatically derived UDP receive port can be
overridden in Advanced Create with any valid 1–65535 UDP port; both
peers retain the exact port through Setup Link schema v4.

For **L2TPv3 Direct-IP**, the same Link ID must be shared to derive
exactly complementary kernel Tunnel/Session IDs and Ethernet MACs. Allow **IPv4 protocol 115**
(not TCP/UDP port 115) on both underlays; expect only a locally managed
permanent private-peer neighbor, and verify actual peer-originated traffic.
L2TPv3 traffic is plaintext, unauthenticated and provider-dependent.
On an uncertain L2TPv3 create/remove error, **do not retry the failed
mutation or delete an orphan interface/tunnel blindly**. Check the
machine-readable failure `evidence.rollback` and `next_step`, read the
current Link through `stl link status <ID> --json`, and review
`sudo ip -json l2tp show tunnel`, `sudo ip -json l2tp show session`,
`sudo ip -json address show` and `sudo ip -json neigh show`.
A foreign configured IPv6 address or non-STL neighbor/session requires
the owning operator to reconcile it before STL can safely remove the
pseudowire; otherwise destroying the L2TP session destroys their data.
WireGuard/IPsec
receiver secrets cannot be reconstructed from Connection details;
use the original protected receiver handoff.

## Exact CLI commands

The executable's `stl help` remains the executable-level syntax source.
These commands use the **same Engine**, without independent UI/backend
lifecycle implementations:

~~~text
stl help
stl menu
stl version [--json]

stl link list [--json]
stl link status <link-id> [--sample <duration>] [--json]
stl link diagnose <link-id> [--mtu <bytes> | --sample-inner-mtu] [--json]
stl link diagnose --all [--timeout <duration>] [--parallel <positive-count>] [--json]
stl link throughput <link-id> --confirm <link-id> [--seconds <1..86400>] [--direction send|receive|both] [--protocol tcp|udp] [--parallel <1..128>] [--bitrate <bits/s per stream>] [--payload <UDP bytes>] [--tcp-block <bytes>] [--expected-link <revision>] [--expected-ifindex <index>] [--port <1..65535>] [--observe-load] [--json]
stl link throughput-report --stdin --json
stl link throughput-capabilities --json

stl link preview --stdin [--json]
stl link import --stdin --confirm <preview-token> [--json]
stl link export <link-id> [--json]

stl link create-wireguard --stdin --output <private-file> [--expected-absent] [--json]
stl link create-ipsec --stdin --output <private-file> [--json]
stl link resume-wireguard --stdin --confirm <setup-digest> [--json]
stl link verify-handoff --backend BACKEND --stdin --confirm SHA256 [--json]
stl link recover-handoff --source <private-temp> --output <private-file> --confirm <link-id> [--json]
stl link credential retire <link-id> --confirm <link-id> --public-key <local-public-key> [--json]

stl link activate-ipsec <link-id> --confirm <link-id> [--json]
stl link connect-ipsec <link-id> --confirm <link-id> [--json]
stl link retire-ipsec <link-id> --confirm <link-id> [--json]
stl link reconcile-ipsec <link-id> --confirm <link-id> [--json]
stl link reconcile-xfrm-ipsec <link-id> --confirm <link-id> [--json]

stl link ensure --stdin [--json]
stl link repair <link-id> --confirm <link-id> [--json]
stl link pause <link-id> --confirm <link-id> [--allow-dependent] [--json]
stl link resume <link-id> --confirm <link-id> [--json]
stl link restart <link-id> --confirm <link-id> [--allow-dependent] [--json]
stl link set-mtu <link-id> <auto|unmanaged|bytes> --confirm <link-id> [--allow-dependent] [--json]
stl link set-tx-queue <link-id> <unmanaged|packets> --preview [--json]
stl link set-tx-queue <link-id> <unmanaged|packets> --confirm <link-id> [--allow-dependent] [--json]
stl link remove <link-id> --confirm <link-id> [--json]
stl link restore --all
stl doctor ipsec [--json]
stl maintenance pre-uninstall --json
~~~

### Operation deadlines

Long Link lifecycle operations use their existing per-command defaults
(typically five minutes; protected Spoof operations use two minutes and
selected retirement/reconciliation commands use three minutes). Set
`STL_LIFECYCLE_TIMEOUT` in the command or menu process environment to
override those outer operation budgets. A positive Go duration, such as
`15m` or `2h`, is accepted; `0` disables the outer deadline. Invalid
explicit values fail rather than silently choosing another budget.

For example:

~~~sh
STL_LIFECYCLE_TIMEOUT=15m stl link repair LINK_ID --confirm LINK_ID
STL_RESTORE_LINK_TIMEOUT=2h stl link restore --all
~~~

Restore gives each saved Link and individual pending Spoof retirement its
own budget (30 minutes by default), without a fixed whole-collection
deadline. `STL_RESTORE_LINK_TIMEOUT=0` disables that outer per-operation
budget. Shared maintenance acquisition and empty-state cleanup use the
same configured budget; shared host-policy reconciliation remains
cancelable. Restore uses the committed local endpoint (or the actual
Spoof primary and alternate receiver binds) rather than selecting a new address after network
changes. A positively confirmed missing local address before effects
can wait for assignment events within the existing Link deadline while
ready independent Links proceed. A concurrent committed Remove, Pause or
Edit invalidates an obsolete readiness wait even without a network event.
Restore skips removed or paused intent and re-evaluates changed active intent
within the original Link budget; a missing State file is not proof of removal.
Where the saved MTU policy requires a
source-bound route, confirmed local route unavailability can also wait for
route, rule or address changes within that same deadline. Other Links
are not required to have a usable peer route merely to restore locally. A positive observation only permits
fresh ordinary admission; ambiguity, contradictory observations and
unresolved operations are not blindly retried. No peer probe is required
to establish local assignment. Restore does not alter the host's
addresses or routes to make a saved endpoint available.

A positively identified pre-effect Link-local credential rejection does
not block independent recovery. Missing or changed shared protected roots,
uncertain State publication and shared lock failures retain the batch-stop
boundary, including during preliminary host-policy and retirement recovery.
A failed Link with a verified durable, complete reservation can be
reported and quarantined while independent Links continue. A conflicting
claim or unresolved local underlay producer blocks its dependent, not
unrelated Links. Unverified shared State, locks, restore-unit persistence
or unclassified effects still stop the batch. An expired exact Link-lock
wait is reported for that Link without applying it; independent eligible
Links still receive their own budgets unless the parent Restore was canceled.
During active configurable lifecycle and replacement actions, SIGINT or
SIGTERM cancels the operation and uses the existing owned compensation
paths, including with a zero outer deadline. Replacement preview/stage
receives and validates complete stdin before starting the execution budget
or intercepting signals. An interrupt while waiting for input terminates
the command without waiting for EOF or starting an Engine action.
Tool-level timeouts, protocol limits, resource claims and rollback safety
checks remain in force. These
environment settings are not persisted in State and do not change other
processes.

### Repair and endpoint-local MTU edit

Choose **My tunnels -> Repair tunnel** to reapply the selected saved local
Link without constructing new pairing material. The equivalent machine
command is:

~~~sh
sudo stl link repair YOUR_LINK_ID --confirm YOUR_LINK_ID --json
sudo stl link set-mtu YOUR_LINK_ID 1300 --confirm YOUR_LINK_ID --json
~~~

Repair reuses the ordinary Engine Ensure admission and backend transaction
on **fresh committed intent under the Link lock**. It is not a forced
restart, peer connection test, installer, or authorization to bypass a
backend-specific recovery journal. A healthy Link can return unchanged;
a missing saved Link cannot be created or resurrected. IPsec peer initiation
remains a separate explicit Connect operation.

**Edit MTU** is available for GRE (Native/FOU/GUE), IPIP
(Native/FOU/GUE), L2TPv3, native WireGuard, IPsec and the retained
WireGuard interface of WSS/QUIC, and helper-owned MASQUE H2/H3. Set
an explicit byte count, "auto" (local conservative estimate, not measured
peer PMTU) or "unmanaged" (stop management without resetting the live
MTU). Existing backend/route/capability validation remains authoritative.
WSS validates the actual IPv4 loopback UDP capacity (the pinned wstunnel
binary forwards datagrams in WebSocket frames over TCP); QUIC uses its
pinned helper's datagram capacity and verified underlay minimum. Neither
subtracts native WireGuard overhead from the physical device MTU.
A paused edit tunes a verified retained down interface, or saves only if
the interface is absent; explicit Resume applies saved intent. The menu
rejects stale previews; CLI targets currently committed intent. If repair
would interrupt a known dependent, review it before allowing disruption.
MASQUE applies the selected local MTU in its helper at creation (including
its packet buffers), never with a competing kernel-only writer. A changed
startup size recreates the exact selected helper/TUN without re-pairing or
rewriting original protected files. Auto retains the existing 1280-byte
default. Unmanaged keeps the last configured startup size and makes no
live MTU write. Paused changes save without starting the helper. Status
reports the saved policy, startup size and verified effective MTU
(`masque_mtu`, null effective size when unobserved). Spoof retains its
independent adaptive MTU creation contract.
For IPsec, an actual change of saved MTU policy is admitted directly
when the validated backend plan requires no XFRM/VICI reconstruction.
If reconstruction is required, the Engine rejects the edit before
host Apply or desired-state commit with reason
`ipsec_mtu_repair_required`. Run Repair with the existing saved intent,
then retry the MTU edit after successful local recovery. An unchanged
MTU policy can still reapply the original committed intent. Uncertain
or interrupted ownership journals retain their separate reconciliation
requirements; Repair is not a bypass.

These operations may restore missing owned resources or interrupt traffic;
they do not re-pair the peer or verify delivered application traffic.

### Replace transport without losing the original (Issue #284)

In **My tunnels**, select the original and choose **Replace transport**.
The initial reversible source is managed MASQUE (H2/H3); the successor
adapter is GRE. Native GRE preserves the two private host addresses using
suitable native prefixes. FOU/GUE use the existing GRE configuration and
host admission. Other transitions require the relevant adapter capabilities,
not another menu-specific transition implementation. The original Link ID
and material remain intact until the operator explicitly commits. The
successor uses a fresh Link ID. For independent tunnels on disjoint
addresses, ordinary Create / Import remains available.

Review the two endpoint addresses/prefixes, physical underlay, GRE receive
identity, local MTU/queue policy, dependencies, and security change. MASQUE
authenticates and encrypts the carrier; GRE does neither, including keyed
GRE. Cutover can interrupt the original and dependent applications. This is
a local workflow, not a two-host transaction or a seamless migration.

Automation uses the same Engine and versioned desired-Link input as Ensure:

```bash
stl link replace preview OLD_ID --stdin --json < successor.json
stl link replace stage OLD_ID --stdin --confirm PREVIEW_TOKEN --json < successor.json
stl link replace peer-setup OLD_ID
```

Use the exact token returned by preview. If reported configured dependents
may be disrupted, review their identities and pass `--allow-dependent`
to stage. Stage records the plan and reserves resources without switching
the live tunnel. Share the returned ordinary, credential-free Setup Link
with the other server. On that server, select its own original, pass the
Setup Link through `--setup-stdin` instead of `--stdin` for preview and
stage, and confirm its own token. Each endpoint keeps its own saved MTU
policy by default. An explicit supported desired MTU policy can override
it. The Setup Link does not transfer the sender's endpoint-local tuning.

When both servers are ready, perform the following on each, with its own
original ID and token:

```bash
stl link replace cutover OLD_ID --confirm TOKEN --json
stl link replace verify OLD_ID --confirm TOKEN --json
```

Cutover revalidates the staged topology, current reservations, original
material, and live host resources. It pauses the original and establishes
the successor. The trial retains all original protected material. Verify
checks positive local ownership and activation, including managed MTU
where applicable. Test actual traffic from **both** servers using the
normal connection diagnostics or applications. The response always
reports `peer_connectivity: "not_measured"`; a successful local transition
does not prove peer reachability.

After bilateral checks and an explicit decision, use:

```bash
stl link replace commit OLD_ID --confirm TOKEN --peer-confirmed --json
# OR, before a commit decision:
stl link replace rollback OLD_ID --confirm TOKEN --json
```

Commit durably records the decision, verifies the successor and retires
the original using the existing ownership/credential cleanup path. It is
not reversible. Rollback removes only the proven committed successor and
re-establishes the original's saved intent (including originally paused
intent), after checking actual resource vacancy. Canceling a staged plan
does not cut traffic. A paused original need not have its old physical
address still assigned: its exact material, ownership and vacancy are
checked, but rollback retains it paused. An originally active Link still
requires the restart preflight needed to restore it. Coordinate rollback
on both endpoints as needed.

Use `stl link list --json` to discover pending replacements and
`stl link replace status OLD_ID --json` for their recorded phase and token,
even when the original has been removed during finalization. The menu
routes either committed participant to the same progress screen. Its
confirmation is bound to the displayed phase; if another STL action
changed that phase, refresh and confirm again. Continue
only the recorded operation with `stl link replace continue OLD_ID --confirm
TOKEN --json`. A staged plan requires explicit cutover or cancellation.
See [operator recovery](OPERATOR-RECOVERY.md#interrupted-staged-transport-replacement)
for partial outcomes and uncertain host effects.

JSON uses the normal versioned error envelope. `action_impact`
distinguishes `read_only`, `stage_without_cutover`,
`cancel_without_cutover` and `may_interrupt_traffic`. Both human
and machine results include the interruption/security notices, and stage
returns the exact confirmed `known_dependent_links` from the durable
plan.

If final journal publication fails, the error envelope also carries a
`terminal` result with the canonical outcome, original/successor IDs and
lifecycle, publication state (`not_published` or `unconfirmed`), and
a recovery token. `completed` remains false. Retain that token. If the
journal is still present, use its normal recorded action; if absent, use
the supplied token with `continue` to re-attest the unchanged terminal
State without replaying any host lifecycle effect. The state-only
response has `action_impact: "state_only"` and
`local_verified: false` because no current runtime probe is performed.
The recovery token is a witness of the exact current terminal State, not
a credential or historical audit receipt. See the recovery runbook for
protected handoff cleanup.

Error evidence prefixed
`replacement_suboperation:` describes the last canonical Engine
sub-operation, **not** the whole multi-step handover. Always read the current
replacement phase before retry. Successful responses distinguish local
verification, action completion and the recorded phase; none is a
measurement of peer traffic.

### Pause, resume and restart (local activation)

The GRE and IPIP adapters (Native, FOU and GUE), native L2TPv3 Direct-IP,
native WireGuard, IPsec ESP/NAT-T, managed WSS/QUIC, MASQUE H2/H3 and Spoof Direct TUN implement this transition. Do not emulate it with arbitrary interface or service commands. The menu exposes actions only where the adapter implements them.

- **Pause:** bring the exact owned native interface administratively down,
  stop the exact owned MASQUE or Spoof helper, or verify absence; retain the committed configuration, resource claims,
  and pairing identity, and persist local paused intent. Repeat Pause to
  correct verified local drift. No peer change.
- **Resume:** explicitly reconcile the selected saved local configuration
  and enable or recreate its owned interface; clear paused intent only
  on committed success. Repeated Resume of an active healthy Link is
  idempotent.
- **Restart:** an explicit down/up transition on the same verified owned
  native interface, a stop/start of the exact managed MASQUE or Spoof helper, or
  reconciliation of absent resources from saved intent.
  Restart of a paused Link is rejected; Resume is the explicit choice.
  It may interrupt traffic. It is not a peer restart or pairing reset.

Native WireGuard retains its protected key, configured peer and reserved UDP
port when paused. The Linux interface down transition releases its live UDP
sockets; resuming or restarting must verify that the port can be reopened.
Administrative activation does not guarantee a fresh peer handshake or
connectivity. The existing `resume-wireguard` handoff retry does not override
paused intent. If Resume must recreate an absent native WireGuard interface
and its final administrative-up acknowledgement fails, compensation checks
the exact newly created generation and observed state before deleting it.
A failed Resume does not clear paused intent; uncertain or changed ownership
is reported for reconciliation rather than deleting a possible replacement.
Managed WSS and QUIC Pause collects the selected owned helper, then brings the
original WG interface down. It retains the ingress guard, ifindex, live
MTU, protected credentials, claims and pairing. If the original survives
but its ingress guard is missing, Pause quiesces the selected Link and
restores verified protection through existing guard admission; an
unrestored guard is not successful Pause or recovery. Verified old-kernel
extinction with absent resources does not require creating a guard.
Resume enables the guarded original WG before starting the helper;
Restart collects the helper before the down/up cycle. A helper must
reacquire its reserved local UDP port (dial forwarding for WSS; listener
or dial forwarding for QUIC) without conflicting all-state socket
occupancy, rechecked after collection and before helper start. Retained-device activation needs no responding peer or
route recalculation; actual reconstruction still requires the existing
trusted kernel-extinction and host-admission rules. A loaded inactive helper
is not a collected helper. An unresolved retained-activation journal blocks
replay, including RestoreAll for a paused Link, without stopping independent
siblings. Explicit `reconcile-wss-original ID --confirm ID --json` or
`reconcile-quic-original ID --confirm ID --json` verifies the same original
and reconciles to the prior saved intent (quiescent if superseded for WSS),
rather than deleting the device or committing an interrupted request.
QUIC additionally binds the original kernel boot, network namespace,
protected material and executable identity, and exact verified guard
handles. Only a guard created and attested in the retained transaction
may update those handles. A later explicit Resume may be requested
after recovery. The existing cold-boot recovery remains distinct.

Spoof Pause stops and collects only the selected transient helper and its
nonpersistent TUN and removes its managed ingress delta. Saved intent, exact
claims, protected material, peer binding, path history, adaptive MTU policy
and local TX queue policy remain committed. Restore skips paused intent.
Resume creates the local original helper/TUN from saved configuration; peer
connectivity is not required for local success. Restart stops the selected
owned invocation and starts a new one. A changed or uncertain generation
retains the existing recovery journal rather than adopting another runtime.

IPsec uses the same local administrative transition on the exact owned XFRM
interface. Pause retains the protected PSK, scoped VICI connection and
resource claims; the shared strongSwan daemon remains active and IKE/CHILD
SAs may remain negotiated. It does not claim that IKE or the peer stopped.
Connect is denied while saved intent is paused. Resume/Restart re-enable
the original device or use the existing journaled reconstruction path
when scoped VICI/XFRM resources are missing. They do not initiate an IKE
exchange if no SA is negotiated: use Connect when the peer is ready.
When only the original XFRM administrative state needs changing,
Resume/Restart preserves the live MTU and saved policy without a route
lookup. Actual reconstruction or explicit MTU-policy changes use the
canonical MTU validation, bound to the proven original ifindex (the
durable creation ifindex for a new XFRM device).
An interrupted paused reconstruction retains its exact journal and saved
intent. Restore reports the outstanding obligation even for a paused Link;
independent Links can still be restored. Follow the returned reason and
next step. For a proven completed scoped VICI issuance (or a retained-device
pre-issuance journal with both VICI objects verified absent),
`stl link reconcile-ipsec <link-id> --confirm <link-id> --json` verifies the
original device and protected credential, restores administrative down
where necessary, and clears only the exact recoverable journal. If the
device was reconstructed, its saved managed MTU must also be verified on
that generation. Reconciliation leaves the Link paused; Resume remains
explicit. Uncertain issuing phases, missing provenance, unverified device
identity or ambiguous publication require the indicated owner verification
or existing XFRM abort procedure. Do not retry an uncertain daemon write,
adopt a replacement, erase journals, or infer success from name presence.
For Remove, a missing or stopped private IPsec service is not by itself
an error or evidence of vacancy. When its exact local manager, process,
VICI socket, IKE port and scoped XFRM inventories positively establish
absence, STL can finalize the committed Link through its durable Remove
journal without starting or installing strongSwan. The original protected
credential is retained for receipt-bound retirement (or its absence is
independently proven). An interrupted Remove can use the same evidence
through `reconcile-ipsec`. Unknown or surviving resources still require
exact-owner recovery; this path never unloads an unadmitted daemon.

A Remove journal now records a trusted kernel boot identity when available.
If the original ifindex disappeared before the recorded device-deletion phase,
a proven later boot and complete current owner-alias, XFRM and daemon vacancy
allow no-effect reconciliation. Same-boot unexplained loss is not proof of
deletion. For an older journal without a trusted generation, explicit
`reconcile-ipsec` can record a recovery boundary only after full current
vacancy; follow its diagnostic for an operator-approved local reboot and
subsequent reconciliation. Do not recreate the original tunnel or erase
State to satisfy recovery.

Both Remove and successful Remove reconciliation retire the exact
menu-owned original receiver offer and its provenance. If that cleanup
is incomplete, use `stl link retire-ipsec <link-id> --confirm <link-id> --json`
to resume from the committed receipt, including after one of the two files
has already been retired. Operator-supplied CLI output files and substituted
or unverified files are never adopted for deletion.

See [IPsec E2E](operations/IPSEC-REAL-E2E.md) for the packet and recovery tests.

Native L2TPv3 retains the exact tunnel, session, Ethernet identity, address
and firewall claim when paused. Linux may flush the permanent peer neighbor
on interface down. Resume/restart prepares the exact derived permanent entry
using exclusive ifindex-bound creation before enabling the interface. Down
state permits an empty peer slot or that exact dormant entry (including
after a failed pre-up Resume); neither implies peer connectivity. Foreign
entries or ambiguous session/owner identity block mutation. Pause needs no
working peer route; a fully absent committed Link can be resumed explicitly.

Managed MASQUE Pause stops the referenced original systemd unit, verifies
process exit and nonpersistent TUN absence, and permits unit collection.
Resume and Restart create a new verified unit using
the same protected material and saved MTU. Neither requires a responding peer.
The Link ID, resource claims and pairing are retained. The TUN interface
index may change. The systemd reference scopes the job to the original
unit definition, including legitimate manager-driven reincarnation; it
is not an atomic invocation-conditional Stop. Partial or foreign runtime
identity is not adopted. Interrupted effects retain their journal;
explicit verified-absence reconciliation of Pause commits paused intent,
whereas interrupted Resume or Restart retains the previously saved intent.
Remove of a paused Link retires its exact protected generation without
starting the helper. Local activation is not a peer traffic measurement.

#### Edit TX Queue

Choose **My tunnels -> Edit TX Queue**. Enter an explicit packet count
(including zero where the kernel accepts it), or **unmanaged**. Review saved,
effective and requested values, possible interruption and known dependent
Links; then confirm. This changes only the selected endpoint. It does not
modify the peer, pairing, protected TLS material or global kernel defaults.

~~~sh
sudo stl link set-tx-queue YOUR_LINK_ID 2000 --preview --json
sudo stl link set-tx-queue YOUR_LINK_ID 2000 --confirm YOUR_LINK_ID --json
~~~

The numbers above are examples, not recommended defaults. GRE, IPIP,
L2TPv3, native WireGuard, IPsec and WSS/QUIC use the retained kernel interface: a
healthy active Link does not need a forced restart for a queue-only edit.
Spoof Direct TUN also uses a live, verified original helper-owned interface
for queue changes without changing its adaptive MTU or carrier settings.
Its helper reads committed local queue policy on TUN creation; the
publication/startup lock prevents automatic recreation from racing a
selected policy edit. Paused Spoof queue edits save the policy for explicit Resume without starting the helper.
If local repair is necessary, the normal lifecycle and dependent-Link
checks still apply. MASQUE H2/H3 applies the setting through its helper;
a changed active policy can recreate the helper and TUN, changing its
interface index and interrupting connections. A matching healthy policy
is a no-op. A paused edit retains the administrative state: apply to a
verified down retained interface, or save only after verified absence.
Unmanaged means no further queue writes, not restoration of a guessed
value. Managed policy is reapplied by Resume, Repair and Restore as
applicable, or by the MASQUE and Spoof helpers on their own recreation. Status reports
saved policy and effective packet count (unknown if unverified); MASQUE
also reports these in diagnose. Queue length is not backlog or measured
goodput. No throughput improvement is implied.

Restore skips healthy paused Links, including after reboot, but reports unresolved recovery obligations; ordinary Ensure,
Import, Repair, and MTU edit do not silently resume them. Remove still
works for a paused Link using exact ownership. Managed MTU compensation for
native GRE/IPIP, L2TPv3 and WireGuard restores the captured live MTU of the
verified reconstructed interface, not a recalculated policy or a kernel
default. Failed Remove compensation
reconstructs the original administrative state without bringing an
originally down interface up. An interruption before a durable commit can
leave the previous saved intent and a different local state; inspect status
and reconcile explicitly. External host
changes are not continuously supervised. State v8 introduced endpoint-local
pause intent; older saved State migrates as active, not paused. State v9
adds endpoint-local TX queue policy; older State migrates as
unmanaged (no queue writes). Neither policy is supplied by the peer handoff.
The desired-link request format remains unchanged. An older binary cannot
safely consume new State.

For pause/restart, review potential traffic interruption, including
dependent tunnels and the current session. A known configured dependency
(using this Link's private address as local underlay, directly or
transitively) requires explicit `--allow-dependent` or a fresh interactive
confirmation acknowledging those IDs. The reported set is not a full
network topology or a guarantee that external consumers are unaffected.
No child Link is modified.

The generic CLI/JSON contract is the same regardless of caller (human,
NODRIX, or another controller); no interactive text parsing required.

Removal is **local, not a connection test**: it works with a dead peer,
lost underlay route and previously lost STL-owned ingress firewall rule,
using the exact committed Link ownership and current host inventory.
GRE/IPIP Native, FOU and GUE plus native L2TPv3 recover their original
rule without recalculating it from the current route. Native WireGuard,
WSS/QUIC and admitted IPsec already avoid peer-route dependencies.
The runtime used by a removal constructs only the saved Link's backend,
so an unrelated optional backend's readiness cannot block it.

An unresolved partial removal, a missing rollback credential needed for
**live** host effects, unknown kernel/service resource identity, or an
unadmitted IPsec VICI writer is **not** permission to delete another service.
An IPsec Link whose entire scoped XFRM/VICI/SA/policy footprint is proven
vacant and whose protected original PSK file is independently proven absent
is the narrow exception: ordinary Remove (and explicit interrupted-journal
reconciliation) can complete State cleanup, retaining a distinct durable
`verified_absent` retirement receipt without inventing a digest. This path
never calls VICI unload, XFRM deletion or credential deletion; it rechecks
absence under the canonical locks before every no-effect journal transition.
A symlink, unreadable/corrupt/foreign private file, missing trusted
credential directory, remaining SA/policy, competing journal, changed
interface identity or any uncertain observation still blocks Remove.
These are explicit local reconciliation gates; the CLI must not report
success without proof.
For interactive use choose **My tunnels -> Remove this tunnel** and
confirm `REMOVE`; a separate Link's resources are not selected.


**Read-only/local observation:** `list`, `status`, `preview`,
`export`, `doctor`, `maintenance pre-uninstall` and `version`.
`diagnose` is host-state read-only but can send bounded ICMP probes.
`throughput` explicitly generates TCP or UDP traffic. `export` deliberately
discloses a plaintext Setup Link and must never be treated as an ordinary
diagnostic result. **Host/credential mutation** is explicit in create,
import, pause, resume, restart, activate/connect, ensure, repair, set-mtu, set-tx-queue, remove, restore, retire or
reconciliation commands; recovery of an original private handoff
mutates only its verified protected file, not network state.

## Machine-readable response contract

Most commands with `--json` emit exactly one bounded object with
top-level integer `schema_version: 1`. The **output** version is
independent of a desired-link **input** version and of the Setup Link
pairing version. Consumers must branch on documented typed fields and
exit codes, not the English text of the terminal menu.

| Command | Data/meaning |
|---|---|
| `version` | Version, built commit and build date |
| `link list` | `links` in stable Link ID order, containing public desired state; not proof of live interfaces |
| `link status` | Link identity and an independently verified selected backend/interface/counters, with `connectivity: "not_measured"` |
| `link status --sample` | Explicit passive local traffic interval, shared `traffic_observation`, findings, and `connectivity: "not_measured"` |
| `link diagnose` | Verified Link, public backend observations, bounded ICMP quality/RTT/loss/jitter and measured/conservative MTU information |
| `link diagnose --all` | `operation: "link_diagnose_all"`, outcome, ordered checks, totals for observed/blocked/unknown |
| `link preview` | Receiver-oriented nonsecret metadata and credential-presence flag; eligible payloads yield `import_confirmation` |
| `link export` | Intentional `setup_link` disclosure plus pairing/CLI version and public metadata |
| `link ensure`, `link import`, `link remove` | `operation`, `link_id`, `changed`, `removed` on confirmed local Engine success |
| `link repair` | Same local lifecycle result; existing saved Link only |
| `link pause/resume/restart` | Same result plus `desired_changed`, `desired_lifecycle` (active/paused), verified `local_activation` (up/down/absent and ifindex if present), optional `known_dependent_links` |
| `link set-mtu` | Same result plus `desired_changed`, independent of `changed` (local resource effects); an unmanaged opt-out may change only desired state |
| `link set-tx-queue --preview` | Read-only `current` (saved/effective queue), `requested`, desired lifecycle, expected impact and known dependent Links |
| `link set-tx-queue --confirm` | Local lifecycle result with `tx_queue_policy`, desired_changed, changed and verified local activation |
| IPsec doctor | Backend, `runtime_mode: "native_exclusive"`, classified checks and `activation_allowed`; successful admission is not peer traffic |

The existing `changed` flag describes Link-resource effects (including
managed MTU and TX queue writes), not independent host restore-unit persistence
publication. A successful operation can restore that persistence
while returning `changed: false`. Policy edits report `desired_changed`
separately. Supported-backend status (and MASQUE diagnose) adds `tx_queue` with `saved`, `effective_packets` (null when unknown), and `state` (unmanaged, matched, drift or unknown).

List/status/health entries add `desired_lifecycle` (active, paused or
superseded) and `local_activation_supported` (implemented adapter
capability, not host readiness). Paused status reports the observation
`local_activation.state` as down, absent, up (drift), or unknown. It
never claims a verified operational interface or measured connectivity.
For active GRE/IPIP/L2TPv3/native WireGuard intent, failed live verification is still a nonzero
status with the top-level typed `error`. When the committed Link is known,
the error response also includes its `link` summary, `interface_verified:
false`, `connectivity: "not_measured"`, and ownership-verified
`local_activation` (down, absent, up, or unknown). Unknown is not evidence
of absence; an observed administrative-up interface alone is not operational
verification. For GRE/IPIP FOU/GUE, the backend state includes
`receive_mapping_verified: true` only after exact local receiver verification.
Failures report `fou_receive_mapping_missing`, `fou_receive_mapping_conflict`,
or `fou_receive_mapping_unverified`; the administrative interface may still
be up. GRE/IPIP/L2TPv3 omit unobserved optional counters rather than reporting
false zeros, including failed supplementary acquisitions when required
runtime reinspection succeeds. WireGuard/WSS/QUIC similarly omit unavailable
public handshake/transfer values; measured values keep their numeric types.
Contradictory identity or failed/interrupted required verification is an
inspection failure, not optional telemetry. WSS/QUIC private-route evidence is bound to the observed
original interface index. This allows consumers to recognize interrupted transitions
without treating a failed status as healthy or launching peer probes.
For Spoof, an observed `local_activation.state: up` is based on the
exact committed claims, original helper invocation and exclusive private
TUN descriptor, not a peer response or an inferred interface name.
The interface name is the committed `link.throughput_interface` in that
same status envelope; use its observed ifindex together with
`link.provider_identity` and `saved_observation_consistency`. This is a
point-in-time witness, not a persistent kernel generation token. Peer
reports require the same current helper invocation ID, PID and freshness.
A report from a pre-upgrade helper without the invocation ID is unverified
peer evidence; this does not disable its tunnel or invalidate local ownership. A
pending local-host recovery yields a typed error and unknown local
activation rather than positive attachment or passive traffic evidence.
Single-Link diagnose and throughput reject paused intent with
`link_paused`; all-Link diagnostics report blocked paused entries
without initiating their peer probes. A blocked dependency transition
includes `known_dependent_links` in the failure envelope and the same
actual IDs in human/terminal denial output.

A lifecycle error is a redacted, nonzero, versioned result with stable
`error.code`, `reason_code`, `next_step` and optionally safe
`evidence` about Engine stage, host mutation, desired-state commit
and rollback. Unconfirmed mutations use `outcome: "unconfirmed"`
and `reconciliation_required: true`; any partial result is
reconciliation evidence, not success. Exact payload bytes, arbitrary
display names, protected paths, private keys and daemon stderr are
excluded from generic errors/status.

Exit statuses are `0` for verified success, `2` for invalid
usage/input, `4` for unsupported/unavailable backend and `1`
for other state, operation or observation failure. For all-Link
diagnostics, `4` indicates blocked Links with none unknown, while
`1` means unknown/interrupted observation. An empty successfully
loaded Link list can yield `0`, but that does not prove network health.

### Desired-state input schemas

`link ensure --stdin` accepts **strict data-only JSON** (not a
`stl://` Setup Link). Version 1 fixes the public Link fields:
`id`, `display_name` (optional), `underlay.local/peer`,
`addresses.local/peer`, `backend`, `encapsulation`, and
`gre` options `key_enabled`, `key`, `ttl`, `tos`,
`disable_pmtud`, `checksum`, `sequence`, `udp_port`.
A GRE key value of zero and an absent key are distinct.

Example public **schema v1** request (illustrative addresses only):

~~~json
{
  "schema_version": 1,
  "link": {
    "id": "lnk_0123456789abcdef0123456789abcdef",
    "underlay": {"local": "192.0.2.10", "peer": "192.0.2.20"},
    "addresses": {"local": "10.80.20.0/31", "peer": "10.80.20.1/31"},
    "backend": "gre",
    "encapsulation": "native"
  }
}
~~~

**Input schema v7** extends v2 with an explicit IPIP FOU/GUE UDP
receive port, e.g. `"ipip":{"udp_port":1}` (valid 1–65535). The
field is invalid for Native IPIP and unrelated backends. Ordinary
IPIP FOU/GUE without an override still uses the previous
Link-ID-derived port and frozen v1/v2 schemas. Custom-port IPIP
exports `stl://4.` Setup Links; automatic-port IPIP remains v2.
The exact saved port governs FOU/GUE mapping, UDP firewall rule,
collision checks, Verify and owner-scoped Remove.

**Input schema v2** deliberately extends the same frozen v1 Link
object by only an optional endpoint-local `mtu` policy, for example
`"mtu": {"mode": "auto"}` or
`"mtu": {"mode": "manual", "bytes": 1400}`.
`{"mode": "unmanaged"}` opts out. Omitted policy on legacy
requests is unmanaged; importing a peer Setup Link does not copy the
sender's endpoint-local MTU. An old schema-v1 request must not erase
a previously managed MTU policy by accident. Do not extend a frozen
nested wire contract just because an internal Go struct gets a field.

Both readers reject unknown nested fields, duplicate/case-variant
keys, invalid versions, nulls, arrays, oversized/multiple payloads
and invalid backend/encapsulation/address combinations. Unknown
future versions exit as unsupported rather than being silently
interpreted as v1 or v2. This input **never** accepts recipient
private keys/PSKs or arbitrary commands.

`ensure` and `remove` invoke the canonical Inspect/Plan/
re-inspect-under-lock/Validate/Apply/Verify/Commit Engine, not a
different implementation. `changed: false` describes local
convergence only. An existing Link ID cannot silently be reassigned
a new backend by the current Engine; replacement/failover is not an
implicit `ensure` feature.

## Pairing, export and confirmed import

Supply even plaintext Setup Links on **stdin**; never pass sensitive
Quick Links in `argv` or shell history.

~~~sh
stl link preview --stdin --json < /root/private/received.stl
stl link import --stdin --confirm <import_confirmation> --json < /root/private/received.stl
stl link export <saved-plain-link-id> --json
~~~

Preview does not mutate State or inspect/repair the active host. For
eligible plaintext GRE/IPIP (including custom-port IPIP v4), L2TPv3,
configured WireGuard v3 or strict 32-byte PSK IPsec v2 offers, it returns a lowercase SHA-256
`import_confirmation` over the exact normalized URL. Import requires
that **same** URL and token, then recipient-oriented inversion and
a separate authorized Engine operation. Token matching detects a
different payload; it does **not** authenticate its author.
The machine preview includes the explicit configured IPIP FOU/GUE UDP
port in `ipip.udp_port` for pairing v4. Default/Native IPIP offers omit
the optional field; preview does not assert observed native configuration.

**Wrong-receiver and underlay diagnosis:** Both **interactive and
confirmed CLI Import** share one bounded, read-only local IPv4 assignment
check across GRE, IPIP, L2TPv3, native WireGuard, IPsec (both ESP and
NAT-T), WSS and QUIC Setup Links. The check runs after the exact
confirmation and canonical receiver inversion but **before** the first
new protected key/TLS provisioning or IPsec pending-State publication.
After entering the canonical Engine, a **second admission** runs under
the Link/maintenance locks immediately before native WireGuard/WSS
credential staging, under Link/resource locks before IPsec PSK/pending
State. QUIC also checks under the Link/maintenance locks **before
any shared Ensure State transition**, then checks again under its
resource/restore locks before the first protected creation journal.
A historical WireGuard removal receipt (whether its original key has
been retired or not) **reserves that Link ID against QUIC Create/Import**;
rejected QUIC Import must preserve the exact existing receipt. Address
changes during lock waits therefore fail before new protected effects.
A missing/ambiguous receiver **local underlay** or unavailable/incomplete
inventory refuses Import before new recipient credentials or host effects;
the operator is told to inspect `ip -json address show`, verify
**both** endpoint IPs on the sending server, and generate a fresh handoff
if the receiver was mistaken.
IPsec NAT-T may traverse a translator, but the current IPsec Engine still
requires `Underlay.Local` to be **uniquely assigned on this host**;
a translated public address is not a replacement for the configured local
binding. Verify external NAT mapping separately. A *matching* local address
is not sender authentication or proof of remote connectivity.

This is an **operator preflight**, not a new pairing authority. CLI
`link preview --stdin` and `preview-wss`/`preview-quic` remain
host-independent and read-only, without local address inspection. Sender
`resume-wss`/`resume-quic` continue using their exact existing
credential/ownership recovery path rather than interpreting the receiver
as the current local host.
Canonical Engine Plan/Validate independently rechecks local endpoints and
ownership under locks against changes after preflight. A complete bounded
inventory can establish an absent or duplicated local address, reported
through typed `local_underlay_not_assigned` or
`local_underlay_ambiguous`. Incomplete/malformed inventory is always
unverified, never a proved wrong recipient. Typed cancellation, timeout,
and bounded-output overflow remain distinct; a failed operation after
earlier protected credential staging retains its exact reconciliation
warning and is not automatically cleaned up. The new Import admission
does not erase any preexisting credential or pending State. Local
Interface assignment is managed by the host and is not atomic with STL's
protected-file writes; Engine Plan/Validate retain their separate final
checks before host effects.

**Late IPsec creation diagnostic:** IPsec ESP and NAT-T perform a final
local IPv4/interface read inside Engine Apply, just before issuing
the XFRM device creation command. If this read fails, the typed cause
remains visible through specific `ipsec_xfrm_underlay_*` reason codes
(cancel, deadline, capture limit, missing/ambiguous or unverified).
The evidence still marks `stage=apply` and
`host_mutation=attempted`: pre-effect PSK and exact recovery
journals may already exist. Preserve them; inspect this Link's State,
XFRM/VICI journals and local assigned IP before owner-scoped
reconciliation. The failure must not be presented as though backend
Apply had never been entered. Setup Links/PSKs/private TLS data and raw
OS output are never emitted in these explanations.

The regular saved-State export command is intentionally restricted to
credential-free GRE/IPIP/L2TPv3; a valid sender's private receiver credential
cannot be reconstructed from stored public State. Guided sender
Share instead uses the original protected handoff after new consent.
WireGuard v1/v2 and IPsec v1 legacy offers, or IPsec v2 with
noncanonical/non-32-byte PSKs, may remain previewable but cannot
be activated by silently guessing or migrating keys. Exact backend,
address and full Link identity mismatch at import is a conflict;
the importer does not replace an existing Link of a different identity.
A successful import means local convergence, not peer traffic.

For exact Setup Link schema fields, legacy-version behavior and
receiver-side inversion see [PAIRING.md](PAIRING.md).

## Protected sender workflows

Since Stable **v0.1.31**, the native WireGuard sender validates all
committed and pending canonical resource reservations before its private
key, pending State or sensitive receiver handoff is staged. Pre-staging
collisions produce an actionable `resource_conflict`. Earlier published
versions may instead leave an original pending sender that requires exact
`resume-wireguard` recovery; never regenerate or overwrite that identity.

For automation, WireGuard and IPsec sender creation accept a
public-only versioned request via stdin and write one SENSITIVE
receiver handoff to an **explicit existing private absolute output
path**. The CLI does not choose a new export directory or overwrite an
existing file.

Illustrative WireGuard sender request:

~~~sh
stl link create-wireguard --stdin --output /root/private/peer.stl --json <<'JSON'
{
  "schema_version": 1,
  "underlay": {"local": "192.0.2.10", "peer": "192.0.2.20"},
  "addresses": {"local": "10.80.50.0/31", "peer": "10.80.50.1/31"},
  "listen_port": 51871,
  "peer_port": 51872,
  "local_keepalive": 25,
  "peer_keepalive": 0
}
JSON
~~~

The guided menu chooses its own private per-Link handoff store; the
non-interactive command does not create that extra implicit copy.
Sender staging durably reserves the exact public Link/offer digest
and its own protected key **before** the original secret-bearing
URL is published through atomic `0600` no-replace output. A
failed/incomplete attempt can leave protected pending intent and
credential files; never assume it is safe to regenerate a receiver
secret, delete a key or reuse the Link ID.

An exact saved or pending resource conflict (including two Link IDs whose
existing WireGuard naming contract maps to the same interface, or an occupied
UDP listen port) is checked before the sender stages its key, pending State or
one-time receiver handoff. This returns a typed `resource_conflict` and an
explicit next action; no conflicting resource is adopted or deleted. If a
failure occurs **after** staging, preserve the original handoff and resume
the exact identity instead of generating new private keys.

If the original complete handoff survives, `link preview --stdin`
provides the digest and `resume-wireguard --stdin --confirm
<setup-digest>` can retry that same sender identity. A crash-staged
`.stl-handoff-*.tmp` may instead be published by
`recover-handoff --source ... --output ... --confirm ...` **only**
after exact matching pending sender identity, digest, original
credential and owner-private inode checks. Public recovery cannot
publish inside the menu-reserved `receiver-handoffs/` namespace. If a
historical guided Create crashed with its original temporary there,
recover it to an independently chosen private destination **outside**
that directory on the same filesystem; only that exceptional source
supports a cross-directory, no-clobber move. The recovered output is
operator-owned, receives no invented menu-origin receipt, and must be
retired explicitly when no longer needed. That command performs no Link
mutation, rekeying, service startup or remote transfer.
Lost/unsafe/orphaned original material requires explicit operator
reconciliation, not wildcard deletion.

### Native sender verification contract (version 1)

Discover support per mode in `stl link capabilities --json`:
`sender_verification_version: 1` indicates support for IPsec (ESP/NATT),
WireGuard-WSS, WireGuard-QUIC and MASQUE.

```text
stl link verify-handoff --backend BACKEND --stdin --confirm SHA256 --json
```

Supply the retained original private handoff on stdin; BACKEND is one of
`ipsec`, `wireguard-wss`, `wireguard-quic`, `masque`. SHA256 is the
existing setup/offer confirmation digest, computed by the canonical preview
contract (the terminal newline is not part of the offer digest). Do not
put the private offer in argv, logs or normal job output.

The successful JSON envelope contains `schema_version`, `operation`
(`link_verify_handoff`), `link_id`, `backend` and `verification`:

- `phase`: `pending`, `committed` or `staged_legacy`.
- `proof`: `original_digest` means durable original issuance digest and
  protected local material matched. `legacy_credential_intent` means
  matching public intent and protected credential evidence but no original
  issuance digest. Do not infer exact historical issuance from that result.
- `reconciliation_required`: an unresolved host operation must be handled
  through the corresponding existing reconciliation contract; do not
  interpret verification as permission to replay it.

Verification does not activate, reconfigure, issue keys or commit Link
State. It proves neither host health nor delivery to a remote peer.
An invalid, foreign, retired, mismatched or missing identity returns a
nonzero status with a secret-safe error. For automated recovery, require
the original-digest proof and the expected phase and independently verify
any required host health; historical credential equivalence is not exact
issuance proof. No command can reconstruct an original lost private offer
from its digest.

IPsec `recover-handoff` also accepts a matching committed sender with its
existing PSK and returns the verification object. The original protected
inode and no-clobber publication checks still apply. Native WireGuard's
pending recovery behavior is unchanged. Carrier-specific `resume-wss`,
`resume-quic` and `resume-masque` retain manual repair behavior but first
verify the original sender, retain current saved local tuning, and refuse
unresolved host journals. They do not generate new credentials.
The established manual WSS `link ensure` retry with the exact reserved
intent remains available after proven owner-scoped host reconciliation,
using the existing protected local credentials and provider checks. It
does not verify the private handoff; use `verify-handoff` for that proof.

A repeated `link remove` on an ID with no committed Link returns
`saved_link_not_committed` without attempting another host removal or
claiming an earlier teardown succeeded. Inspect `stl link intent <id> --json`
for outstanding recovery and retirement receipts.

After successful WireGuard Remove and independent resource-absence
checks, `link credential retire` requires the exact removal receipt
and expected local public key; it cannot be authorized from an
absent Link alone. When the `wg` inventory is unavailable, the
alternative read-only vacancy proof requires both an inactive running-kernel
WireGuard implementation and absent standard userspace UAPI endpoints,
in addition to the applicable interface, firewall and socket checks.
A fully vacant QUIC original with verified old-kernel extinction does not
need the launch executable to finalize Remove, but its exact recorded
material, durable journal and retirement checks remain required.
IPsec uses corresponding exact staged
`activate-ipsec`, `connect-ipsec`, explicit
`reconcile-ipsec`/`reconcile-xfrm-ipsec` and receipt-bound
`retire-ipsec`; PSK retirement does not require a currently
running strongSwan service. An independently verified already-absent
IPsec credential uses a separate no-digest retirement receipt; ordinary
present credentials continue to require exact SHA-256 identity at deletion. Unknown VICI/XFRM effects and absent
recorded original ifindex are not deletion authority. `stl doctor
ipsec --json` is read-only and distinguishes absent/unknown/foreign
from positively admitted private runtime.

## Diagnostics and explicit traffic

`link status` verifies a local owned interface and public backend
state/counters, **not** the remote peer's reachability. A
`link diagnose` probe can measure Link Address replies, RTT,
loss and jitter; ICMP rejection/no reply remains inconclusive.
Its local automatic MTU is a conservative bound until suitable
path measurement is available. `link diagnose --all` uses one
stable, ordered saved-State inventory and independent Link checks;
`--timeout` accepts a positive Go duration such as `10m`
and starts before inventory loading. Each Link has a bounded
probe budget; there is **no arbitrary Link-count cap**. The optional
`--parallel <positive-count>` (default `1`) observes up to the requested
number of **independent** Links concurrently using the same saved-State
snapshot and overall `--timeout`. Actual workers never exceed the number of
Links in that verified snapshot; this is not a product-imposed quota. Results always remain sorted by Link ID regardless
of completion order. More concurrent probes can increase short-lived
host/network load; no Link/route/firewall/service is changed.
If a run is interrupted, incomplete or unprocessed Links remain
unknown. An interruption before trustworthy inventory produces an
error, never a fabricated empty successful batch. The report
may omit unverified counters rather than reporting false zeros.

### Passive traffic sample

Since v0.1.39, from a selected tunnel choose **Live traffic**, or choose
**Local status**, then **S — Sample traffic**. Enter a duration (default `3s`, for example `30s` or `1m`).
Enter repeats the default at the duration prompt; `0` returns without
sampling. Ctrl+C cancels an ongoing sample. After a result, sample again
or press Enter to return. The prompt explicitly lists both actions.
Ordinary Local status remains immediate.

CLI and automation use the same observation:

```bash
stl link status YOUR_LINK_ID --sample 3s
stl link status YOUR_LINK_ID --sample 30s --json
```

The duration is positive, not a traffic quota. STL reads verified local
interface counters twice; it sends no test packets. Short endpoint
ownership checks are coordinated with lifecycle operations, but no
lifecycle lease is held during the selected wait. If saved identity,
replacement phase, interface identity or MTU changes between samples,
the command does not report mixed-generation rates.

The human output groups average RX/TX, changes during the sample,
cumulative totals, MTU and queue evidence. `OK`, `WARNING` and
`UNKNOWN` remain readable without ANSI color. Warnings report evidence,
not a guessed root cause. The JSON `traffic_observation` contains
actual midpoint interval and bounds, timestamps, per-direction rates
and optional kernel counters. Missing fields mean unknown; observed zero
means zero. Counter resets suppress interval rates/deltas, not verified
current totals. A typed error contains a reason and next step when
ownership, route, lifecycle, or an interrupted sample prevents a
verified result. No traffic, state changes, daemon or history store is
introduced.

TX queue length is an observed interface setting, not backlog. Optional
`tc` qdisc statistics are separate per-queue records with their own
observation times. Queue identities are matched by kind, handle, parent
and root; no parent/child sum is calculated. An observed drop-counter
reset or unmatched queue has no comparable delta. A same-identifier
unobserved queue replacement cannot be excluded. Missing queue evidence
does not imply zero drops or erase independently verified interface counters.
A positively observed conflicting interface or route invalidates attribution. This is local activity, not receiver goodput,
capacity, a remote counter or a continuous graph.

### Explicit benchmark

Throughput is an **optional deliberate traffic-generating test**,
not a cap on tunnel throughput. The remote operator must first
start a listener bound to the **remote server's own Link Address**.

On the **remote peer**, replace the example private address with
that server's actual Link Address:

~~~sh
iperf3 --server --bind 10.80.20.1 --port 5201
~~~

On the **local client**, substitute the saved Link ID obtained from
`stl link list` (the same ID is required twice):

~~~sh
sudo stl link throughput YOUR_LINK_ID --confirm YOUR_LINK_ID --seconds 3 --json
~~~

A missing or mismatched `--confirm` for a valid selected Link ID is rejected
before any runtime checks or throughput traffic. Human and JSON errors
explain the confirmation problem and the required matching saved ID;
the existing `invalid_request` reason and exit code 2 remain unchanged.

The default is a three-second, single-stream TCP send test, on port 5201.
To measure both directions **sequentially**, select `--direction both`.
Use `--direction receive` to ask the peer to send back. You can choose
duration, parallel streams, port, and a per-stream bitrate in decimal
bits/s. The remote listener must use the chosen port and private Link
Address; for both directions it must accept two sequential tests (not
exit after a single one). For example:

~~~sh
sudo stl link throughput YOUR_LINK_ID --confirm YOUR_LINK_ID --direction both --seconds 30 --parallel 4 --json
sudo stl link throughput YOUR_LINK_ID --confirm YOUR_LINK_ID --protocol udp --direction receive --seconds 10 --parallel 2 --bitrate 125000000 --payload 1200 --json
~~~

Since v0.1.40, machine clients can first call `stl link throughput-capabilities --json`:
this does not read Link State or send Link traffic. The typed capability
describes the invocation/report contract, the local iperf3 compatibility
observation, supported workload ranges and explicit UDP rate requirement.
A missing or unverified tool is not eligible for a native invocation.
Use `--tcp-block <bytes>` for an exact TCP write block (native range
1–1048576); `--payload` remains UDP-only. No omitted bitrate is silently
converted to zero/unlimited. Requested and reported block lengths are
separate fields.

Machine clients may pass `--expected-link <revision>` from
`link list --json` or `link status --json` (field `throughput_revision`),
and optionally `--expected-ifindex <index>` from a current verified
local activation observation. An explicitly stale revision or attachment
is refused before active Link probes, using the existing Link lease.
The ordinary confirmation-only invocation remains supported. See the
[attempt and attachment contract](DIAGNOSTICS.md#throughput-machine-contract).

The second example requests 125 Mbit/s **per stream** (250 Mbit/s total
offered load), not guaranteed delivered throughput. UDP requires explicit
`--bitrate`; `0` means unlimited test pacing. Without an explicit payload,
iperf3 selects its UDP datagram size. For an intentionally fragmented
payload, the result is not an outer-path PMTU measurement. Duration is
per direction, 1–86400 seconds, and stream count 1–128: the actual
iperf3 upstream bounds, not ongoing STL throughput or Link quotas.
Long or unlimited-rate tests can consume Link capacity and keep the
selected Link lifecycle lease busy until completion or interruption.

Both control and data sockets stay bound to the verified local private
Link address and interface. STL checks exact committed ownership,
route/source and compatible iperf3 3.11+ (3.x); no fallback to the physical
underlay or arbitrary destination, no automatic peer listener or background
test. The remote operator should bind its server to its private Link
interface too, and use an updated iperf3 build on both hosts.

JSON distinguishes sender and receiver rates and actual measurement
durations; TCP retransmits are included when supplied. UDP exposes
the receiver's loss, jitter, packet count and actual selected payload.
With both directions, output contains `measurements` in requested order
and `status: complete` or `partial`; a failed second direction retains the
verified first result and exits nonzero with a reason and next step.
No missing metric becomes a fabricated zero.

For independently correlatable session and stream evidence, capture the
native report at the separately authorized peer as described in
[DIAGNOSTICS.md: independent endpoint evidence](DIAGNOSTICS.md#independent-endpoint-throughput-evidence).
The additive `native_evidence` object has its own version and completeness
status. `stl link throughput-report --stdin --json` projects a compact
native server report without contacting the network or reading Link State.

Add `--observe-load` to measure private ICMP RTT/loss (including p50/p95)
during each iperf client invocation, approximately one echo per second,
and read local kernel interface packet/byte/drop/error counter deltas.
The window includes connection setup and shutdown; it is not proof of
steady-state saturation. Preflight RTT is reported separately and is
not guaranteed idle. Interface deltas include all traffic on the Link,
not just the benchmark; unavailable or reset counters are not zero.
Only verified completed echoes count; an interrupted echo is not loss.
The optional observer does not alter MTU, queues, pacing or routes.
It binds the initial statistics snapshot to the backend-verified interface
index; an unavailable or changed identity suppresses attributed load
evidence without discarding independently valid receiver goodput.
The same passive projection appears as
`load_observation.local_interface_traffic`, with its own actual counter
window distinct from the client invocation and sender/receiver windows.
The existing load counter fields remain compatible. Each completed
measurement also includes `comparison_context`: local STL/build and
iperf3 versions, timestamps, configured private/underlay endpoints,
encapsulation, MASQUE transport when applicable, and saved MTU/TX queue
policy. Together with the existing protocol, direction, duration,
parallel streams, requested bitrate, port and payload, these support
portable before/after comparisons of equivalent workloads. Configured
endpoints are not proof that the WAN path remained identical. Receiver
goodput is the benchmark metric; local RX/TX includes all observed
traffic. No automatic comparison of incompatible workloads, throughput
target, or change to the benchmark's traffic budget is implied.


For detailed MTU/quality semantics see
[DIAGNOSTICS.md](DIAGNOSTICS.md). For uncertain Engine outcomes
before retry see [OPERATOR-RECOVERY.md](OPERATOR-RECOVERY.md).

## Managed WireGuard over WSS/TLS (Stable v0.1.10+)

The managed WSS carrier first shipped in official Stable v0.1.10;
source changes after a release are not available in that prior binary.
Start the **guided** path using STL menu:
Create tunnel → WireGuard / WSS + TLS. Enter the peer public address and
private Link IPv4 /30 or /31 pair, then accept the provisional public
direction with Enter or select `1` Listen / `2` Dial in the same prompt.
Choose **Private mTLS** (default) or **Public TLS** after direction.
Public TLS lets an ordinary TLS client reach the listener without a client
certificate; it does **not** expose private WG UDP to unauthenticated
requests. Real WebSocket Upgrade still requires the exact Link path and
secret bearer. The pinned wstunnel replies HTTP **400** to unrelated GET
requests; it does not produce an ordinary website, Chrome fingerprint, or
publicly trusted certificate. Keep the selected mode identical on both
peers and create a fresh Link for a mode change.

The next prompts collect WireGuard UDP listen/peer ports, WSS TCP port,
private forwarding UDP port and TLS server identity. The menu checks the optional pinned helper, shows an
effect summary, and requires fresh YES before host mutation. On the receiver,
Import setup link → WireGuard / WSS + TLS uses hidden paste, receiver-facing
preview and a separate YES. Existing Native/FOU/GUE/IPsec menus are unchanged.

For noninteractive automation on the **listening** machine, place this public
JSON in a temporary input file or pass on stdin, with real interface/underlay
values. It deliberately contains **no credentials**:

~~~json
{
  "schema_version": 1,
  "underlay": {"local": "198.51.100.21", "peer": "203.0.113.22"},
  "addresses": {"local": "10.75.0.1/30", "peer": "10.75.0.2/30"},
  "listen_port": 51821,
  "peer_port": 51822,
  "role": "listen",
  "tcp_port": 443,
  "public_tls": true,
  "remote_forward_udp_port": 53001,
  "local_keepalive": 25,
  "peer_keepalive": 25
}
~~~

Create a private **0700** directory for the sensitive receiver file, then:
~~~sh
sudo stl link create-wss --stdin --output /root/private-stl/wss-receiver.json < public-wss-request.json
~~~
This generates both WireGuard identities, two separate TLS leaf keys signed
by a fresh ephemeral Link CA, and an independent 256-bit bearer token. The
**original** recipient file is sensitive: transmit through an authenticated
encrypted channel, never paste into Issue/PR/log/terminal history. On the
receiver, inspect the transported file's receiver address/role and obtain
the printed byte-specific preview digest:
~~~sh
sudo stl link preview-wss --stdin --json < /root/private-stl/wss-receiver.json
sudo stl link import-wss --stdin --confirm LOWERCASE_64_CHAR_SHA256 < /root/private-stl/wss-receiver.json
~~~
The receiver's private settings and role are inverted; the first server
does not need a second setup transaction. Both operations run via the same
canonical Engine and exact per-Link locks. Both locally ensured endpoints
are still not proof of an actual Link; check the following on **each**:
~~~sh
sudo stl link diagnose-wss lnk_0123456789abcdef0123456789abcdef --json
ping -I LOCAL_PRIVATE_IP PEER_PRIVATE_IP
~~~
Diagnostics report Helper/Guard readiness, kernel WG handshake timestamp
and transfer byte counts separately; process readiness alone cannot attest
mTLS or application delivery. The generic `link diagnose <id>` now sends **five** bounded
owner-scoped private-IP ICMP probes for verified managed WSS Links.
`link status <id>` verifies local WSS helper/guard/WG ownership and
counters without pinging; `link diagnose --all [--parallel <positive-count>]`
reports measured WSS peer replies independently of any other Links.
WSS **PMTU is not measured** or guessed from Native WireGuard
overhead; an explicit WSS `--mtu` attempt is unsupported.
A previously committed, durably superseded WSS original still has
reason `wss_original_superseded`, saved Link disposition
`quarantined_old` and `superseded_by` in the batch JSON. It is
**not** actively probed or treated as a healthy current Link.
An interrupted batch still reports unobserved entries as unknown.

Use dedicated `link diagnose-wss` for detailed WSS host status.
Short ICMP health does not replace actual bidirectional application
TCP/UDP tests before workload routing. On a restarted host, the already
persisted Link can be reconciled through the existing Engine restore or a
versioned desired-State v3 Ensure request. Never regenerate a WSS offer to
resume an already allocated Link identity.

~~~sh
sudo stl link remove LINK_ID --confirm LINK_ID
# Only if Remove committed but returned an explicit retirement failure:
sudo stl link retire-wss LINK_ID --confirm LINK_ID
~~~
Remove first verifies owner-scoped helper/guard/kernel absence, then retires
the Link's protected TLS/bearer/WG secrets under the same Engine locks using
the durable exact removal receipt. A failed secret-retirement phase leaves
its receipt retryable; a retired Link ID cannot be reused. Arbitrary
**operator-selected exported handoff paths** remain operator-managed and
must be separately retired from their external storage after confirmation.
WSS management first used State v4; Stable v0.1.16 introduced State v5
for managed QUIC; State v6 added versioned QUIC obfuscation/material
contracts; State v7 added MASQUE-aware Link and retirement history.
See [current State compatibility and rollback](INSTALL.md#current-state-compatibility-and-rollback)
for the current writer. Never strip receipts or change schema numbers
to force an older executable to manage newer State.

### Ubuntu AppArmor confinement of `wg` (WSS host preflight)

Some Ubuntu releases, including Ubuntu 26.04, enforce a separate `wg`
AppArmor profile. Its packaged file rule may allow `wg` to read keys only
under `/etc/wireguard/`, whereas STL intentionally stores per-Link private
WireGuard credentials under `/var/lib/simple-tun-link/credentials/` and
passes an already-verified file descriptor to `wg`. If the active profile
does not permit that file, `wg set` may fail with `fopen: Permission denied`
**after** STL has created an nft ingress guard and an original kernel WG
interface. The protected crash journal then correctly blocks a blind import
retry; the generic CLI failure does not prove rollback or host vacancy.

Before the first WSS Create/Import on a confined host, the operator should
check `aa-status` and inspect `/etc/apparmor.d/wg` for the effective
`wg` profile. With **explicit host-security approval**, use the packaged
`include if exists <local/wg>` integration point, not a change to the
vendor-owned `wg` profile. A narrowly scoped **read-only** site addition in
`/etc/apparmor.d/local/wg` can admit only STL's protected WireGuard keys:

~~~text
owner /var/lib/simple-tun-link/credentials/lnk_*.wgkey r,
~~~

If that local file already exists, preserve its contents and review the
merged policy. Have the host administrator validate and reload **only**
the `wg` profile through the supported `apparmor_parser` workflow, then
verify it stays in `enforce` mode. Never turn AppArmor off, switch the
profile to complain/unconfined, loosen private-key file permissions, move
secret files to a publicly accessible location, or alter SSH/default routes.
The `owner` rule does not override Linux DAC: STL's root-owned 0700
credential directory and 0600 key files remain prerequisites.

If the journal already exists and either the WG interface or nft guard is
present, **do not** re-run `import-wss` or invoke vacancy-only reconciliation
just because the AppArmor rule is now corrected. Inspect the read-only
`stl link plan-wss-replacement LINK_ID --json`; any original-resource
reconciliation must independently verify its journal nonce, kernel ifindex,
owned nft guard and helper state under the Engine's exact-object safety
checks and the owner's explicit authorization. Only then retry the original
protected handoff. See
[Ubuntu AppArmor administration](https://ubuntu.com/server/docs/security-apparmor/)
and [Ubuntu WireGuard bug 2151123](https://bugs.launchpad.net/bugs/2151123).

### No-reboot WSS recovery and independent replacement plan (Stable v0.1.10+)

When an original WSS Link fails after a crash, **inspect and recover it first**.
A failed handshake, a DOWN interface, an absent interface in one namespace,
or a failed helper does not establish that the original kernel WireGuard object
has been deleted: it may have moved into another network namespace.

~~~sh
sudo stl link plan-wss-replacement OLD_LINK_ID --json
~~~

This is **read-only**. The schema-v1 report distinguishes
`crash_journal_quarantined` (including an interrupted initial Create
without a committed Link), `committed_health_unverified` (not proof of
failure), and `removed_identity_reserved`. It reports whether the
original's State/resource reservation and crash journal remain, and gives
explicit recovery and replacement steps. It performs NO kernel, nft,
systemd, credential, State or reboot mutation. The result never certifies
current host-wide vacancy or deletion of a hidden original. A blocked
`diagnose-wss` reports `wss_crash_quarantined` with this command as the
next step; an untrustworthy live inspection reports
`wss_host_observation_unverified`. A blocked ordinary Ensure/Remove
on a committed locally missing original reports
`wss_original_unverified`; an unfinished original journal reports
`wss_crash_quarantined` before host Apply. Each points to the read-only
replacement plan rather than instructing blind retry. These are
**errors**, not successful connectivity checks.

If the original cannot be safely restored or removed, an operator may
provision a **fully separate** WSS Link on both peers without first
rebooting the host, using the normal menu or `create-wss`,
`preview-wss`, and `import-wss` above. Pick a new Link ID,
fresh WG/WSS credentials and new private Link subnet, and separately
admitted WG UDP listen/peer ports, WSS TCP and forwarding resources.
Send the sensitive new peer handoff through an authenticated channel.
Only after both sides are created and private-IP traffic is verified
should external workloads be redirected to the new addresses. The
canonical Engine rejects shared reserved claims and verifies actual
host collisions; a plan is not permission to overwrite them.

**Important: prevent old-Link resurrection after the next reboot.**
For an *already committed* old WSS Link, after the new Link is fully
committed **and bilateral private-IP traffic has been independently
verified**, explicitly mark the old one as logically superseded:
~~~sh
sudo stl link supersede-wss OLD_LINK_ID --replacement NEW_LINK_ID --confirm OLD_LINK_ID --json
sudo stl link plan-wss-replacement OLD_LINK_ID --json
~~~
Run this separately on each endpoint with locally matching committed
old/new WSS IDs. Confirmation requires the exact original ID and
verifies that the new Link has independent WSS identity, protected
issuance, owned resources and no unfinished crash journal. The marker
`wss_superseded_by` is written atomically on the original committed
State, **not** in a fabricated Crash Journal or retirement receipt.
The result is `outcome: quarantined_old` (not a claim that peer traffic
was tested by STL); `old_restore_blocked: true`,
`original_deletion_proven: false`, `host_mutated: false`, and
`replacement_traffic_verified: false`. Ordinary Ensure and
post-reboot RestoreAll will not replay the superseded original, even
after a trusted new kernel generation; the old Link still retains its
original claims and credentials. `link list --json` marks it
`disposition: quarantined_old`, and `link status` /
`link diagnose-wss` refuse to present it as active. Marking is
idempotent but cannot be silently reversed or retargeted. A failed
new-Link Apply never qualifies for supersession.

For an *uncommitted* original with only an initial-Ensure crash journal,
there is no committed desired Link for RestoreAll to replay; keep its
journal and reservations until independently reconciled. The explicit
supersede-wss command therefore applies only to committed originals.

The old crash journal, committed Link when present, host-resource
reservations and original credential identities **remain quarantined**
until positively proven original-object compensation, deletion and
receipt-bound retirement. They are not silently deleted, adopted or
retroactively certified by the new Link. A quarantined old committed
Link can still appear in the configured inventory; this is **not**
a claim that it is operational. If no safe independent ports/subnet,
peer handoff or host admission exists, report the exact obstacle:
the no-reboot path is not an unconditional guarantee. A real host
reboot remains a separately approved exceptional recovery route,
not a prerequisite for trying a disjoint new Link.

### Ordinary committed WSS original-generation admission (Stable v0.1.10+)

A committed `wireguard-wss` Link whose original WG interface is missing
from the local network namespace CANNOT be automatically recreated by
`link ensure` or `link restore --all`, nor removed by `link remove`, from
that absence alone. The original may survive DOWN in a different namespace
and later reactivate. This is true even if its nft guard and helper were
removed externally before the first `Remove` (no Crash Journal yet).
STL preserves committed State, owned claims and credentials and reports
failure before mutation. On a supported native host, an earlier trusted,
versioned kernel birth checkpoint stored with the committed Link and a
DIFFERENT currently attested host kernel generation plus strict host vacancy
can authorize legitimate post-reboot recovery. Missing/untrusted legacy
birth records cannot be silently upgraded or used as extinction evidence:
a healthy visible original no-op Ensure or sidecar repair preserves these
empty fields and does not report a covert authority change. Only creation
of a verified NEW original can record its newly witnessed birth.
Successful ordinary WSS Remove creates a receipt containing explicit
`wss_original_termination` proof. `retire-wss` refuses legacy or missing-
proof receipts, not just live interfaces or matching keys. A full host
reboot or manual State reconciliation requires separate Owner action;
never edit State JSON or delete a foreign guard to force an apparent success.

### Owner-gated WSS whole-kernel-reset reconciliation (Stable v0.1.10+)

When a durable WSS crash journal has lost its original, in-process
kernel deletion proof, **do not** clear it from missing local WG/UDP
observations. A moved DOWN interface can become active again. A
real full-kernel reboot, separately planned and authorized by the
Owner, terminates ALL original kernel WG objects across namespaces.

```sh
# Before the separately authorized full-host reboot:
sudo stl link arm-wss-cold-boot LINK_ID --confirm LINK_ID --json
# After that real reboot and independently verified current host absence:
sudo stl link reconcile-wss-cold-boot LINK_ID --confirm LINK_ID --json
```

The first command durably checkpoints the kernel boot UUID into the
original protected journal together with the versioned trusted
`cold_boot_source` marker, **does not reboot**, changes no host
resources and retires no credentials. UUID-only checkpoints recorded
by earlier candidate builds lack this marker and cannot be re-armed or
reconciled by the cold-boot route: preserve their original protected
State/journal and follow the Owner-gated manual recovery plan. Both
commands fail closed unless
running in the initial host PID namespace with an unshadowed original
kernel procfs `/proc/sys/kernel/random/boot_id` (no bind-mounted or
container-generated UUID). A root shell inside a container cannot
bypass this safety gate; keep the journal and follow the operator
recovery runbook on an independently verified host. The second refuses the same
kernel boot or unarmed journal, rereads original State ownership,
claims and committed credential identity, confirms complete current-
boot helper/nft/WG/socket vacancy and commits the exact one-time
State transition without modifying host networking. For an original
committed LEGACY repair, it preserves all original identities and issues
a dedicated `wss_cold_boot_restore` one-use witness in State; it does
NOT silently invent original birth provenance. A subsequent authorized
`link restore --all` may create the missing original only with a trusted
current kernel source, independently empty host inventory and the
exact original committed issuance/claims. The witness is durably SPENT
alongside a new pre-effect crash journal before any host mutation;
successful creation replaces it with the actual NEW birth source.
If that restore crashes, the original journal and spent token prohibit
automatic replay until another independently armed and Owner-approved
full-host reboot. Ordinary no-op Ensure, Remove and legacy journal-only
clearance cannot consume or renew the authority. Committed Remove
produces a fingerprint-bound receipt; separate `retire-wss`
is still necessary and fail closed. For committed Ensure/repair the
committed Link and credentials remain intact for authorized restore.
Owner approval is **mandatory for the external whole-host reboot**;
the CLI never schedules, performs or authorizes it. Read full
preflight, namespace ownership, backup, failure and rollback plan in
[operator recovery](OPERATOR-RECOVERY.md#managed-wss-executable-manual-cold-kernel-reboot-recovery).

### WSS R2: crash-safe preparation and explicit vacancy reconciliation

Interrupted WSS Ensure/Remove or repair may leave a **durable,
nonsecret** pre-effect journal. Until resolved, the Link and its
planned resource identities are reserved against automatic replay and
conflicting allocations.

A **verified original-kernel deletion witness**, not merely the
absence of local `wg` interfaces, a socket or a helper, is necessary
before a previously interrupted WSS transaction can be cleared.
Namespace migration can hide an existing but DOWN WireGuard object
without leaving a visible UDP socket. The following explicit
reconciliation commands fail closed and retain the original journal
when that positive witness is unavailable, even if the local
inventories look empty. An initial, uncommitted Ensure with proven
original absence may otherwise have been eligible for an
exact-credential retry:

```sh
sudo stl link reconcile-wss-vacant LINK_ID --confirm LINK_ID --json
```

This initial-Ensure command never changes any host object or credential.
The present R5 safety implementation deliberately **does not issue a
retirement witness from namespace-local absence**; a pre-kernel,
guard-only crash can therefore remain quarantined even if the guard
was later removed externally. The explicit Owner-approved cold-kernel-reset
recovery path above is now implemented for a lost witness; without
its durable pre-reboot checkpoint and strict post-boot checks, the
original journal remains quarantined. No stale journal may be silently replayed.

For a **previously committed Remove**, whose host effects have entirely
disappeared, use a separate confirmation path:

```sh
sudo stl link reconcile-wss-removed LINK_ID --confirm LINK_ID --json
# Only after that State-only commit:
sudo stl link retire-wss LINK_ID --confirm LINK_ID
```

The Remove path requires the exact original committed Link, resource
claims, private TLS/authorization fingerprints and pre-effect journal.
Absence of helper/WG/nft resources is necessary but NOT sufficient:
this read-only recovery command cannot invent the original ifindex-
deletion proof lost with an earlier process. If no positive original-
object or attested kernel-generation evidence survives, it fails closed
without deleting State or publishing any receipt; use the separately
Owner-gated cold-boot or exact-object recovery path instead.
It does not mutate host networking or protected files. The receipt can
delete only SHA-256-matching original issuance-time TLS/auth material,
never a same-name or same-mode replacement.

If a host effect is present or ownership cannot be independently
verified, neither *vacancy-only* command is a general cleanup mechanism.
The current WSS-capable Stable runtime provides two separately confirmed
recovery modes.

For an interrupted **committed Ensure/repair** whose original host effects
are all absent, use:

`sh
sudo stl link reconcile-wss-repair-vacant LINK_ID --confirm LINK_ID --json
sudo stl link restore --all
`

The repair-vacant command confirms the original committed Link, claims
and actual issuance-time credential file contents. It does not issue
its own original WG deletion witness, so unknown previously interrupted
cleanup remains quarantined. A verified successful original-object
recovery may clear the pending journal without changing the Link,
object nonce, claims or fingerprints ONLY when the committed original
has trusted historical birth provenance. Legacy committed repairs
instead retain the original journal even after exact original-object
compensation and strict host vacancy. The JSON result truthfully reports
`journal_cleared:false` and `manual_cold_boot_required:true`;
use Owner-gated, separately armed whole-kernel reboot recovery to
create one future original rather than invent a birth identity.

For a **live, originally attributable interrupted host effect**, use:

`sh
sudo stl link reconcile-wss-original LINK_ID --confirm LINK_ID --json
`

For retained local-activation journals (positive `activation_ifindex`),
this command verifies original ownership, protected material and exact
index, then converges to the committed active/paused intent; superseded
originals remain quiescent. It neither deletes the WG device/guard nor
retires credentials. Success reports `journal_cleared:true`,
`local_activation_verified:true` and `host_vacant_verified:false`.
Unknown/replaced original identity retains the journal; existing armed
cold-boot and independent replacement recovery remain available.

For creation/repair/removal journals without that retained-index authority,
the original-object compensation path below remains unchanged.

The canonical Engine holds maintenance, Link and resource locks. The
128-bit original creation nonce appears in the nft guard rule, systemd
unit description and kernel WG alias. WG creation first uses an exclusive
unpredictable nonce-derived staging name; it is then tagged by ifindex
and only then renamed to the stable name. Linux does not publish
the alias atomically with the kernel NEWLINK. An unmarked staging
interface, even if nonce-named, empty and down, has no reliable proof
that STL created it; it may have been created by another actor between
the guard and STL's exclusive NEWLINK. The command **always rejects**
such a pre-alias object, retains the ingress guard and original journal,
and never deletes that possibly foreign interface. A genuinely original
pre-alias crash requires separate out-of-band identity-attested operator
recovery (see `OPERATOR-RECOVERY.md`); guessing from name or empty
configuration is unsafe. For a committed legacy repair, even after
precise original-object compensation and full host vacancy, the
original journal is RETAINED for separately authorized cold-boot Arm and
Reconcile: `reconcile-wss-original --json` reports
`journal_cleared:false`, `manual_cold_boot_required:true`.
A second compensation cannot consume that journal by missing inventory
alone; ordinary RestoreAll remains blocked. For a trusted birth-attested
original, the exact successful compensation may consume its journal
without falsifying old-kernel extinction or permitting same-kernel
recreation. Nonce-tagged originals instead permit only
verified intermediate subsets of the originally intended WG configuration.

Owner-verifiable effects are compensated in protective order: **collect
original helper, remove original WG by rechecked ifindex, remove original
nft guard LAST**. All three namespace-local WG inventories must agree,
AND a bounded UDP listener inventory must confirm that the protected
port is unoccupied in the guarded/birthplace namespace. These checks
are necessary but **not sufficient**: a moved DOWN WG interface has no
socket until brought back UP. Guard deletion additionally requires
a same-transaction, original-nonce-bound witness of successful,
ifindex-targeted kernel deletion; read-only vacancy reconciliation
cannot fabricate such a witness from State, alias, interface names or
absence. Without complete proof the nft guard, journal and credentials
remain quarantined, even if this rejects some formerly permitted
guard-only/after-delete crash recovery flows. Initial Ensure
releases its uncommitted journal; committed repair preserves original
Link/fingerprints; committed Remove commits the original retirement
receipt, to be consumed later with `retire-wss`.

Failures during compensation retain the journal for an explicitly
confirmed repeat inspection. Foreign same-name objects, incomplete or
contradictory readback and foreign global WG port/key owners never
authorize cleanup. Nonce labels do not defend against malicious local
root with access to protected State and arbitrary host mutation.
The rootless tests use real kernel WG and nft but a disposable systemd
shim; disposable tests alone never prove field/systemd reboot behavior or all
architectures; physical acceptance and release reviews are separately recorded.

## Managed WireGuard over QUIC/TLS

Available starting with **Stable v0.1.16**, the `wireguard-quic` backend
uses native kernel WireGuard inside one per-Link authenticated
Hysteria/QUIC UDP carrier. Both endpoints need the
[explicit pinned companion](INSTALL.md#optional-pinned-quic-companion),
verified host capabilities and a reachable physical UDP listener.

### Guided setup and the three address/port roles

Choose **Create tunnel → WireGuard / QUIC + TLS**. First enter the peer
underlay address and two private Link Addresses. Then Enter accepts the
provisional physical direction suggestion, while `1` Listen / `2` Dial
overrides it in the same step. Next enter the kernel WireGuard UDP ports
and the Dial endpoint's private loopback forwarding port. Choose one of
**Plain + mTLS** (default), **Salamander + mTLS**, or
**Plain + public HTTP/3**. The third option enables actual HTTP/3 content on
the same Hysteria UDP endpoint; it drops the QUIC TLS client-certificate
request, not Hysteria password authorization, kernel WireGuard peer trust
or the deny-by-default forwarding ACL. Salamander uses an independently
generated per-Link secret. The menu never asks for these secrets. Both peers
must agree on the selected options; a public page is not a WAN reachability
or Chrome-equivalent fingerprint guarantee. IP-literal/private-CA TLS remains
valid for STL peers but does not automatically imply browser trust.
The guided flow emits private offer v2 for either mode, so both peers need
a release that accepts v2 offers. To pair Plain with an older v1-only peer,
use the frozen machine creator v1 contract below.
The public QUIC UDP listener and local WG port must differ. The listener has no extra loopback forwarder. TLS uses the
listener's exact IP SAN by default or an explicitly verified DNS SAN;
certificate verification is never disabled.

The kernel WireGuard peer endpoint on Dial is its local
`127.0.0.1:<forward-port>`. Listen learns the authenticated peer's loopback
endpoint. Neither endpoint sends native WireGuard to the physical peer as
a fallback. Open the public QUIC UDP port through the appropriate host and
provider rules; do not publish the guarded kernel WG port.

Creation issues new per-Link WG keys, separate TLS identities/trust anchors
and an authorization token, plus an independent obfuscation secret when
Salamander is selected. It commits the local managed Link and writes a
**SENSITIVE** receiver JSON file using protected no-clobber publication.
Transfer that file privately. On the other endpoint choose **Import setup
link → WireGuard / QUIC + TLS**, inspect the receiver-facing public preview
and confirm. Never paste the receiver file into an Issue or ordinary logs.
Saved sender-side **Share Setup Link** reuses only the original protected
handoff after verifying its exact public identity and protected material;
it does not regenerate credentials. Receiver-only endpoints cannot invent
the sender's original handoff.

Both peers start with an explicit Auto MTU policy: conservative **1280**,
not a measured PMTU. The pinned helper fragments forwarded WG datagrams
within QUIC and imposes its own message-size limit; native WireGuard's
fixed-overhead calculation is not used. Local MTU mutation and rollback
require the exact nonce-marked original WG generation.
The pinned Hysteria v2.13.0 helper's observed local IPv4 underlay minimum
is **1308 bytes for Plain** and **1316 bytes for Salamander** (its additional
eight-byte salt). These values include actual handshake packet sizes rather
than only QUIC's generic RFC minimum. The helper capacity ceiling remains
4032 inner bytes. The local checks need no peer reachability, do not measure
carrier PMTU, and cannot guarantee a handshake through the external path.
A smaller verified local underlay is rejected before committing a new QUIC Link
rather than advertising a known-nonworking setup.

### Machine creation and private import

Creator input schema **2** accepts the public `obfuscation` choice:
`"plain"` (default when absent) or `"salamander"`, and optional `"public_http3":true` for Plain.
The latter selects genuine anonymous H3 handling while keeping authenticated
private forwarding. Setting it with Salamander is invalid. Schema **1** remains
supported for Plain and rejects the new field even when empty. No creator
schema accepts caller-supplied secrets. For a Salamander Listen creator:

```json
{
  "schema_version": 2,
  "obfuscation": "salamander",
  "underlay": {"local": "198.51.100.10", "peer": "203.0.113.20"},
  "addresses": {"local": "10.77.0.0/31", "peer": "10.77.0.1/31"},
  "listen_port": 51821,
  "peer_port": 51822,
  "local_keepalive": 25,
  "peer_keepalive": 25,
  "role": "listen",
  "udp_port": 443,
  "remote_forward_udp_port": 53001
}
```

Use real endpoint addresses and unused resources. `link_id` and
`display_name` are optional. A Dial creator instead sets `role:"dial"` and
`local_forward_udp_port`, with no remote forwarder. `tls_server_name` is
optional and must match the certificate identity. Unknown fields, mixed
role fields, incompatible keys/addresses/ports and malformed JSON fail.

```sh
sudo stl link create-quic --stdin --output /root/quic-peer.json --json < quic-create.json
sudo stl link preview-quic --stdin --json < /root/quic-peer.json
sudo stl link import-quic --stdin --confirm SHA256_FROM_PREVIEW --json < /root/quic-peer.json
```

Run preview/import on the intended receiving endpoint after private transfer.
Confirmation binds the original sensitive bytes; a changed handoff requires
a new preview. Ordinary stdout/JSON contains public result/evidence only,
never private key, bearer, obfuscation secret, raw certificate material or
the complete handoff.

`link resume-quic --stdin --confirm SHA256 --json` selects the **sender**
Link from that original handoff and uses its existing protected material.
It does not generate replacement keys, bypass a pending journal or adopt
an uncommitted object. Import selects the receiver; the distinction is
explicit even when the two endpoints share one Link ID.

`link ensure --stdin --json` input schema **5** extends the public QUIC
Link with `quic.obfuscation` (`"plain"` or `"salamander"`) and the
optional Plain-only `quic.public_http3` boolean.
An absent or explicit `"plain"` value normalizes to the existing internal
empty Plain identity; ordinary Plain Link JSON continues to omit that field.
Input schema **4** remains the frozen Plain-only QUIC contract and rejects
`obfuscation`, including an empty value. Both versions require
`backend:"wireguard-quic"`, `encapsulation:"udp"`, public `wireguard` and
`quic` settings, plus endpoint-local `mtu` policy. They reuse the canonical
Engine and previously provisioned credentials; public JSON cannot create a
first protected identity or silently switch an existing Link's mode/secret.
Create a fresh paired Link for a different mode.

Native v1/v2 and WSS v3 requests do not acquire QUIC capabilities. Creator v1
emits private offer v1 (Plain); creator v2 emits private offer v2 and supports
both modes. Old offers remain Plain-only and cannot graft the new field or
secret. Public response schema **1** adds only the safe mode label to QUIC
preview/diagnostics; secrets remain confined to protected material. Desired
input, creator input, private offer, public response and persisted State
are independent version contracts. See
[current State compatibility](INSTALL.md#current-state-compatibility-and-rollback).

### Status, practical diagnostics and removal

```sh
sudo stl link status YOUR_LINK_ID --json
sudo stl link diagnose-quic YOUR_LINK_ID --json
sudo stl link diagnose YOUR_LINK_ID --json
sudo stl link remove YOUR_LINK_ID --confirm YOUR_LINK_ID --json
sudo stl link retire-quic YOUR_LINK_ID --confirm YOUR_LINK_ID --json
sudo stl link reconcile-quic-cold-boot YOUR_LINK_ID --confirm YOUR_LINK_ID --json
```

`status` and `diagnose-quic` inspect owned local State and host resources.
A running helper alone proves neither peer authentication nor a working
private Link. Kernel handshake time and RX/TX counters remain separate
observations. Generic `diagnose` and menu **Test connectivity** perform the
bounded private-peer checks only after the exact helper, guard, WG interface
and private route are verified. Application TCP/UDP traffic and actual WAN
conditions require their own practical checks; peer PMTU is not inferred
from process state.

Remove stops the exact owned helper, deletes the original WG interface,
then removes its exact ingress guard and commits a removal/retirement
receipt. It automatically attempts receipt-bound TLS/token/WG cleanup.
If cleanup is incomplete, `retire-quic` retries only that original receipt
and independently verified resource absence. An expired certificate may
be removed using its recorded generation; it may not authorize a new start.
External copies of the receiver file remain under operator control.

A missing original in the same kernel generation is not permission to
recreate or delete it: the interface may have moved to another namespace.
Preserve State, credentials, reservations and guard after any uncertain
operation. Pending journals block ordinary Ensure/Resume/Restore/Remove;
source-only historical QUIC journals never become managed ownership.
Use the [explicit proof-bound recovery procedure](OPERATOR-RECOVERY.md#managed-quic-interrupted-operations-and-kernel-extinction), not manual JSON edits,
unit-name cleanup or a regenerated peer handoff. Legitimate committed
post-reboot restoration requires trusted changed-kernel evidence and fresh
host vacancy, preserving the same Link and credential identity.

## Spoof Direct TUN Carrier (Stable v0.1.34+; Issue #262)

In `stl menu`, select **Create tunnel → 10 (Spoof)** or
**Import Setup Link → 6 (Spoof)**. Interactive review requires `YES`
before delegating to the same Engine; the confidential Code is a protected
file, not pasted into an ordinary terminal. The exact per-host Source file
is checked and can be Rechecked before confirmation.

The standalone root-only commands are `stl link create-spoof`,
`stl link import-spoof`, `stl link resume-spoof`,
`stl link spoof-status LINK_ID --json` and post-Remove
`stl link retire-spoof LINK_ID --confirm LINK_ID`. On Create,
`--outer auto` (default) independently discovers a working Source
IPv4, one of the explicitly paired real peer destinations, and one
of the STL raw outer packet profiles (UDP/17, ICMP/1,
TCP-looking RST/6, GRE-shaped/47, nested IPIP/4, bare/echo-shaped
protocol 58 and L2TPv3-style/115). `--outer PROFILE` instead pins one
profile for both endpoints using the original confidential
`stl-spoof-v1.` Setup Code. The profile numbers are raw-IP identifiers,
**not** live TCP sessions, conventional GRE/IPIP endpoints, valid ICMPv6
over IPv4, or full kernel L2TPv3 pseudowires.

An optional `--tx-outer PROFILE` flag, valid only with a Code's
`--outer auto`, locks **only the local endpoint's outgoing profile**.
For example Create on A with `--outer auto --tx-outer udp` and
Import on B with `--tx-outer icmp` accepts asymmetric A→B UDP and
B→A ICMP on a single authenticated private TUN Link. B's local
override does not change the private Code or A's policy. The guided
menu includes the same Auto/default or explicit profile choice plus
the optional local Auto override. Recipient B has its own independent
Source inventory file; none crosses the offline Code boundary.

After connectivity failure, the helper first retries all available
historically confirmed (Source, profile, real peer destination) combinations with a few
bounded passes, then exhaustively and repeatedly checks the full
current local inventory times its enabled profiles and paired
destinations. While healthy, authenticated backup scans keep running
at a separately bounded low rate. Results are pinned
to the verified Link identity, stored in mode 0600 original per-Link
history across reboots, and removed by original Engine-owned Remove.
No country/ASN/address-block permission restriction or arbitrary
candidate-count ceiling is imposed by the product. Status distinguishes
scheduled source/profile attempts from authenticated bilateral
connectivity, including the selected Source/profile/real destination, sampled
quality, actual verified TUN MTU, history count and recovery stage. Inner ICMP/TCP/UDP can run inside any proven profile.

The optional creator-only `--creator-alts` and `--recipient-alts`
accept comma-separated, *explicit real* IPv4:port receivers and bind
those alternates to the **original one-time protected Setup Code**.
B imports the same Code; B cannot mutate its alternate list at Import.
If a primary/alternate peer IP/port changes unexpectedly, creating a
new Link with a new Code is required (unlike changing local Source
candidate addresses). The additional `--discovery-pps N` and
`--background-pps N` flags set optional, positive local per-Link
packet-rate budgets; omitted/zero values use independently bounded
defaults. The optional `--mtu auto` (default on new Spoof Create and
Import) probes exact encrypted outer DF payload sizes, while
`--mtu N` selects a validated manual private TUN MTU. MTU policy,
profile pinning, Source inventory path and packet rates remain
endpoint-local; repeat the exact originals when resuming an
interrupted creator setup.

An explicitly requested `--manage-ingress --ingress-device eth0` first
inspects current host INPUT policy. If the traffic is already
permitted, it creates no redundant rules. When a relevant direct
iptables INPUT block is identified, it manages only this Link's
precisely identified IPv4 ACCEPT exceptions for the outer receive
interface and, when needed, for decrypted peer-to-local packets
arriving on the original TUN (/32 peer and /32 local destination), via
the installed `iptables` host interface. An authenticated handshake
can succeed even while a host-wide INPUT DROP rejects the inner
private ICMP/TCP/UDP packets; verify real application delivery. Setup and Import preflight
report a missing or unusable firewall CLI **before** local creation;
unrelated firewall rules, default policy, IPv6 and provider ACLs are
untouched. Operators must understand their existing firewall chain
ordering and any separate nftables filtering: a successful rule insert
does not prove public reachability, so use authenticated Link status
and real private traffic. Without opt-in, STL never modifies host
firewall policy for Spoof.

A successful CLI Create/Import records **local provisioning only**,
not remote reachability. Canonical `link status`, manual
`link diagnose`, boot Restore and exact-owner
`link remove LINK_ID --confirm LINK_ID` apply. The original A's
`resume-spoof --setup ORIGINAL_FILE` reuses the same protected
identity on interrupted provisioning; repeat its original
`--tx-outer` value if manually overridden. Retired Link IDs cannot
be reissued. See the [Spoof runbook](SPOOF-CARRIER.md) for commands
and actual two-container evidence, limits and release gates.

### Spoof NAT / L3 status / reverse-path remediation

The paired external `--creator`/`--recipient` IPv4:port endpoints and
`--creator-alts`/`--recipient-alts` remain immutable in the ONE
confidential Setup Code. Each server may independently override its local
post-DNAT listener via `--bind-ipv4`, `--bind-port` and
`--bind-alts`. `--device` is the outgoing NIC; `--ingress-device`
is the incoming NIC, required for `--manage-ingress`. The guided
network prompt accepts `advanced` for these local choices.
STL does NOT create router port forwarding or auto-discover NAT mappings.

`spoof-status --json` separately reports authenticated outer transport
(`runtime.state`), actual private-IPv4 ICMP (`runtime.private_l3_status`:
UNVERIFIED, VERIFIED_ICMP, ICMP_PROBE_FAILED), and Linux effective
`rp_filter` (`max(all,interface)`). A failed ICMP probe does not prove TCP/UDP
is blocked. It also reports the operator-confirmed `rp_filter_managed` claim
when present; status itself remains entirely read-only. Verified private
ICMP applies to the exact current Session/Source/Profile/Destination route:
quality-driven route switches invalidate the old result immediately and
ignore in-flight results from superseded route generations. The generic
human-readable `link status` also displays the independent private-ICMP
status.

**Operator-approved rp_filter repair** (Spoof Links only):

```text
stl link rp-filter plan <link-id> --mode (loose|off) [--interface NIC] [--json]
stl link rp-filter apply <link-id> --mode (loose|off) --confirm <link-id> [--interface NIC] [--json]
stl link rp-filter restore <link-id> --confirm <link-id> [--json]
```

`plan` previews concrete `all` and incoming-NIC changes without host
mutation. `apply` requires exact matching Link ID consent and writes only the
approved effective policy, with persisted original values and readback;
`restore` releases this Link's approved policy while preserving active sibling
owners. `Off` explicitly supports `all=0` **and** NIC `=0` when necessary.
Changing `all` affects other interfaces/services and may alter their effective
strictness in either direction. The interactive menu (`My tunnels` -> Spoof ->
`Fix rp_filter`) shows and confirms the same actions. If the receiving NIC is
ambiguous (including post-DNAT), supply the actual NIC with `--interface`.
During the canonical reboot Restore, STL reconciles operator-approved policy
before restoring Spoof helpers. On an interrupted Remove, use the original ID
with `rp-filter restore` to finish the journaled rollback. Foreign/unknown
changes are preserved with a diagnostic instead of being overwritten.
Even an already-compatible effective Loose policy supplied by `all=2` has
its global dependency recorded without requiring a needless NIC change;
foreign global reset/drift is diagnosed explicitly. The existing recovery
unit remains installed while an rp_filter journal or committed Spoof
credential-retirement receipt is unsettled; `link restore --all` reconciles
both after interruption, and the unit is removed only after all exact
owner-scoped work finishes.

An interrupted post-commit Spoof Remove can be resumed via
`stl link retire-spoof LINK_ID --confirm LINK_ID`. The Engine
requires its exact durable original receipt, verifies original
owned material/quarantine and leaves foreign/uncertain files untouched.

## MASQUE CONNECT-IP Carrier (v0.1.28+)

MASQUE creator JSON and explicit desired MASQUE Link schema v6
optionally accept `"public_tls": true` for
HTTP/2 Public TLS with request-level bearer admission and first-party
GET/HEAD responses. Omission selects the original private mTLS default.
Both Link endpoints must agree; `preview-masque --stdin --json` exposes
only nonsecret `public_tls` while the token stays in the original
protected receiver offer and per-Link credential files. Changing an
existing committed Link mode requires Remove and fresh pairing.

System-trust certificate support (v0.1.37+) adds the independent
`"server_trust": "system"` option to MASQUE creator/desired JSON.
A local listener uses `--certificate-file PATH --private-key-file PATH`
on create or confirmed import, never on a dialer or resume. Preview
identifies whether local references are required. See [MASQUE Carrier](MASQUE-CARRIER.md#operator-managed-trusted-server-certificate-v0137)
for certificate trust, ACME-manager ownership, safe renewal and recovery.

The native MASQUE backend adds typed `create-masque`, `preview-masque`,
`import-masque`, `resume-masque`, `reconcile-masque` and `retire-masque`; normal
`link list`, `link status`, `link diagnose`, `link restore --all` and `link remove`
use the original canonical Engine. The menu includes MASQUE Create/Import with
protected receiver handoff. Starting with Stable **v0.1.31**, Guided Create
keeps the ordinary **1280-byte private TUN MTU** default and offers an optional,
advanced **manual MTU in bytes** before issuing any private identity.
Earlier installed versions use the existing explicit CLI creator MTU field.
For example, select 1400 on a
verified path when the MASQUE private Link must carry another transport whose
minimum local packet size exceeds 1280. This is a **local choice, not path
MTU discovery or guaranteed peer traffic**. The original sensitive receiver
offer carries the same MTU to the opposite endpoint, and the pre-confirmation
screen displays the selected value. CLI automation already exposes
`"mtu":{"mode":"manual","bytes":1400}` on `create-masque`. Change a
committed MASQUE helper's MTU with the selected-Link Edit MTU operation;
it recreates the helper when required, without changing the original
paired credentials. Never edit only the kernel TUN interface. It first ships in `v0.1.28`; older
`v0.1.27` installers do not have this Carrier. Practical published-version two-server
acceptance is still tracked in [Issue #142](https://github.com/ach1992/simple-tun-link/issues/142).
The original JSON receiver offer is **sensitive**, and the import `--confirm`
is the SHA256 of the exact separately reviewed offer. Only verified local
systemd/TUN/route ownership is asserted by status; private ICMP and sustained
performance require independent testing. See [MASQUE Carrier](MASQUE-CARRIER.md)
for commands, trusted handoff, input schema and recovery semantics.


### MASQUE session diagnostics

```sh
sudo stl link diagnose-masque LINK_ID --json
```

Read-only original managed H2/H3 helper inspection and bounded attributed
current-invocation session history. Reports local readiness, process restarts,
exit status, admission attempts, session termination/failure categories and
retry scheduling. The numeric `restart_count` and `exit_status` fields are
JSON `null` when not observed (text `unavailable`); a measured zero remains
numeric zero. The initiating failure is retained through worker cleanup.
No private-path probe or configuration change is made.
Use `stl link diagnose LINK_ID --json` separately to measure peer reachability.
History may be absent or unavailable, and an earlier authenticated session is
not proof of current traffic. See [DIAGNOSTICS.md](DIAGNOSTICS.md).


### Versioned external provider contract

Since Stable **v0.1.41**, the read-only commands
`stl link capabilities --json` and `stl link intent <id> --json` expose
schema version 1. Static capability
discovery does not probe the host; add `--local` for advisory local
prerequisite observations (native advisory probe only, not full runtime admission). A listed mode is implemented, not a claim of
installed readiness or peer reachability; an unlisted mode is not advertised.
Managed-carrier Ensure requires the existing protected material and original
generation admission. Spoof retains its own protected setup/import lifecycle.

Each advertised mode includes a `prerequisite_plan_command` for exact selected
package and kernel inventory, using the same canonical planner as guided PREPARE.

```sh
stl link prerequisites --backend l2tpv3 --encapsulation native --json
sudo stl link prepare-prerequisites --backend l2tpv3 --encapsulation native --confirm PLAN_SHA256 --json
```

Use the returned `confirmation_sha256` from the preview; a changed plan,
selection or kernel scope requires fresh consent. The prepare command is
installer-owned/root-only and rechecks the exact signed package plan before
effects. A selected plain native module load is independently admitted and
verified, under the installed maintenance lease. Preparation never creates
a Link, changes peer credentials or authorizes foreign service interruption.

For an already installed non-running kernel, use `--kernel-release RELEASE`
on both commands. The response distinguishes `kernel_scope=installed` from
`running`, and reports artifacts rather than live readiness. It never changes
boot order, loads that kernel's modules or reboots. Missing, unindexed and
unknown artifacts are not proof of readiness. An installed kernel that is
not currently running is not necessarily the kernel selected by the bootloader.

For MASQUE and Spoof, a modular TUN that cannot be inspected because modinfo
is missing may select kmod through the same signed package plan; built-in,
loaded or already verified TUN does not require that extra package.
An unindexed or damaged artifact is not equivalent to a missing inspector.
Explicit artifact preparation and post-install verification still require
positive selected-kernel artifact evidence. When only running-kernel metadata
is unknown and no package is missing, a guided operation can reuse positive
read-only proof of a committed live TUN (Repair checks the selected saved
Link itself). The artifact remains unknown; this does not authorize module
loading or skip independent Link confirmation and Engine admission. A failed
or unavailable live witness does not establish readiness.

For Spoof, `--manage-ingress` selects the optional firewall prerequisite;
without it the unmanaged TUN path does not require that package.
For IPsec and the WSS/QUIC modes, capability discovery additionally advertises
`runtime_preparation_plan_command`. Add `--runtime` to the selected
running-kernel plan and its confirmed apply to include the shared private
service or companion phase. For example:

```sh
sudo stl link prerequisites --backend ipsec --encapsulation esp --runtime --json
sudo stl link prepare-prerequisites --backend ipsec --encapsulation esp --runtime --confirm PLAN_SHA256 --json
```

For WSS/QUIC, select `--companion-source online` (default) or
`--companion-source local` on both commands. The plan binds the chosen source,
the exact pinned asset/digest, selected package/kernel evidence and observed
shared resource state. The local option consumes the exact protected
`/root/stl/` asset described by the plan. There is no automatic source fallback.
The existing guided and machine surfaces reuse the same acquisition,
canonical installer and postflight; an already verified helper is reused.

`runtime_preparation` reports a separate `kind` and `status`:
`ready`, `needs_prepare`, `requires_packages`, `blocked`, or `unverified`.
`requires_packages` is conditional, not a proof of service eligibility:
after the exact APT transaction, STL re-observes the real resource before
publication. An already-ready resource is reused without a restart or
reinstall; a changed plan, uncertain/foreign identity or incomplete
publication reports an actionable reason. Cancellation before companion
publication is distinct from a network/source failure; interrupted installer
or native publication stages may retain owned effects and report their
actual failed stage. IPsec `ready` means actual local
native admission; `boot_enablement` independently reports the canonical
boot edge. A fresh private service publication must verify that edge,
while an existing admitted service is not implicitly restarted or
reconfigured. Ordinary preparation does not stop pre-existing vendor
services, even when they are eligible for separately authorized operator
reconciliation. Package or shared-resource effects may persist on failure.

The noninteractive prerequisite command handles SIGINT/SIGTERM across the
entire selected operation. Before any mutation, interruption reports
`prerequisite_preparation_cancelled`. If an approved package or companion
installer transaction is already running, ordinary cancellation prevents
subsequent phases but lets that exact transaction settle within its
existing phase deadline; it does not forcibly kill APT/dpkg or attempt
package rollback. Inspect the returned reason and recovery guidance:
`package_preparation_interrupted`,
`post_package_verification_interrupted`, the applicable kernel/native/
companion failure reason, or
`runtime_preparation_postflight_interrupted`. An interrupted postflight
does not report readiness, even if a resource was already published.
Earlier effects may remain. Reinspect the current state and obtain a fresh
confirmation; ready resources are reused and unresolved identities are not
blindly overwritten. The artifact-only/non-running-kernel path retains
its separate scope.

Static capability discovery does not inspect the host. `--local` additionally
reports read-only shared resource observations for those modes; root is
required for positive private ownership/admission evidence. This does not
replace exact selected package planning. Artifact-only commands remain
available, including non-running-kernel plans without `--runtime`.
Systemd/TUN, per-Link admission and peer connectivity remain separate:
`requires_backend_admission` is not operational Link success, including
when shared runtime preparation succeeds.

Intent reads one committed snapshot without native inspection or State
publication. `saved_state` is committed, pending or absent in local State,
not proof of a live or absent interface. Pending-operation and removal-receipt
kinds describe saved evidence, not permission to replay or retire.
`local_host_recovery` identifies an outstanding native/Spoof host
transaction (see [Operator recovery](OPERATOR-RECOVERY.md#interrupted-native-and-spoof-host-transactions)).
Public
mode fields describe configured values; an IPIP planned port is calculated,
not observed. No raw State, credentials, handoff, material digest or private
path is returned. Use status for observed attachment, and existing throughput
capability/selection/receipt contracts for data-plane qualification.

`provider_identity.incarnation` and `provider_identity.revision` are opaque
nonsecret committed-record tokens; neither is an authentication credential
nor a kernel birth identity. Legacy records can lack them until verified
publication. A successful no-op does not rotate an established identity;
saved changes advance revision, and remove/recreate gets a new incarnation.
JSON status reports `saved_observation_consistency` as
`canonical_link_lease` when the selected Link is inspected under its
canonical lock; QUIC instead uses its own inspector lease and reports
`same_saved_record_at_boundaries` when the identified record and recovery
evidence match before and after the outer observation. A changed or
unreadable record returns a typed error; historical unknown identity is
not retroactively certified. Neither result proves continuous native
attachment or bilateral reachability. Spoof status additionally reports
`spoof_state.helper_executable_generation` (current, stale or unknown)
independently of local runtime readiness and peer authentication.

Optional `--expected-revision <r1:...>` and
`--expected-incarnation <i1:...>` guard ensure, repair, remove, pause, resume,
restart, set-mtu and set-tx-queue against changed committed intent.
`ensure --expected-absent` and `create-wireguard --expected-absent` check
for absent committed or retained identity before publication. For guarded
WireGuard creation, provide the selected Link ID in the request to bind
the condition to the intended identity.
For pause, restart, set-mtu and set-tx-queue, an optional
`--expected-dependents none` or comma-separated exact Link IDs pins the known
dependency preview. Existing explicit confirmation and ownership requirements
still apply. Omission preserves ordinary standalone operation.

Both stale-request outcomes are conflicts; inspect `error.reason_code`
and `error.evidence` rather than treating the guidance text as a protocol:

- Revision, incarnation or absence mismatch:
  `saved_link_precondition_failed` (stage `preflight`).
- Changed expected dependent set: `saved_link_preview_changed`
  (stage `plan` after read-only backend planning). The failure includes
  the latest known dependent IDs in `known_dependent_links` when nonempty.

Both return `host_mutation: not_attempted`,
`desired_state: no_commit_attempted`, `rollback: not_required` with
no partial result. The existing top-level v1 outcome/reconciliation
fields are unchanged. Refresh with `stl link intent "$ID" --json`;
check the current saved identity and the top-level
`known_dependent_links` array (empty when none). Reconcile the requested
action and any disruption consent before retrying with the refreshed
expected revision/incarnation or exact dependent set. Do not use
`--allow-dependent` to bypass a changed expected set, and do not assume
the read snapshot remains current at mutation time.

For example, a controller can select a committed Link with
`stl link intent "$ID" --json`, keep its exact opaque tokens, then request:

```sh
stl link repair "$ID" --confirm "$ID" --expected-incarnation "$INCARNATION" --expected-revision "$REVISION" --json
```

Use the current intent and existing protected Resume/Import commands
after an interrupted creation; do not regenerate a key or assume absence
from a failed status observation. Check pending operations and receipt
kinds separately from live attachment. The external caller owns logical
addresses, routes and policy routing. Independently routed GRE/WG paths
also require compatible local reverse-path filtering and firewall policy
on the selected ingress interfaces; STL does not alter this policy for
native WG or GRE. Linux strict reverse-path filtering can reject a valid
asymmetric ingress, so qualify the selected FIB and filtering together.

Replacement advance operations (cutover, continue, verify, commit, rollback)
also accept optional `--expected-phase <phase>` in addition to the existing
exact confirmation. The Engine checks the phase inside participant locks.
A terminal receipt recovery uses its separate exact confirmation instead
of a live phase. Replacement preview includes the successor's configured
and planned IPIP receive port where applicable.

### Protected Setup Code review (version 2)

Both Spoof modes advertise `setup_review_version: 2` in Link capabilities.
All review commands use JSON and read no Source inventory. No review runs
Ensure, creates State, starts a helper, tests traffic or claims live ownership.

* `stl link review-spoof --allocate-id --json` generates a random candidate.
  Keep it in the manager's reservation and pass it to `create-spoof --link-id ID`.
  This is correlation only. The Engine checks vacancy under lock. Omitting
  the option keeps automatic ID allocation. Never retry Create on uncertain
  publication, even with a new file name.
* `stl link review-spoof --setup PRIVATE-FILE --json` returns preview only.
  The public projection contains the ID, endpoints, private tunnel addresses,
  alternate endpoints and outer profile. Compare with the intended reservation
  using optional `--link-id ID` and `--recipient IPv4:PORT`. Explicitly empty
  or repeated selections are invalid.
* Managed callers must retain the successful review's `confirmation` locally
  and pass it as `--confirm SHA256` to `import-spoof` or `resume-spoof`.
  It covers the exact bytes including the final newline. Never refresh it
  automatically on mismatch. The native menu passes it automatically.
  Standalone invocation without a prior review still accepts a direct file
  and makes no claim about a previous selection. The JSON envelope remains v1.
* `link intent ID --json` reports `pending_operations` containing `spoof_setup`
  for a staged reservation, even if the separate Code file is unavailable.
  `spoof_reconciliation` instead means an unresolved local footprint without
  a matching State record. Both block reuse by managers. Only an exact State
  reservation or committed original can authorize continuation. Restore a
  trusted consistent backup if State is lost, including pre-v15 interrupted
  attempts with no durable reservation. Never synthesize a receipt from files.
  A destination collision after reservation preserves the private original
  under `.stl-offer-*` in the output directory. Verify it locally against the
  creator and the selected ID before any recovery. Never replace a competing file.
* Add `--role creator` on the actual issuing host, or `--role recipient` on the
  receiving host. For subsequent checks pass the saved `--phase`, `--revision`
  and `--incarnation` where present. A different generation, role, recipient or
  phase conflicts. Treat `pending` as protected local evidence only and
  `committed` as matching saved intent. Neither proves delivery or host health.
  Require the creator's `original_digest` for original issuance. Historical
  `historical_equivalence` and `recipient_equivalent` cannot establish issuance.
  Read current status separately. A result is a snapshot, never a mutation lock.
* On nonzero exit inspect the structured phase and optional Engine evidence.
  For `conflicting`, `retired`, `reconciliation_required`, `publication_uncertain`
  or `published` with an error, preserve original files and reconcile locally.
  After interruption with intact matching creator material and original Code,
  use the existing confirmed resume procedure with the original local options.
  If an original is missing or damaged, restore trusted originals first.
  Never infer absence or authorize replacement from a failed read.
  Machine results omit confidential file locations, including the former
  create success field `setup_code_file`. Retain the caller's own output path
  privately and honor `retain_original`. Human commands still show local guidance.
