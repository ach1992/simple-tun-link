# MASQUE CONNECT-IP Carrier (Stable v0.1.28+)


## Optional native HTTP/3 (v0.1.37+)

Stable v0.1.37 adds an explicit H3 transport using quic-go's public HTTP/3
and QUIC DATAGRAM APIs, with the same native MASQUE backend and Link Engine.
Publication does not establish paired WAN or complete installed-host acceptance.

- Existing and default H2 Links retain their TCP port and original material.
  Create menu item 9 selects H2; item 11 explicitly selects H3. JSON create
  and desired topology use `transport: "h3"`, `udp_port`, and no
  `tcp_port`; both endpoints and protected configuration must agree.
  No transport fallback or implicit conversion is performed.
- H3 binds its exact UDP underlay, negotiates TLS 1.3 and HTTP/3 settings,
  uses private mTLS or explicitly selected request bearer authentication,
  and accepts only the paired private IPv4 /32 identities. Managed server
  certificate trust/renewal is shared with H2. No unauthenticated 0-RTT
  tunnel admission, general IP routing, or external QUIC helper.
- Inner packets use context-zero HTTP Datagrams, not reliable data capsules.
  QUIC congestion control, packet-size discovery and loss apply. An oversized
  datagram may generate an ICMP fragmentation-needed response for the local
  private source, derived from the current QUIC datagram budget. This is not
  a measured outer PMTU, and neither MTU nor host tuning is changed
  automatically.
- Existing passive status and local readiness are not proof of active remote
  delivery. Private ICMP, application TCP/UDP and explicit throughput tests
  remain distinct. The simple public GET/HEAD status response is not by itself an
  integration with an existing web origin.
- On a **public TLS H3 listener only**, the listener operator may explicitly
  select an existing first-party HTTP(S) service running on the same host,
  e.g. `--web-origin http://127.0.0.1:8080` during Create or Import
  (also available in the guided review). The loopback address and explicit
  port are fixed in protected local material, never imported from a peer.
  Existing ordinary request methods, query, headers and streaming content
  use Go's standard reverse proxy. CONNECT is exclusively handled by the
  tunnel admission path, not the origin. The reserved tunnel resource,
  tunnel bearer, foreign authority, TRACE and protocol upgrades are rejected.
  Origin transport failures return HTTP 502 without retiring the private
  session; no environment proxy or user-selected destination is used.
  The origin remains externally owned. HTTPS origin TLS uses normal system
  verification. This slice does not replace the H2 datapath or implement
  H2 web-origin forwarding.

- Opt-in isolated kernel lab:
  `STL_MASQUE_PUBLIC_TLS_E2E=approved STL_MASQUE_LAB_TRANSPORT=h3 bash scripts/e2e/masque-public-h2-kernel.sh`.
  Without the transport override the same lab exercises H2. No production
  network or global host settings are changed.
- Managed local lifecycle acceptance uses real systemd and TUN on disposable
  hosted CI for H2 and H3. H3 WAN performance, loss behavior and field/reboot
  acceptance remain separate evidence gates. Do not infer 250 Mbps or field suitability from
  local packet tests.


> **Version availability:** Private mTLS first shipped in Stable `v0.1.28`.
> Opt-in Public TLS with bearer-authorized CONNECT-IP and same-listener
> HTTP/2 GET/HEAD shipped in `v0.1.29`. Stable `v0.1.30` added verification
> of the original helper-owned TUN MTU without a second kernel MTU write;
> `v0.1.31` added optional guided initial TUN MTU (1280-byte default).
> Stable `v0.1.37` adds optional native H3, operator-managed trusted
> server certificates, H3 first-party web origin and session diagnostics.
> Mode availability does not prove WAN reachability, physical path MTU or
> browser-identical TLS behavior. Consult the exact-host field receipts in
> [product readiness #142](https://github.com/ach1992/simple-tun-link/issues/142)
> and [physical acceptance #93](https://github.com/ach1992/simple-tun-link/issues/93).
> The earlier Iranian QUIC recovery is recorded in
> [closed Issue #253](https://github.com/ach1992/simple-tun-link/issues/253).
> Publication, local readiness or a ping is not production approval.

## What it is

An **optional native STL Backend** for authenticated RFC 9484 CONNECT-IP
transport over **HTTP/2 + TLS/TCP** by default, with optional native
**HTTP/3 + QUIC/UDP** since v0.1.37. It carries
private IPv4 **L3 IP packets** over a point-to-point TUN, with independent, per-Link client/server TLS keys.
A self-issued server CA and exact peer certificate identity are bound to the
original protected receiver offer. The normal **single Engine** owns the
Link ID, resources, locks, State, journal, rollback, recovery and persistence.
It does not create another Link controller, use a WireGuard interface, or
require a separately installed QUIC/WSS helper.

The physical listener uses an operator-selected TCP port for H2 or UDP
port for H3 (often 443), and both physical endpoints must use the same address family (either IPv4 or
IPv6). The **private overlay stays IPv4 `/32`** even on IPv6 physical hosts.
The listener must accept inbound connections; no automatically assumed NAT,
CDN, firewall evasion or reverse tunnel is provided. The dialer reconnects
with bounded backoff and verifies the listener's selected TLS trust
policy/name. The listener requires the original matching client certificate identity **by default**.
An explicit opt-in `"public_tls": true` mode uses ordinary TLS without
a client certificate, but requires a fresh per-Link 256-bit
`Authorization: Bearer` value on the extended CONNECT-IP
request **before** the private TUN can be accessed. The dialer still
verifies the selected server trust policy and certificate SAN. This request
bearer remains only in protected original per-Link material and the sensitive receiver
handoff, never in public State, Preview, Status, diagnostics or process argv.
Original mTLS Links and their protected file inventory remain unchanged;
switching authentication modes requires an explicit Remove and fresh
pairing, not an in-place Ensure.

An opt-in public-TLS listener offers a real first-party HTTP/2
`GET /` and `HEAD /` response with HTTP 404 on unknown paths,
on the **same TLS port**. These ordinary unauthenticated requests cannot
start CONNECT-IP or forward private packets. These responses are not third-party website impersonation or a CDN proxy,
and are not proof of browser TLS fingerprint equivalence.

### Operator-managed trusted server certificate (v0.1.37+)

Server certificate trust and private Link admission are independent.
The existing JSON field `"public_tls": true` selects per-Link bearer
admission instead of pinned client mTLS; it does not select the CA.
Omit `server_trust` for the existing dedicated Link CA, or set
`"server_trust": "system"` to verify the intended TLS server name
against the system CA store. Both authentication choices work with
either trust mode. The listener uses an already-issued trusted
certificate; STL does not issue ACME certificates or modify trust stores.

If the creator is the listener, add the two flags when creating:

```sh
stl link create-masque --stdin --output /root/stl-masque-receiver.json \
  --certificate-file /etc/letsencrypt/live/your-domain/fullchain.pem \
  --private-key-file /etc/letsencrypt/live/your-domain/privkey.pem --json
```

The creator JSON must include `"server_trust": "system"` and the actual
`tls_server_name` in the certificate SAN. If the creator is the dialer,
do not supply the flags there; the receiver is the listener and adds
the same two flags to its confirmed `import-masque` command. Guided
Create/Import prompts for local references on the listener only.
Preview reports `server_trust` and `local_certificate_required`.
The exact original handoff is confirmed before binding the local
listener paths. The receiver's local protected digest includes its
selected paths, not the external PEM bytes. Retrying the same offer
with the same local paths preserves the same generation.

The certificate manager owns the chain and key files. STL follows
root-owned, non-writable-by-others directory and symlink components,
including ordinary Certbot live-to-archive symlinks. The key must not
be world-readable or writable by group/others. Use a matching full
chain and private key; the server verifies the SAN, validity and chain
against its system trust store, and the dialer performs normal TLS
verification independently. Both trust stores must trust the issuer.

On incoming new handshakes, the helper refreshes the validated pair
at most once per five seconds. A temporary mismatch or unsafe/missing
source keeps the last still-valid chain; new sessions are rejected
when that chain expires. Successful refresh and failure transitions
are recorded without key contents or external paths. No background
renewal daemon, service restart or Link identity change is required
for ordinary certificate renewal at the selected paths. Existing
authenticated connections are not interrupted. TLS session tickets
are disabled in managed-certificate mode so new connections cannot
skip the current certificate and client-admission checks. The process
uses the normal Go system-root store; changing the system CA store may
require restarting the helper. Removing or retiring a Link only
removes its original STL material and never removes the external files.
Changing trust mode, peer authentication or the bound paths requires
a fresh, explicitly paired Link; renewing certificate contents does not.
Status reports local owned runtime, not the live validity of the last
remote handshake.

The public HTTP/2 listener advertises and enforces a per-TLS-connection
maximum of 64 concurrent active request streams. A new request at capacity
(including GET, HEAD and unsupported methods) receives HTTP/2
REFUSED_STREAM on its own stream, without retaining additional response
state or interrupting existing requests. Completed or canceled GET
responses release their exact pending-body slots. Only stream-window-ready
responses are scheduled for DATA, so zero-credit requests cannot cause
repeated full-map scans. HEAD and fully ended rejected methods finish
synchronously; unsupported requests with an open request body are reset
to avoid keeping unaccounted half-closed streams. This is an HTTP/2
per-connection resource boundary, **not** a limit on STL Links, servers,
throughput or data-plane packet forwarding. Unsupported public HTTP
methods receive an error on their own valid stream; reusing a closed stream
is an HTTP/2 protocol error rather than an attempt to send new HEADERS on
the closed stream. Malformed Capsule-Protocol values are rejected without
terminating the helper process, even when no bearer was sent.

A live authenticated CONNECT-IP stream sends HTTP/2 PING probes even when
neither side has private IP packets to transmit. Currently the dialer probes
every 20 seconds, and both endpoints close a session that stops delivering
HTTP/2 frames for 75 seconds. A silently interrupted TCP path therefore
releases the listener's single-client slot and triggers the **existing**
dialer reconnect loop using the same Link, credentials and owned TUN/route.
These are session-liveness defaults, **not** instant connectivity proof,
packet-loss measurement or a public recovery-time SLA. Legitimate private
traffic and PING replies refresh observed H2 activity; a healthy quiet
Link is not retired simply because its private IP is idle. The local Link
remains committed if the physical peer is down. The listener records
unexpected authenticated H2 session failures (including idle timeouts) in its
local systemd journal, without logging private keys or capsule payloads.

The native datapath uses the same bounded ready-packet burst in both
directions. It waits only for the first packet, drains up to 64 already
available TUN datagrams, validates each private address pair and combines
capsules into DATA frames within the negotiated HTTP/2 flow windows.
No artificial batching delay or unbounded intermediate packet queue is
introduced. A single TUN write must consume exactly one complete datagram;
a short write fails the session rather than injecting a second tail packet.
The listener retains its exclusive TUN reader slot until the previous
outbound worker has stopped, including on reconnect or cancellation.
These are local implementation properties, not a WAN throughput guarantee;
queue length, path MTU, TCP congestion and peer CPU remain distinct factors.

**Local-ready ≠ authenticated remote connection ≠ measured private traffic.**
`status` reports owner-verified systemd/TUN/route only. `diagnose` performs a
bounded five-echo private IPv4 check; it does not certify sustained throughput,
carrier PMTU or fault recovery. HTTP/2 over TCP can exhibit head-of-line
blocking, but a comparative performance benchmark is not a MASQUE release gate.

## Create, preview, import and recovery

On an installed Debian/Ubuntu host, **Create tunnel → MASQUE** checks the
canonical package plan before asking for addresses or issuing credentials.
**Import setup link → MASQUE** performs the same check after confirming
the offered receiver identity and physical local address, before staging
any private material.
MASQUE uses native Go TLS/H2 and optional H3: its only installable
prerequisite is `iproute2`; it does not require WireGuard, strongSwan, nftables,
iptables, kmod, or an external MASQUE helper package. If `iproute2` is missing,
the interactive installed root terminal offers a separate **PREPARE** step
with an exact signed-APT preview and a fresh confirmation; Create asks for a
separate YES afterward. A running host `systemd` manager, its standard D-Bus system service, TUN
device, and privileged service access are runtime capabilities, not permission to replace
the OS init system or perform global firewall/routing changes. Existing CLI
`create-masque` remains a noninteractive entrypoint and **does not silently
install packages**. A failed package preview should retain its real reason
and next action; no package installation is implied by viewing the menu.

Create on the **creator** (the role may be `dial` or `listen`; creator/receiver
is independent of network direction). This example uses non-routable
**documentation-only** IPv6 prefixes and must be replaced by addresses
actually assigned to the two authorized servers:

```sh
stl link create-masque --stdin --output /root/stl-masque-receiver.json --json <<'JSON'
{
  "schema_version": 1,
  "underlay": {"local": "2001:db8:1::2", "peer": "2001:db8:2::1"},
  "addresses": {"local": "10.252.98.2/32", "peer": "10.252.98.1/32"},
  "role": "dial",
  "tcp_port": 443,
  "tls_server_name": "2001:db8:2::1",
  "public_tls": false
}
JSON
```

The creator receives a **single owner-private `0600` JSON receiver offer**
whose SHA256 is printed, never its private key. Securely transfer the **exact
original file** to the receiver. Compare its digest with an independently
trusted communication from the creator; a SHA256 alone is **not** sender
identity or authentication. On the **receiver**:

```sh
stl link preview-masque --stdin --json < /root/stl-masque-receiver.json
stl link import-masque --stdin --confirm YOUR_REVIEWED_SHA256 --json < /root/stl-masque-receiver.json
stl link status YOUR_LINK_ID --json
stl link diagnose YOUR_LINK_ID --json
```

On the original sender, `resume-masque --stdin --confirm SHA256` takes the
**original** receiver offer and resumes only its already issued identity;
**never** manufacture new keys for a partially committed Link. `stl link
restore --all` replays saved committed Links under the canonical Engine.
For uncertain pre-effect host outcomes, inspect owned resources and use
`stl link reconcile-masque ID --confirm ID`; it is **not** permission to
silently reuse unknown foreign resources or mutate a different Link.
`stl link remove ID --confirm ID` performs canonical owned local removal;
`stl link retire-masque ID --confirm ID` is the distinct, receipt-bound
protected-material retirement step after verified removal. A successful
confirmed Remove also deletes the original receiver offer **only** when
its private menu-owned origin receipt matches the exact saved file
(including device/inode and digest); independent CLI `--output` remains
operator-owned and cannot publish into the reserved menu directory.
Historical unmarked offers are preserved for explicit inspection, not
silently adopted. Successful `reconcile-masque` of an interrupted Remove
performs the same verified original-offer retirement **after** proving
host absence and committing the recovered removal. If either an
ordinary confirmed MASQUE Remove or exact host-absence reconciliation
commits removal but original MASQUE mTLS retirement then fails,
the result remains `outcome=removed_cleanup_incomplete` and
`partial_result.removed=true` with
`reason_code=masque_material_retirement_incomplete` and stage
`credential_retirement`; the original receiver offer remains untouched.
After verifying the matching receipt and host absence, rerun **only**
`stl link retire-masque ID --confirm ID`, not Remove or Reconcile.
That exact receipt-bound continuation completes mTLS retirement, then
retires the original menu-owned receiver offer only when its inode,
content and origin receipt are still verified. If only offer cleanup
is incomplete, its distinct `protected_handoff_cleanup` stage is
reported and the unknown file is preserved. Incomplete Remove preserves
the original for recovery. Neither command removes anything on the
**other** server automatically.

The interactive menu offers **Create tunnel → MASQUE / CONNECT-IP** and
**Import setup link → MASQUE / CONNECT-IP**. Guided Create offers
**1. Private mTLS (default)** and **2. Public TLS (per-Link request bearer)**,
includes the choice in the pre-YES review and preserves it through the
receiver's private Preview and Import review. From Stable **v0.1.31**,
guided Create also offers an optional **advanced initial MASQUE TUN MTU**
(the existing CLI creator offers it on earlier builds); for example,
a selected MTU of 1400 is appropriate only after verifying that the
physical path can carry it and
that any nested carrier's minimum underlay is satisfied. Normal standalone
Create still defaults to 1280. This value is embedded in the original
protected peer offer; there is no silent remote path-MTU measurement or
unilateral MTU change to an existing committed helper. The creator JSON field
`"public_tls": true` selects opt-in public mode; omission uses
mTLS. Neither mode needs a new external helper or a second Engine. On Import, enter the exact
absolute path to the original owner-private `0600` single-line offer file
(or paste its JSON). The existing protected file reader rejects symlinks,
foreign ownership, altered/partial content and unsafe permissions without
printing its contents. Protected paste masks terminal echo. Import requires
a fresh, operator-entered `YES`; guided Create saves the
exact original handoff privately for `My tunnels → Share Setup Link → SHOW`.
A CLI-created original can be disclosed only via explicit owner-private file
selection and matching saved Link identity; an imported receiver cannot
regenerate the creator's handoff. Do not paste secrets into shell arguments,
shared terminal transcripts, Issues or logs.

## Crash and ownership boundaries

- A pre-effect operation journal is durably published before starting or
  stopping any systemd/TUN service; uncertain effects block blind automatic
  retry. For a committed Link, the journal binds its exact saved resource
  claims, prior paused intent and prior effect nonce from the already persisted
  owner; the new
  effect nonce must differ. A pending v8 journal written before this field
  existed remains readable and eligible for verified-absence recovery, not
  insertion of a new unbound journal or rewriting its loaded generation.
  Commit readback distinguishes the unchanged
  original Link from a newly published operation by the new effect nonce and
  consumption of the journal. A definitive pre-publication failure may
  compensate owned host effects; an uncertain publication must preserve them.
- Explicit absence reconciliation of an interrupted committed Ensure, Repair,
  Resume or Restart retains the previous saved intent, claims and protected
  material. Interrupted Pause commits paused intent only after proving absence. Repeated recovery
  is supported: a new exact journal and fresh verified absence replace the
  previous recovery receipt atomically, never using an old receipt as authority
  for a new effect. No live or foreign resource is adopted or stopped by
  reconciliation. After recovery, repair an active Link or explicitly resume a
  paused Link if desired.
- Staged credential files are exact Link/role/digest-bound and no-clobber.
  After a pre-host interruption, an **identical, complete** staged generation
  may be reused; incomplete, altered or foreign material is **not repaired**
  or deleted implicitly. Inspect and reconcile such a generation before
  deciding what to do. This remains a specific failure-recovery acceptance
  item for Issue #142.
- Owner checks verify the transient definition generation, exact service
  command, invocation, process executable and cgroup, protected material,
  nonpersistent TUN descriptor, alias, interface address and private route.
  The system manager's `RefUnit` (or atomic `AddRef` on
  `StartTransientUnit`) holds that definition across the scoped Start/Stop
  job and its verified result. The reference prevents ordinary collection
  and same-name replacement; automatic process reincarnation in the same
  owned unit remains supported. Systemd Stop is unit-scoped, not an atomic
  invocation compare-and-stop. Verify the original process exit, quiescence
  and TUN absence before releasing the reference for collection. After Start,
  the Engine checks the actual applied definition generation again before
  State publication. Lost references, unverified jobs and changed owners
  preserve the journal; stale compensation must not act on a successor.
  Concurrent privileged reconfiguration is not prevented by this protocol.
  See [systemd manager API](https://www.freedesktop.org/software/systemd/man/org.freedesktop.systemd1.html)
  and [unit garbage collection](https://www.freedesktop.org/software/systemd/man/systemd.unit.html#Unit%20Garbage%20Collection).
- Pause, Resume and Restart reuse the Engine's local-activation contract.
  Pause stops the referenced owned unit and retains pairing, claims and
  protected material. Resume/Restart start a new verified unit from
  that material without requiring a live peer. Ordinary Restore does not
  reactivate paused Links. See [CLI](CLI.md#pause-resume-and-restart-local-activation).
- Default private TUN MTU is 1280 bytes; physical-path PMTU is not
  established by local setup. A manually selected MASQUE MTU is embedded
  in the original protected helper configuration. The helper creates its
  own TUN at that value and applies the same bound to packet buffers; the
  canonical Engine verifies the owner-marked interface and effective MTU
  without a second, inconsistent netlink rewrite. The initial Create/Import offer carries the original configuration. An
  endpoint-local Edit MTU retains that immutable material and sets the
  startup size in the exact owned helper invocation; a changed size
  requires helper/TUN recreation, not new credentials or kernel-only
  editing. Auto uses the existing 1280-byte default, and Unmanaged
  retains the last configured startup size without a live write.
  Each endpoint remains independently configurable.
  Small private TCP/UDP receipts prove application connectivity, **not**
  physical-path PMTU, sustained performance or reboot recovery. Do not
  infer those outcomes from local setup or replace the required functional
  journey with benchmarks.
- **QUIC over MASQUE:** Pinned Hysteria v2.13.0 independently timed out over
  a healthy IPv4 TUN with MTU 1280 in controlled testing. Its server
  attempted oversized UDP sends (`EMSGSIZE`); a public HTTP/3 test succeeded
  at MTU 1308 and failed at 1307 in that isolated setup. This is a measured
  compatibility boundary for that setup, not a universal path-MTU claim.
  When intentionally nesting QUIC, provision a fresh MASQUE parent with
  sufficient **verified** MTU (for example 1400 where the actual path permits),
  then test authenticated UDP, HTTP/3 and application traffic. Do not
  silently raise a committed parent's MTU or assume an ICMP Ping proves QUIC.

### Interrupted original with an active helper

A pre-commit `ensure` can leave a **pending journal and a live, uncommitted
helper** if the operator/process is interrupted after Host activation. In that
case `link list` may be empty, while the original transient service and TUN
still exist. `reconcile-masque` deliberately rejects a live or uncertain
original: it does **not** stop services or silently claim ownership.

For an explicitly authorized **disposable test Link**, recovery has two separate
steps, and neither may be skipped:

1. Independently inspect the exact pending journal and confirm its Link ID,
   resource claims, original executable/configuration, material generation,
   and intended owner. Verify the *effective* transient systemd identity
   (`Id`, `Transient`, `FragmentPath`, `Description`, `ExecStart`, `MainPID`,
   `ControlGroup` and process `argv`) against that Link. Verify the TUN owner
   alias `stl:masque:<id>`, the exact `/32` address and peer route. Check that
   no active consumer needs the helper. A unit name, process name, empty
   `link list` or absence of a remote connection is **not** sufficient proof.
2. Only when those checks positively identify the original test-only service
   and the operator has authorized retiring it, stop **that exact** unit with
   `systemctl stop` and verify both the service and TUN are absent. Then run
   `stl link reconcile-masque <id> --confirm <id> --json` from the executable
   bound to the **same State root**. Confirm a durable original retirement
   receipt, no remaining pending journal and no original credential material.

If the service is foreign, the original identity changed, a live consumer
remains, or the stop outcome is ambiguous, **do not stop/delete by guess**.
Preserve State, journal and protected files for independent owner review. This
is a deliberately manual recovery boundary, **not** a cleanup timer, automatic
service takeover or instruction to change the installed production binary.

## Publication and follow-up field acceptance

For **v0.1.28 private mTLS**, an authorized two-physical-server CLI pairing,
private ICMP/TCP/UDP and controlled service restore/remove passed; that
historical receipt does not validate the **new v0.1.29 PublicTLS mode**.
A new release requires exact-source review, verified artifacts and installed
version identity; **publication alone does not prove physical acceptance**.
For new-mode field acceptance, record the exact installed artifact,
independently confirmed original private receiver offer,
fresh Create/Import confirmation, authenticated bilateral private IPv4
ICMP/TCP/UDP, reconnect/restore of the same Link, and owner-scoped Remove
without foreign effects. Record any blocked or untested reboot truthfully;
an in-place restore does not prove a cold boot. Do not silently bypass
platform restrictions or treat release publication as permission to install
on production hosts. A GRE performance comparison, CPU/throughput scorecard,
synthetic performance threshold or soak is **not** a MASQUE prerequisite.
See [Issue #142](https://github.com/ach1992/simple-tun-link/issues/142)
for the current evidence and unresolved host-level gates.
