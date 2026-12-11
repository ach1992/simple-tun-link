# Development Guide

This is the maintainer reference for toolchain, test boundaries and code
contributions. Read [PROJECT-SPEC](PROJECT-SPEC.md) and
[ARCHITECTURE](ARCHITECTURE.md) first for enduring product/Engine contracts.
Release and test histories live in Releases, PRs, CI and Issues, not here.

## Principles

1. Preserve the Link abstraction: consumers care about Link Addresses, not backend internals.
2. Keep Go in the control plane for native backends.
3. Prefer safe native Linux interfaces/tools rather than reimplementing networking protocols without a concrete need.
4. Make operations idempotent and rollback only owned state.
5. Fail loudly and actionably; never report success after a failed apply.
6. Keep interactive UI separate from engine logic.
7. Add abstractions only when current implementation has at least two real implementations/consumers or a proven near-term need.
8. Optimize from measurement, not folklore.
9. Avoid global host tuning unless the selected backend demonstrably requires a narrowly scoped change.
10. Keep generic external reuse possible through deterministic CLI/JSON/core boundaries without designing around any particular future consumer.

## Toolchain

The project language baseline is Go 1.27.0 and the repository pins the current development/build toolchain with the `toolchain` directive. CI must use that directive through `actions/setup-go` rather than silently selecting an older patch.

Use the pinned toolchain from the repository root. Format edited Go
files with `gofmt -w <edited-files>` and choose focused tests during
implementation; see [Testing](#testing) for the shared local/CI gate.
Do not format unrelated files or run the broad suite for every edit.

## Dependency policy

Prefer the Go standard library.

A dependency is justified when it materially improves correctness, portability, maintainability, or implementation risk and the value exceeds supply-chain/API/maintenance cost.

Do not introduce:
- a CLI framework merely for a handful of commands;
- a TUI framework before the interactive workflow needs capabilities not reasonably served by a small terminal layer;
- ORM/database layers in v0.1;
- a generic plugin framework for built-in backends.

Source-code reuse is separate from learning from other projects.
New STL source and binary distributions adopt `AGPL-3.0-only`; the
previously published MIT releases remain under their original license.
Check the copyright holder, license and provenance of every external
source before incorporating it. **License compatibility is not a substitute
for attribution, provenance or an authorized reuse decision.** The older
`AminMGMT/BackPack` research source was an AGPL-licensed design reference,
not a vendored STL implementation; do not silently introduce its code or
other external material without a focused provenance and obligation review.
Linked Go module dependencies keep their own license notices in
[THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt). This file also
retains the original complete first-party MIT copyright/license notice,
so relicensing does not discard required provenance. The release builder
checks that each module actually linked in both production architectures
has its matching versioned notice in that file. When dependencies change,
update upstream terms and author attributions from their real sources;
do not satisfy the check with a placeholder.
For distributed AGPLv3-covered binaries, include the Corresponding Source
and applicable copyright/license notices; modified installations made
remotely interactive may trigger AGPLv3 section 13 source-offer duties.
Do not assume that publishing the source repo alone satisfies every
redistribution or network-interaction obligation.

## External commands

Command execution must:
- use argv-based execution, never shell-concatenate untrusted input;
- use explicit timeouts/contexts;
- capture stderr separately enough to produce actionable failures;
- validate parsed outputs;
- never log credentials/private keys;
- be wrapped behind narrow Linux integration functions so tests can substitute behavior.

## Machine-readable contracts

Interactive terminal text is not an API.

Every JSON payload must include a top-level integer `schema_version`. Additive backward-compatible fields may keep the same schema version; breaking semantic/shape changes require a version bump and explicit compatibility handling. JSON output and exit codes must never expose secret material.

Automation should prefer idempotent desired-state operations such as `stl link ensure ... --json` rather than reproducing lifecycle branching outside STL.

## State

State writes must be atomic.

Secret-bearing files must use restrictive permissions.

State schemas are versioned. Unknown newer schema versions must fail safely rather than being partially interpreted.

## Error handling

Errors should preserve:
- operation;
- object/backend;
- underlying cause;
- actionable context.

Do not swallow errors with “best effort” semantics when failure changes actual link correctness.

Optional cleanup/diagnostic failures may be warnings only when the requested operation is still genuinely correct.

## Testing

Tests are evidence, not ceremony. Add and execute checks when they can
catch a real behavior, security, state, compatibility, concurrency or
rollback problem. During implementation prefer focused deterministic
checks, then the required broad/exact-candidate gates when stable.
Use existing injected adapters for unrelated external effects in unit and
operator-flow tests; retain dedicated real installer, signed APT, PTY and
native kernel acceptance at their owning boundaries.
Do not repeatedly run expensive whole-system suites as a proxy for
understanding changed code. Do not add duplicate tests for trivial
language behavior or unchanged surfaces.

For a stable broad, shared or otherwise unclassified Go candidate use
the same read-only Go formatting/vet/test entrypoint as CI:

~~~sh
python3 -B scripts/ci/core.py
~~~

For isolated edits, use the affected package/test consumers and the
applicable gates below. For example, run a focused `go test` while
iterating on a regression, and reuse the stable candidate's exact
required CI rather than running an equivalent broad suite twice.
The shared entrypoint performs explicit vet and then tests with the
duplicate default vet subset disabled.

- Unit/fake-runner tests: validators, addressing/collision, versioned
  pairing and JSON contracts, secret redaction, Engine idempotency and
  exact-owned rollback/error classifications.
- Privileged Linux tests: real Link Address packets for selected
  GRE/IPIP/WireGuard/IPsec backends, resource/credential ownership,
  mixed/same-peer and distinct-peer Links, kernel MTU and diagnostic
  observations. Unsupported capabilities are failures or explicit
  unsupported results, never silent PASS.
- Full-guest persistence tests: installed binary, trusted systemd,
  **the same committed Link after real guest reboot** and observed
  bilateral packets, with a separately tested crash/recovery path
  when the release change warrants it.
- Release qualification: verified exact-tag downloads and installed
  identities are a separate gate from green source/CI. Physical
  two-server WAN/NAT acceptance is an Owner-controlled test,
  not inferred from isolated namespace/VM acceptance.

### CI selection and evidence

The always-present required `go` status aggregates the actual selected
validation. It cannot pass when a required plan or selected job fails,
is cancelled or unexpectedly skips. Branch protection is unchanged.
One [planner](../scripts/ci/plan.py) uses a raw Git tree comparison and
batched reads of classification inputs. Every hosted job pins the same
effective event commit, including an outdated PR's merge tree. A missing,
divergent, changed-mode or unknown input keeps the broad fallback. Mixed
changes take the union. The planner publishes one structured selection;
the required gate checks the complete job set and expected outcomes.

- Prose in README/docs and proven ordinary Go comments need no product
  build, dependency setup or functional suite. [Literal documentation
  checks](../scripts/ci/check_docs.sh) still check shared installer commands;
  actual executable examples trigger the applicable bootstrap, Mirror or
  native package checks. When bootstrap is selected, its own regression
  executes the documentation contract once; otherwise the lightweight
  planner step checks the relevant documentation without a product build.
  Comment classification preserves compiler/build
  directives, raw strings and cgo; a missing preinstalled Go classifier
  falls back conservatively, without installing a toolchain for docs.
- Only direct human-rendering label/title/prose literals recognized by the
  [lexical classifier](../scripts/ci/semantic.go) qualify for the narrower
  CLI/presentation route. Action tokens, command-bearing guidance, other
  strings and ambiguous source changes are not presumed nonfunctional.
  Keep package/IPsec PTY checks when the changed screens may affect them.
- Isolated Go changes use the actual reverse production and test-import
  closure from `go list`; ordinary isolated test-only changes need their own
  package, not a product artifact build. Preserve full Go checks for shared,
  dependency, configuration, CI or otherwise uncertain changes. Preserve
  architecture-specific snapshot/build proof for production inputs. Exact
  test-data ownership includes the WSS fixtures. New packages and non-Go
  inputs are not presumed to belong to a known validation boundary. The
  explicit `go vet` pass covers the default vet subset of `go test`.
- Native E2E remains same-repository PR-only, selected by actual backend and
  fixture boundaries. Maintain these mappings when a new consumer appears.
  The plan/required job summary identifies selected and not-run checks;
  skipped is **not** PASS. Main may reuse a successful same-repository PR
  run only when GitHub's merge association, exact effective tree, previous
  base, selection/package-scope receipt and successful required gate agree.
  The same successful PR plan also covers its selected documentation,
  syntax and routing checks, so main does not repeat those on exact reuse.
  Missing, different or inaccessible evidence runs all applicable local
  validation as normal. This is integrated source-tree evidence, not a
  new commit-specific artifact build or release qualification. Independent review and release
  verification remain separate gates.

Apply `full-ci` before opening/reopening/updating the PR to request the full
suite. New PR revisions cancel superseded runs; unrelated main integrations
retain separate evidence. No production or connected-host effects are
implied by the override.

**Privileged host/network operations require separate authorization
and a dedicated disposable VM/guest**. The `STL_E2E_DISPOSABLE_HOST`
opt-in flag is not authorization by itself. Never execute privileged
E2E on a production, shared or AI Server Agent control-plane host.
Docker guests can share their host kernel and trigger module loads;
if this would affect an unauthorized host, use an isolated VM.

Use the established reproducible runbooks instead of repeating
long environment-specific commands or old acceptance reports here:

- [Cross-backend real E2E](operations/CROSS-BACKEND-REAL-E2E.md):
  six simultaneous GRE/WireGuard/IPsec Links, sequential IPIP,
  native architecture, collision and sibling isolation proof.
- [IPsec real native/systemd E2E](operations/IPSEC-REAL-E2E.md):
  positive private-runtime admission, ESP/NAT-T traffic, VICI/XFRM,
  restart/restore and safe retirement.
- [Release artifacts](RELEASE-ARTIFACTS.md) and
  [Install](INSTALL.md): installer/offline regressions,
  exact published artifact identity and compatibility/rollback.

For the combined selected runtime preparation contract, use
`scripts/e2e/selected-runtime-preparation-vm.py` in an explicitly authorized
fresh Ubuntu systemd VM with the running kernel artifacts, Python 3, current
authenticated APT metadata, and the verified candidate's extracted local
installation bundle. Pass that bundle directory and exact build commit,
with `STL_E2E_DISPOSABLE_GUEST=approved`. The fixture exercises real IPsec
package/service first use and ESP/NAT-T reuse, WSS online and QUIC local
acquisition/reuse, changed confirmation and missing local source, static and
local discovery, unchanged Core and unrelated service identities, and zero
Links created. It is not peer traffic or a substitute for native CI.

The planner distinguishes exact hosted fixture inputs from product code.
IPsec service fixtures and the standalone VICI probe select their owning
IPsec checks; the managed Spoof queue fixture selects its native Spoof
checks. Unknown, shared and mixed inputs retain the conservative rules.
Go Example output expectations (including multiline, unordered and empty
output) are executable test data, not ordinary comments.

Representative source scripts include:

~~~sh
bash scripts/test-install.sh  # includes the offline requirements matrix
bash scripts/test-quick-install.sh
~~~

Run `bash scripts/test-install-requirements.sh` alone for an offline
package-selection change; the full installer regression already runs
this matrix once. Neither standalone check needs the product toolchain.

For an independently authorized disposable kernel test, select the
narrowest relevant runner (such as
`scripts/e2e/gre-netns.sh`,
`scripts/e2e/gre-multipeer-netns.sh` or
`scripts/e2e/cross-backend-docker.sh`) according to the runbook.
Record source SHA, runner/guest/kernel/toolchain identity, command,
test result and cleanup evidence with the candidate's CI/work item.
Do not turn an old run's outcome into a claim about a new source
or installed release.

### Optional WSS v11 executable compatibility

This standalone compatibility test is separate from the managed WSS
lifecycle. To verify the helper's real parser/TLS/restricted-UDP forwarding
behavior on a disposable Linux
x86_64 test host, extract the official `wstunnel v11.0.0` Linux amd64
archive and verify it against the upstream release `checksums.txt`.
Then, with the extracted binary at an **absolute path**, run:

~~~sh
scripts/e2e/wss-v11-compat.sh /absolute/path/to/wstunnel 6a1d6ab8f4537823d0a8157416b264fa1313253574143e3900eba93e17c6de49
~~~

The runner independently enforces that executable SHA-256 and exact
`wstunnel-cli 11.0.0` version, creates short-lived test certificates
and **public test-only** bearer headers, and uses unprivileged
`unshare -Urn` with IP/loopback sockets confined to a newly
verified user+network namespace. Even a direct call to the internal
`--inside` mode fails before any IP operation without the independent
binary/namespace-launch evidence. The test checks the real version's
**default mTLS + per-Link bearer + exact path** behavior, including the
reviewed missing-CN-with-forged-path bypass attempt *without*
the bearer. The upstream v11 does not enforce strict CN identity
when a certificate has no CN; approved admission requires the
additional secret, as described in
[ARCHITECTURE.md](ARCHITECTURE.md).
The same pinned-helper test also verifies explicit public-TLS mode:
anonymous CA-verified HTTP/1.1 GET returns 400, correct no-client-certificate
WSS Upgrade forwards only the intended loopback UDP destination, incorrect
bearer and foreign destination cannot forward, and valid forwarding survives
an unauthorized request. The test uses a second private-namespace TCP port
outside the host's observed ephemeral range to avoid TIME_WAIT false failures.
This is genuine Helper acceptance, not an installed STL Engine/physical-host
or Chrome-fingerprint proof. It needs Bash, OpenSSL, Python 3,
`ip`, `ss`, `sha256sum`, `timeout` and unprivileged user namespace
support. It never installs system packages, starts a host service,
changes host routing/firewall or touches real peers. The upstream
release and the generated fixture policy are deliberately pinned;
a different architecture/version requires a separately verified
acceptance envelope, not an arbitrary latest download. This optional
test does not replace native regression tests or actual STL-managed
two-peer acceptance.

### Disposable QUIC helper systemd contract

The pull-request CI systemd matrix runs
`bash scripts/e2e/quic-helper-systemd.sh` on its disposable GitHub-hosted
Ubuntu runners. The script refuses ordinary connected hosts and requires
the expected repository/run identity and root test execution. It compiles
the current `internal/quichelper` tests and starts only bounded harmless
`sleep` fixtures. The source-only fixture retains its original executable
descriptor; the managed fixture uses the canonical executable after its
launcher process exits, verifies journald process attribution, triggers
`Restart=on-failure` through the retained original pidfd, then verifies an
explicit owned stop.
The production systemd adapter must establish the exact transient unit,
argv, environment, executable inode, invocation, PID/start time, cgroup
and namespace. A duplicate start must fail without replacing the first
process. Negative checks derive from the runner's actual property
representation. A separate bounded `sleep` upholder declares an actual
`Upholds=` edge to an independently vacant helper target. The fixture
checks the effective graph through modern properties or the complete
systemd 249/250 manager dump, requires target preflight to refuse it, and
verifies that the target was never started. It creates no unit files and
performs no daemon reload. Cleanup signals only the retained original
pidfds; an uncertain start is left to its bounded process lifetime.

Ordinary `go test ./...` skips that explicitly privileged fixture while
running deterministic journal-admission, material/receipt substitution,
attempt ordering, uncertain-start quarantine and replay-denial tests.
The actual systemd fixture proves the manager/process contract; it does
not start Hysteria, configure networking or establish a managed QUIC Link.
The separate private-L3 lab below remains a distinct acceptance envelope.

### Managed QUIC consumer acceptance

The managed carrier has its own opt-in harness:

```sh
STL_RUN_PRIVILEGED_E2E=1 \
STL_QUIC_HYSTERIA_BIN=/absolute/path/hysteria-linux-amd64 \
STL_QUIC_WG_BINARY=/absolute/path/wg \
bash scripts/e2e/quic-managed-wireguard.sh
```

The unprivileged entry requires Linux user, network, mount and PID namespace
support and successful IPv4 and IPv6 legacy-firewall inventory in that
namespace. Some kernels deny the IPv4 proc inventory to a mapped unprivileged
UID. That capability failure is not an empty firewall or a successful test;
production firewall checks remain in force. The helper must match its exact
official architecture pin. `wg` defaults to the installed command; the
optional absolute test tool is copied from a retained verified regular file
into the private fixture and its bytes are rechecked. No host executable is
installed or overwritten. Other prerequisites are Go, Python 3, util-linux,
iproute2, nftables, iptables and ping.

The build tag `stl_e2e_lab` exists only for test binaries. Separate public CLI
processes run the canonical Engine, actual private credential staging,
WireGuard and nft operations, and the official Hysteria process. **Manager
supervision and nested-namespace boot-source authentication are test adapters**;
they do not establish production systemd or genuine reboot provenance.

The sequence covers a Salamander pair created through schema 2, an
independent Plain pair created through frozen schema 1, and a native
WireGuard sibling; bilateral ICMP, 64 KiB TCP and sixteen 1200-byte UDP echoes in each
direction; physical WG DROP counters; helper interruption and retained-owner
Restore; retained Pause/Resume/Restart for both roles with stable provider
identity, live MTU, exact helper collection, independent sibling traffic,
connected foreign UDP conflict refusal, paused Restore behavior and
interrupted Resume recovery to prior intent; port/subnet collision refusal;
paused Remove/retire isolation; and pending first-creation/same-boot
reconciliation refusal. Persistent CI output includes staged and executed
test-binary SHA-256 digests and distinct retained-lifecycle markers. The independent janitor and
retained pidfds bound cleanup to the created namespace lifetime and exact
private directory. No name-only host cleanup is permitted.

CI runs this harness on disposable amd64 and arm64 GitHub-hosted runners.
Its explicitly gated root launch preserves a one-user 0-to-0 mapping inside
fresh user, network, mount and PID namespaces, so ordinary owner permissions
permit the complete legacy inventory. The harness verifies the actual
same-repository pull-request event and records its launch mode. Connected
Agent servers do not receive this privileged mode, and copying CI environment
values onto another host is not an authorized test procedure. No global
namespace-policy change is required. Unsupported capability fails visibly;
it is not a passed traffic test. Exact commands, source SHA,
runner/kernel/tool identity, results and cleanup belong to CI/Issue records.

Mixed WSS/QUIC guard provenance fixtures also run separately:

```sh
go test -tags stl_e2e_lab ./internal/linux -run TestManagedWGIngressSiblings -count=1
```

They check both admission directions and reject changed boot/namespace,
handles, claims, rule shapes and legacy source-only journals. These are
read-only State/nft fixtures, not combined WSS-plus-QUIC traffic evidence.
Native PID1 helpers, independently booted VM restoration, physical two-host
WAN and downloaded published-artifact acceptance remain distinct layers.

### Disposable managed WSS Public TLS/private-mTLS two-peer acceptance

The existing `scripts/e2e/wss-managed-wireguard-r1.sh` rootless lab exercises
**actual** source-built STL CLI/Engine, role-private paired handoffs, native
Linux WireGuard, a scoped nftables ingress guard, and the pinned, genuine
`wstunnel v11.0.0`. It uses two independently isolated network namespaces,
with a **test-only process supervisor** in place of real PID1 systemd.
This acceptance is distinct from the standalone helper-only compatibility test
above. It is opt-in and requires a private `.r1-lab/` fixture holding the
SHA256-verified official `wstunnel`, a Go test executable built with
`-tags stl_e2e_lab`, `wg`, `xtables-nft-multi`, and the repository's
`wss-r1-supervisor.py` exposed as disposable `systemctl`/`systemd-run`
shims. All such binaries and secrets must stay in the ignored fixture, not in
Git, a host-wide installation or a real managed Link. The runner refuses a
missing/untrusted fixture, requires an unprivileged user, and verifies new
user/network/mount namespaces before mutating kernel interfaces.

~~~sh
# Existing approved, fully staged disposable .r1-lab fixture only:
bash scripts/e2e/wss-managed-wireguard-r1.sh                  # default mTLS
STL_WSS_PUBLIC_TLS_E2E=approved \
  bash scripts/e2e/wss-managed-wireguard-r1.sh                # public TLS
~~~

Public TLS selection is exercised through the canonical public creator JSON,
private Share/Preview/Import and actual systemd-rendered helper argv. The lab
checks strict OpenSSL X.509 chains including leaf AuthorityKeyId, authentic
bidirectional private ICMP, TCP and UDP, real anonymous HTTP GET (returns
HTTP 400, **not** a decoy website), rejection of unknown bearer/path including
no-client-certificate attempts, direct external WG UDP ingress denial,
helper crash/repair, exact receipt-bound private credential retirement,
and final two-sided Remove. Default mTLS is re-run independently to ensure
its no-client-cert denial remains intact. Rootless namespaces and the
simulated supervisor **do not prove** physical-host connectivity, true PID1
systemd behavior, automatic reboot recovery, or Chrome TLS fingerprint parity.
For those claims use their separate authorized acceptance environments.

### Native WSS original sender recovery regression

With the same private fixture and exact candidate build, the existing
partial-WireGuard-configuration crash case verifies the retained original
handoff before and after owner-scoped compensation. Run each supported
retry path separately:

~~~sh
STL_WSS_R4_PARTIAL_WG_TEST=key-port STL_WSS_PAIRING_RETRY_MODE=manual \
  bash scripts/e2e/wss-managed-wireguard-r1.sh
STL_WSS_R4_PARTIAL_WG_TEST=key-port STL_WSS_PAIRING_RETRY_MODE=handoff \
  bash scripts/e2e/wss-managed-wireguard-r1.sh
~~~

The tests require pending original-digest proof, denial of premature Resume,
a consumed original host journal, preservation of the sender reservation,
and one committed receipt with unchanged saved State after repeated Resume.
The normal mTLS and Public TLS fixtures additionally verify committed sender
proof and reject verification on the imported recipient without changing its
State. The fixture never prints the private offer. These are actual
namespace-local kernel/helper tests with a disposable supervisor, not
physical WAN or native PID1 WSS sender acceptance.

### Managed WSS local lifecycle regression

Use the same staged rootless fixture and freshly built candidate executable:

~~~sh
go test -c -tags stl_e2e_lab -o .r1-lab/bin/stl-lab ./cmd/stl
sha256sum .r1-lab/bin/stl-lab
STL_WSS_LOCAL_ACTIVATION_E2E=1 bash scripts/e2e/wss-managed-wireguard-r1.sh
~~~

Both private-mTLS roles exercise retained ifindex/MTU/guard/claims, Pause,
idempotence, skipped Restore, Resume, Restart, one-way UDP quiescence,
independent second-Link traffic, real helper start-ACK loss and stop crash,
exact original recovery, guard drift/repair on active and paused originals,
dial forwarding UDP collision before Apply, and paused Remove/retirement.
The launcher compares the staged binary to its namespace executable and
emits `WSS_LAB_EXECUTED_BINARY_SHA256`; retain the matching exact-candidate
build digest and execution marker in the same terminal validation evidence.
The fixture uses
actual kernel and helper processes with the test-only supervisor, not PID1
or a physical two-host WAN. The existing pinned helper and both nft/legacy
iptables readback dependencies must be available within the fixture.

### Retained native MTU repair and managed Spoof local queue qualification

The existing native namespace matrix exercises MTU editing with a nonempty
retained-interface activation repair plan and rejected State publication. It
checks the actual ifindex, MTU rollback, prior down state, committed records and
successful subsequent Repair; a native WG vacancy case verifies reconstruction
through the saved MTU CLI. No change to the original topology or peer is
authorized solely by a tuning request.

The same-repository hosted PR fixture
`scripts/e2e/spoof-managed-local-queue.sh` runs the actual source-built helper
under real PID1 systemd and the canonical selected-Link CLI/Engine with two
independent local TUNs. It requires an otherwise vacant installed State root
on a disposable runner, uses an empty outgoing Source inventory and an isolated
synthetic veth, and performs no carrier packet experiment. It verifies exact
helper/TUN ownership, local zero/nonzero/no-op/unmanaged queue values, durable
policy, helper recreation before any Engine reapply, rejection of invalid
ownership and unchanged independent MTU/sibling. It does not qualify remote
delivery, adaptive MTU performance, WAN or physical reboot behavior.

### Optional QUIC over real kernel WireGuard private-L3 lab

The strictly opt-in runner proves the actual pinned Hysteria v2.13.0
client/server and native Linux WireGuard packet path across two disposable
network namespaces. It stages two independent role-private 0600 TLS/mTLS,
bearer and Hysteria configurations through the existing renderer and exact
pinned-executable verifier, then creates only isolated veth, WireGuard and
source-rendered nftables resources. Distinct nonce-bound QUIC ingress
guards on **both endpoints** reject physical-interface packets to each
kernel WireGuard UDP port while permitting loopback Hysteria
forwarding. Both guards are created and strictly verified **before**
either native WG listener activates. The test then verifies two-way
ICMP, a byte-exact
64-KiB TCP echo, 16 byte-exact 1200-byte UDP echoes, nonzero WireGuard
handshake/transfer counters, loss of traffic after stopping the QUIC helper,
and recovery with the same WireGuard key/interface after restarting it.

Provide **two separate local test fixtures**: a regular absolute executable
of the official pinned SHA-256 Hysteria v2.13.0 for this architecture, and
an absolute executable of the distro-provided WireGuard tool (`wg`). The
launcher never downloads executables or modifies installed packages.

~~~sh
STL_QUIC_WG_L3_E2E=approved bash scripts/e2e/quic-wg-private-l3.sh \
  /absolute/path/to/pinned-hysteria \
  /absolute/path/to/wg
~~~

To test **Plain + public HTTP/3** over that same real kernel-WireGuard
L3 path, also set `STL_QUIC_WG_L3_H3=approved` for the launcher. The
test then generates the selected authentic Hysteria configuration through
the same protected fixture; the separate pinned loopback test verifies
anonymous same-UDP-port H3 GET and wrong-token rejection. This is not
a live managed Engine/systemd or physical-server acceptance claim.

Requires Linux user/net/mount/**PID** namespace and pidfd support,
Python with `os.pidfd_open` and `signal.pidfd_send_signal`, `unshare` with
`--kill-child` and `--mount-proc`, `nsenter`, `ip`, `nft`, `ping`, `go`,
`sha256sum`, and a native WireGuard-capable kernel. The private nonce,
mapped UID, network/user/PID namespace identity and PID-1 controller
are verified before kernel effects. Role-private files are staged under
the original unprivileged UID.

The disposable PID-1 controller bounds Hysteria, the Python echo worker
and the sibling namespace anchor, even after uncatchable termination.
The original-user supervisor holds an **exact child pidfd**, sets a
parent-death kill boundary and enforces a bounded lab runtime.
An independent-session janitor **creates** the 0700 private fixture
before the supervisor stages any secret; it monitors supervisor death
through a close-on-exec anonymous socket and retires only its own
inode-verified fixture after child termination. This remains test-only
supervision, not the STL production process manager. No physical
endpoint, canonical State, installed daemon, host route/firewall or
managed Link is touched.

Reproduce eight authorized, disposable failure modes (early preflight,
early isolated setup, after-helper failure, controller TERM, controller
SIGKILL, and supervisor SIGKILL before preparation, after protected
material staging, or after helper startup) with the same pinned fixtures:

~~~sh
STL_QUIC_WG_L3_E2E=approved python3 -B \
  scripts/e2e/quic-wg-private-l3-failures.py \
  "$PWD/scripts/e2e/quic-wg-private-l3.sh" \
  /absolute/path/to/pinned-hysteria \
  /absolute/path/to/wg
~~~

The failure suite also requires `lsns` for read-only verification that
the exact task PID/network namespaces disappear and the private fixture
is retired. Signal delivery is limited to the driver's own exact pidfd;
no process-name cleanup or host-wide network mutations are performed.

**Evidence boundary:** the nft batch is test-owned, sourced from the
production renderer but deliberately not obtained through a canonical
Engine transaction. The lab does not establish durable nft ownership,
systemd supervision, actual STL Link commit/remove, crash/reboot restore,
multi-Link independence, field WAN compatibility or a release gate.
See Issue #142 for those separate outstanding requirements.

### Optional MASQUE Public TLS two-peer kernel acceptance

On Linux with rootless user/network/mount/PID namespace support, native
TUN, Go, `ip`, `ping`, HTTP/2-enabled `curl` and Python,
run the following **as a non-root developer**:

~~~sh
STL_MASQUE_PUBLIC_TLS_E2E=approved \
  bash scripts/e2e/masque-public-h2-kernel.sh
~~~

For the HTTP/2 protocol repair specifically, run the encoded-frame tests
directly (no privileges or network namespaces required):

~~~sh
go test ./internal/carrier/masque -run \
  'TestMASQUEPublicH2ExactWire|TestMASQUECapsuleStructuredBooleanSyntax' -count=1
~~~

These tests verify zero and negative stream credit, separate stream windows,
connection-credit exhaustion and replenishment, reusable GET/HEAD, scoped
RST_STREAM cancellation, and malformed/duplicate Capsule-Protocol rejection
against the actual framed/TLS listener. They also cover the advertised
64-active-stream concurrency boundary under zero DATA credit across GET,
HEAD and unsupported methods, queueing only eligible streams (rather than
rescanning blocked responses), cancellation release/recovery, correct error
stream IDs, half-closed rejected-stream reset, closed-stream GOAWAY behavior,
and RFC 9651 UTF-8 Display String/unpadded Base64 parameter parsing. A real
HPACK/TLS/H2 negative test repeatedly sends truncated Display Strings with
no bearer, proves the listener remains alive, then forwards private packets
on a newly authenticated CONNECT-IP session. Existing mTLS CONNECT-IP tests
remain in the same package's full test suite.

The strictly opt-in launcher compiles a production STL binary and a
build-tagged test-only protected-material stage. After verifying fresh
root-mapped user and network namespaces, it creates two distinct network
namespaces with real veth underlay, two kernel TUNs and separate protected
per-Link credential material. The production MASQUE helpers carry real
bidirectional private ICMP, HTTP/TCP and UDP echo traffic, while a stock
anonymous `curl` client negotiates real same-listener H2 GET and HEAD
with strict private CA verification. The dialer's helper is SIGKILLed and
restarted using **the original material**; traffic resumes and both TUNs
disappear on normal shutdown. Stock H2 framing tests separately send
missing, wrong and duplicate authorization directly to the listener and
verify denial before any TUN packet access. A successful run removes its
private task-specific fixture and leaves the original host networking
unchanged.

**Evidence boundary:** this helper-based Linux lab does **not** call
the production CLI/Engine to commit, Import or Remove either peer Link;
separate canonical Engine and protected-offer tests verify those contracts.
It does not use real PID1 systemd, boot/reboot, external WAN, a published
artifact, public browser PKI or browser TLS fingerprint parity. A killed
lab controller might leave a uniquely named ignored fixture for manual
reconciliation; do not blindly delete files with unknown consumers or
mounts.

## Git and documentation ownership

- `main` is the protected integration target. Use scoped branches,
  reviewable PRs and repository-required CI/approval gates.
- GitHub Issues/PRs/checks/releases own active work, implementation
  history and exact evidence; don't mirror their changing status
  into product or operational documents.
- `docs/PROJECT-SPEC.md` is the **single durable product intent**
  reference. It changes only when product-level goals, non-goals
  or accepted architectural constraints genuinely change.
- `docs/ARCHITECTURE.md` owns Engine/backend/system design and
  durable resource/runtime boundaries. Accepted architectural
  trade-offs live in short, maintainable `docs/decisions/` ADRs.
- `docs/CLI.md` owns machine command/schemas; `docs/PAIRING.md`
  owns setup-link encoding/inversion; `docs/SECURITY.md` owns
  secrecy and privilege policy; `docs/DIAGNOSTICS.md`
  owns measurement semantics.
- `docs/INSTALL.md`, `docs/OPERATOR-RECOVERY.md`,
  `docs/SUPPORTED-ENVIRONMENTS.md`,
  `docs/RELEASE-ARTIFACTS.md` and `docs/operations/` own
  their respective executable procedures and supported boundaries.
- `README.md` is the concise user introduction, quick start
  and navigation map. Code and tests are implementation truth.

If sources conflict, reconcile the source that actually owns the
contract. Prefer links over copying rules into another long
document. A new file/ADR earns its place only when it serves
a lasting, distinct, demonstrably useful purpose.
