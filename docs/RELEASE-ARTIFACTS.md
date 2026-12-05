# Release artifacts: build, verification and acceptance

This is a **maintainer procedure**, not a live release log. For ordinary
installation and updates use [INSTALL.md](INSTALL.md). Exact publication
state, tagged SHAs and successful CI/guest results belong to the
GitHub release, associated Issues/PRs and workflow runs.

A successful source test, a build, a published asset and a verified
installed release are **different evidence levels**. The build script
does not create Git tags, publish a release, install a host or authorize
production rollout.

## Reproducible local artifacts

From a clean source checkout with the pinned Go toolchain and
`sha256sum`, choose a **new** output directory:

~~~sh
scripts/build-artifacts.sh --snapshot /path/to/existing-parent/new-bundle
~~~

For a separately authorized exact version tag that **already exists
at current HEAD**:

~~~sh
scripts/build-artifacts.sh --tag vX.Y.Z /path/to/existing-parent/new-bundle
~~~

The tag mode refuses absent/mismatched tags. The script requires a
clean Git tree and a nonexisting destination; intermediate outputs
are staged privately and verified before atomic publication to the
destination. It generates static linux/amd64 and linux/arm64 binaries,
`LICENSE`, `THIRD-PARTY-NOTICES.txt`, `SHA256SUMS` and `BUILD-MANIFEST.txt` with the intended
source, commit, version, build date and supported build platforms.
The binary's reported version/commit must match the manifest.

For a **compatible Linux AMD64** build bundle:

~~~sh
cd /path/to/new-bundle
sha256sum --check SHA256SUMS
version=$(sed -n 's/^version=//p' BUILD-MANIFEST.txt)
test -n "$version"
"./stl_${version}_linux_amd64" version --json
~~~

Cross-compilation does not prove native arm64 execution, kernel
support, systemd behavior or peer traffic.

### Single-file local installers and legacy archives (build output)

Every tagged or snapshot build emits two architecture-specific `.sh` files
in addition to the existing `.tar.gz` packages, binaries, manifest, license
and checksum inventory:

- `stl_<version>_linux_amd64_local-install.sh`
- `stl_<version>_linux_arm64_local-install.sh`

Each single file contains a build-bound minimal launcher plus the **exact**
corresponding seven-member `*_local-install.tar.gz` byte sequence. Its embedded
digest is checked *before* the canonical `unpack` action is invoked.
In the ordinary copy-as-is HTTPS workflow, `sudo bash` trusts the entire downloaded launcher *before* its embedded
checks can run; the archive digest cannot independently authenticate its
publisher or detect replacement of the entire launcher. The optional pinned
local first-hop verifies file/directory ownership, modes, links and a
separately obtained full-file digest *before* executing transferred bytes.
Both paths delegate to the sole canonical `scripts/install.sh`; no
independent installer engine is added.
The archive keeps the exact seven regular members: one binary, canonical
`install.sh`, `LICENSE`, `THIRD-PARTY-NOTICES.txt`, `BUILD-MANIFEST.txt`,
`LOCAL-INSTALL.txt`, and `SHA256SUMS` (covering the other six). Both `.sh` and `.tar.gz` are included
in the release-wide SHA256SUMS; building alone does **not** publish them.
The release notice file retains the complete historical STL MIT grant and
upstream dependency terms. Before packaging, the builder compares the
module versions **actually linked into both binaries** against the
notices; a missing module notice prevents publication. See
[`THIRD-PARTY-NOTICES.txt`](../THIRD-PARTY-NOTICES.txt).
A newly rendered Stable `stl-bootstrap.sh` also embeds the **complete-file
SHA256 of the exact canonical `scripts/install.sh`** from the release source
tree, after verifying it is byte-identical to the compiled-in canonical copy.
The runtime checks this pin before running downloaded canonical shell or
elevating privileges, then rechecks a bounded root-private snapshot against
the identical digest immediately before executing as root. The original
official bootstrap and optional pinned-bootstrap Mirror one-liners start Bash under a clean `env -i` boundary; explicit HTTPS
proxy/CA values are allowlisted into the root step. Those first-hop
protections shipped in reviewed Stable `v0.1.23`; historical assets such
as `v0.1.22` remain unchanged. They do not imply that the simpler direct
`sudo bash` copy-as-is path independently authenticates publisher identity.
Stable `v0.1.24` corrected the terminal menu handoff after successful
Install/Update under the deliberately restricted first-hop `PATH`: the
root path uses `/usr/local/bin/stl`, and non-root uses absolute `/usr/bin/sudo`
with that same binary path. This fix does not change installer trust,
publication, Link State, APT policy or network configuration. The exact
published source and immutable artifacts are identified by the
[v0.1.24 release](https://github.com/ach1992/simple-tun-link/releases/tag/v0.1.24).

The first official Stable release with the new `.sh` assets is
[v0.1.9](https://github.com/ach1992/simple-tun-link/releases/tag/v0.1.9).
The older v0.1.8 release contained only the legacy `.tar.gz` archives.

The literal *operator* command, file inventory, trust boundary, error recovery
and legacy `v0.1.8` manual archive procedure are owned by
[INSTALL.md](INSTALL.md#local-installation-choose-a-published-asset).
Do not maintain a competing installation runbook here. The new single-file
launcher cannot provide an independent publisher signature. Operators
choosing the basic HTTPS path trust the selected source; those needing
independent publisher provenance must verify it out-of-band before execution.
The canonical `unpack` still checks private source ownership, its operation-
local immutable snapshot, full outer digest, regular member types/order,
strict size bounds, safe extraction and internal checksum coverage.

CI exercises exact candidate checksums, native-architecture single-file
install/no-op, changed-arch and tampered transfer refusal, plus the existing
canonical transactional rollback/foreign ownership tests. The AMD64
snapshot smoke runs for selected production/build inputs under the required
`go` gate; the ARM64 smoke reuses the exact bundle built by the selected
package qualification, not another build or network E2E.
Disposable native Debian/Ubuntu guest tests separately prove real
selected signed-APT behavior. See [CI selection](DEVELOPMENT.md#ci-selection-and-evidence)
for scope and the full-qualification override.
Tests cannot substitute for actual publication, physical host acceptance,
reboot restoration or multi-host WAN traffic.

The official `stl_vX.Y.Z_linux_{amd64,arm64}_local-install.sh` assets
are also the complete **ordinary self-hosted Mirror** distribution format:
copy them byte-for-byte from the published GitHub Release to any
operator-trusted HTTPS server, without modifying or re-signing files.
A first install downloads the complete appropriate file to protected
`/root/stl` and runs it; an eligible installed binary supports
`stl update --url HTTPS_RELEASE_ASSET_URL` and delegates to its **same**
canonical installer. The chosen HTTPS Mirror is an explicit operator trust
decision, not independent GitHub publisher authentication. The generated
pinned `install.sh` and `release.sig` workflow is optional and is not a
prerequisite for ordinary official GitHub releases.

## Installer and publication boundaries

The canonical [installer](../scripts/install.sh) verifies the chosen
bundle manifest, GNU AGPLv3 license, checksums, expected executable
identity/version and installed ownership record before atomic
install/update. Its private recovery journal distinguishes completed
from uncertain operations. It refuses removal when saved Links,
a restore unit, credentials/State uncertainty or a foreign executable
makes cleanup unsafe. The installer is **not** a second Link
lifecycle or a foreign VPN service manager.

The bounded local regression commands are:

~~~sh
bash scripts/test-install.sh  # includes the offline requirements matrix
bash scripts/test-quick-install.sh
~~~

These use disposable files/prefixes, fake release fixtures and guarded
failure injection; they do not prove published download identity,
actual distro package hooks or kernel traffic.

Previously published MIT releases remain immutable. For the exact
first-release compatibility/upgrade boundaries see
[MIT → AGPL upgrade](INSTALL.md#first-upgrade-from-mit-releases-to-agpl).

Publication requires a **separately authorized** action binding an
accepted exact source commit to an immutable version tag and complete
assets (the two binaries, architecture-specific single-file installers and
legacy local archives, `SHA256SUMS`, `BUILD-MANIFEST.txt`, `LICENSE`, `THIRD-PARTY-NOTICES.txt` and the applicable
fixed-tag bootstrap when supplied).
Verify official GitHub release immutability **at publication**; a tag
name, HTTPS or checksum uploaded by the same account alone is not
an independent cryptographic signature of source provenance.

After publication, independently download **the public assets**,
verify each published checksum and manifest against the exact tag,
install in an authorized isolated environment, and prove
`stl version --json` reports the correct installed artifact.
Exercise a fresh private-prefix install, supported update,
failure rollback/idempotence and safe uninstall. Keep immutable
historic releases unchanged; do not treat a prior RC's acceptance
as evidence for a new tag.

For the terminal menu's automated privileged Update, eligible
official releases must positively report `immutable:true`
and satisfy the separately specified root/TTY/fresh-consent and
version-transition requirements in [INSTALL.md](INSTALL.md).
Unknown/mutable immutability is **manual verification only**;
no alternate privileged mutable-tag updater should be invented.

## Committed-Link and State compatibility acceptance

A release with changed lifecycle/State behavior must independently
demonstrate that valid older saved State remains readable according
to its documented migration rules. The published WSS-capable runtime
(Stable v0.1.10–v0.1.15) uses **State v4**; State v3 originally added **endpoint-local managed MTU**. Older valid
v1/v2 documents can be read under their versioned migration rules,
but a subsequent successful mutation may persist a newer schema.
A binary-only rollback to a pre-v4 reader **cannot** be assumed safe
after State v4 was written, even when the host has only Native Links.
Preserve a consistent State-and-credential backup with original handoffs
and validate exact recovery provenance as described in
[INSTALL.md](INSTALL.md#persisted-state-v3-upgrade-and-safe-rollback-boundary)
before testing a downgrade or roll-forward.

### Managed QUIC / State v5 acceptance

Stable **v0.1.16** introduces State **v5**. Verify valid
v1–v4 migration, rejection of managed-authority fields grafted into old
schemas, preservation of source-only quarantine, and exact generation-bound
Ensure/Restore/Remove/retirement/reconciliation. A pre-v5 binary-only rollback
is unsafe after v5 publication, including on a Native-only host. Ordinary
reads must not write migration State or silently acquire host authority.

### Explicit QUIC obfuscation / State v6 acceptance

Historical **State v6** introduced explicit QUIC obfuscation and read valid
v1–v5 snapshots without read-time migration writes. Follow the
[current State and rollback guidance](INSTALL.md#current-state-compatibility-and-rollback)
for the current writer and supported migration boundary.
Preserve the historical v6 compatibility acceptance below: verify preserved
v5 Plain Link/config/material
identity, rejection of obfuscation fields grafted into older State, and
complete mode/optional-secret binding in managed operations, generations and
retirement receipts. Creator/private-offer v2 and desired-input v5 require
separate compatibility evidence: old v1/v4 inputs must remain Plain-only and
reject the new field even when empty.

Exercise real pinned-helper Salamander forwarding with unchanged TLS/mTLS,
bearer and ACL requirements, alongside a Plain sibling. Verify wrong or
missing obfuscation material refusal, safe preview/status/diagnostics,
helper recovery, private ICMP/TCP/UDP and isolated canonical removal. Preserve
the actual field direction and measured loss; local control or readiness is
not complete physical acceptance.

A binary-only rollback to a pre-v6 reader cannot manage retained v6 data.
The only added verified empty transition targets **v0.1.17 / State v5** and
accepts exactly the two-field canonical empty snapshot. Any Link, journal,
receipt, extra member or ambiguity must refuse unchanged. Release/install
acceptance must verify that installing/updating the core does not itself
mutate State, and that a guarded installer rollback preserves the original
State bytes. Never relabel a binary rollback as a live-State downgrade.

The optional Hysteria companion is not bundled in core release artifacts.
The one-file installer must accept only explicit `--with-quic`, the exact
architecture's official app/v2.13.0 bytes, trusted staging and an owned
no-replace destination. Verify duplicate/missing/wrong-architecture/tampered
selection failure and the unchanged core-only path. Published assets must
contain the same canonical installer bytes as the reviewed source.

Required QUIC evidence must name its precise layer: focused transaction and
secret-boundary tests; actual managed CLI processes with real WG/nft and
pinned Hysteria carrying bilateral private ICMP/TCP/UDP and independent
Links; native PID1 systemd 249/newer architecture fixtures; real changed-
kernel restoration where available; and downloaded released-asset installs.
A rootless namespace test with a manager/boot-identity shim must identify
that substitution. It does not prove a host reboot, native service-manager
integration or a physical two-server WAN. Readiness reports must expose any
unexecuted gate rather than relabel the old standalone packet lab as a
managed acceptance test.

For an accepted release's representative native guests, prefer the
following evidence when required by its changes:

1. Install and record **exact published binary/manifest identity**
   and the guest distro/kernel/iproute2/backend versions.
2. Commit a Link and observe **real bidirectional inner-IP traffic**,
   actual owned resources and the selected local MTU policy.
3. On an authorized **disposable full guest** with systemd PID 1,
   reboot the guest OS while keeping the **same persisted disk**,
   restore service and original committed Link identity. Do not
   manually run fresh Pairing/Ensure as a substitute for automatic
   restore.
4. On the new boot ID, inspect same-Link traffic, persisted credential
   identity, scoped sibling isolation and eventual safe cleanup.
5. Distinguish container/netns-only traffic, independently booted
   guests, crashed-QEMU recovery and physical two-server WAN/NAT tests;
   none automatically proves the other.

Use the reproducible [cross-backend](operations/CROSS-BACKEND-REAL-E2E.md)
and [IPsec native](operations/IPSEC-REAL-E2E.md) procedures and
record verified outcomes against the **exact** candidate/tag in
GitHub checks/Issues. Tests must not reboot or alter the AI Server
Agent/control host or use an unapproved production/physical peer.
Physical WAN, provider firewall, real-pair and affected-host
acceptance is a distinct Owner test under
[Issue #93](https://github.com/ach1992/simple-tun-link/issues/93);
do not claim it based on disposable validation.
