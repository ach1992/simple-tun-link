# Install, update, and uninstall

For normal two-server setup start with the [README](../README.md).

**Quick navigation:** choose the guarded official GitHub release bootstrap
when available, the untouched one-file release asset for trusted HTTPS
Mirror/offline transfer, or **Update** when already installed. Use
[installer failures](#when-installer-selected-prepare-or-update-fails),
[Update](#update) and
[Uninstall](#uninstall-never-tear-down-live-links-implicitly) as needed.
This runbook documents **current operations and recovery safeguards**,
not the history of earlier release candidates. The active Stable
release and its exact tag/commit are resolved from
[GitHub Releases](https://github.com/ach1992/simple-tun-link/releases/latest)
and verified with `stl version --json`, `BUILD-MANIFEST.txt` and
`SHA256SUMS`; do not hardcode an old version as "current".

A public release and a disposable CI pass are not evidence that a
specific real pair of WAN/NAT hosts has passed field acceptance; that
independent Owner gate is tracked in
[Issue #93](https://github.com/ach1992/simple-tun-link/issues/93).
Commands using `vX.Y.Z` require a **real published** tag.

For environment-specific acceptance still open after a particular release,
see [installer and distribution #146](https://github.com/ach1992/simple-tun-link/issues/146).
Historical release/test checkpoints belong to their original immutable
Releases, PRs and dated Issue evidence, not this current operator runbook.

## Installation and runtime ownership

- Supported installer environments are listed in
  [SUPPORTED-ENVIRONMENTS.md](SUPPORTED-ENVIRONMENTS.md): Linux amd64/arm64,
  Debian/Ubuntu with signed APT and actual capability checks; numeric
  distro version alone does not determine eligibility.
- The supported installed executable is the root-owned
  `/usr/local/bin/stl`. `/usr/local/bin/stlink` is an exact relative
  alias to that executable, not a separate product. The installer
  records its ownership in
  `/usr/local/lib/simple-tun-link/install-record`.
- The **Engine**, not the binary installer, owns Links, private State
  (`/var/lib/simple-tun-link`), kernel resources, and the
  `simple-tun-link-restore.service` lifecycle. The native IPsec
  provisioner owns its separately attested private strongSwan runtime
  under the same Engine/maintenance authority; neither component
  may adopt a foreign unit.
- The installer first reuses **working host tools**. For common CLI
  prerequisites it probes the actual command even if its distro package is
  reported installed; an installed **broken** command does not count as ready.
  A functional existing tool in a root-controlled system directory is reused
  regardless of which package (if any) provided it, without numeric version pins.
  If a package is already installed but its command is unusable, STL reports
  an actionable repair error rather than silently accepting it or automatically
  reinstalling/upgrading that package. Symlinked system commands (including
  Debian/Ubuntu `iptables` and `ip6tables` alternatives) are checked for a
  trustworthy target but executed through the original command name, keeping
  multi-call tool behavior intact.
  This applies to `iproute2`, `iptables`/`ip6tables`, `kmod`,
  `wireguard-tools` (`wg`) and `nftables` (`nft`). The selected kernel/backend
  still checks its actual capabilities. External IPsec services/plugins or
  WSS/QUIC helpers cannot be adopted by a simple `--version`; they require
  separate verified ownership and protocol compatibility. PREPARE never
  automatically upgrades an existing package or working tool. When all
  selected prerequisites are already available, both the installer and the
  read-only Requirements preview bypass APT entirely; a missing/broken APT
  repository is not a reason to reinstall an otherwise usable existing tool.
- The installer selects only approved genuinely missing packages from the
  configured signed distro repositories. The default native GRE/IPIP
  set needs `iproute2`, `iptables` and `kmod`; WireGuard adds
  `wireguard-tools`; WSS and QUIC additionally select `nftables` for
  their ingress guards; IPsec may need `charon-systemd`,
  `strongswan-swanctl` and
  `libstrongswan-standard-plugins`. `--backends all`
  selects prerequisites, **not** permission to bypass existing
  IPsec service/package safety constraints.
- The canonical direct installer `install`/`update`/`prepare`
  interface never performs uncontrolled service takeover. If
  missing IPsec packages cannot be safely installed in that
  context, it refuses before APT; use the guided, separately
  confirmed IPsec Create/Advanced flow on a positively qualified
  supported host. It plans the complete signed distro package
  transaction and prepares the private runtime only after fresh
  `PREPARE`. Actual Link creation still requires separate `YES`.
  The workflow can disclose and normalize a *newly introduced*
  vendor service under exact transaction attribution; do not
  describe this as atomically rolled back with Link creation.
- A **pre-existing official distro** `strongswan.service` may
  be stopped/disabled only after independently proving its precise
  package/runtime/service/port identity, warning of immediate VPN
  disruption, and obtaining a distinct exact
  `STOP strongswan.service` confirmation. The full eligibility
  check is repeated under the exclusive maintenance lock.
  A private service `LOAD=not-found/inactive/dead` placeholder
  is not a real service conflict. Unknown/other foreign services,
  config, ports or incomplete APT state require manual remediation
  and `RECHECK`, never a generic PREPARE takeover.
- The installed menu reuses a byte-identical bundled canonical
  installer to check selected missing prerequisites. Native/WireGuard
  preparation and qualified kernel-module loading are opt-in, not
  automatic effects of viewing a menu or running diagnostics.
  Missing selected modules can be loaded only under their verified
  scoped approval and safely restored for a committed Link; STL
  does not globally install a persistent modules-load rule or
  auto-unload drivers potentially used by other software.
- On Ubuntu, the selected GRE/IPIP mode, L2TPv3 or WireGuard family
  can require modular features omitted from a minimal running kernel.
  The selected inventory examines the actual running release, its readable
  kernel configuration, loaded modules and module tree. A configured modular
  feature missing its artifact may select the exact matching
  `linux-modules-extra-$(uname -r)` candidate through the existing signed APT
  planner. It is not a generic package-name rule for other distributions.
  The complete dependency plan requires the normal fresh PREPARE consent.
  Existing artifacts (including unloaded modules) are reused; an installed
  but incomplete provider or a missing trusted candidate requires diagnosis,
  not a blind reinstall. Package installation is followed by exact-kernel
  module-artifact verification and the backend's independent runtime check.
  No unrelated kernel release is selected automatically.
  For an already installed next kernel, inspect its actual release separately
  with `modinfo -k <release> <module>`, its `/boot/config-<release>`,
  and the matching signed provider's `apt-cache policy` before reboot.
  Running-kernel preparation does not establish readiness of that next kernel.
  Restore never implicitly runs APT; if the committed module cannot be loaded,
  reconcile the selected prerequisite and retry the saved Link.
- Signed package-manager mutations can persist after an interrupted
  transaction. No whole-host upgrade, APT trust bypass or repository
  rewriting is permitted. `uninstall` does **not** remove distro
  packages, State, credentials or unrelated units/resources.
- When another process holds `/var/lib/apt/lists/lock`, the canonical
  installer makes at most **12 APT index-refresh attempts**, with up to
  **55 seconds of explicit retry sleeps** (excluding the time spent inside
  individual APT invocations), **only** for positively identified exclusive
  lists-lock diagnostics. `APT::Update::Error-Mode=any` treats partial
  mirror/index-download failures as errors instead of silently accepting
  stale indexes. Unexpected warnings or repository failures stop
  immediately. It neither deletes locks nor terminates other
  APT processes. `DPkg::Lock::Timeout=60` is used for package installation
  but does not replace the special lists-lock retry. If the lock persists,
  wait for the legitimate package manager to finish and rerun the intended
  `install` or `prepare` operation. Repository signing, broken sources,
  unsupported dependency plans, and uncertain package transactions still
  stop immediately. Do **not** run `apt upgrade` simply to clear a lock.

To view missing prerequisites without mutation, use the canonical
installer `requirements` action from a verified release or source
checkout. A qualified already installed host can use the verified
installer's `prepare` action for selected **supported** prerequisites:

~~~sh
bash scripts/install.sh requirements --backends all
bash scripts/install.sh requirements --backends native --kernel-modules l2tp_ip,l2tp_eth
sudo bash /path/to/verified/install.sh prepare --backends wireguard
~~~

Offline `--bundle --prefix /private/test` installs do not mutate
real system packages. On Debian 11, working maintained/signed APT
repositories are required after its LTS expiry; prefer supported
maintained newer releases where feasible. Never disable signature
validation to make an unsupported repository pass.

## When installer, selected PREPARE, or Update fails

A failed check is not permission to repair the host automatically. The
operator output identifies the failed stage and one safe next check;
read-only inspection may be repeated after host conditions change, but
package, binary and service mutations require fresh confirmation.

| Stage / operator reason | Read-only next check | Mutation/retry boundary |
| --- | --- | --- |
| Quick install HTTPS download or installer syntax | Confirm the selected official release, HTTPS/DNS reachability to `raw.githubusercontent.com`, and the downloaded installer's authenticity | No installer started; never run an incomplete or mutable download as root |
| `unsupported_or_unverified_os` | `cat /etc/os-release` and [supported hosts](SUPPORTED-ENVIRONMENTS.md) | Do not forge OS fields or modify distribution identity |
| `apt_source_trust_unverified` | `apt-cache policy iproute2 iptables kmod` and inspect configured distribution sources and archive signatures | Distribution candidate trust was not verified; never bypass signatures or edit sources automatically |
| `requirements_check_timeout` or `requirements_inventory_unverified` | Check local load and APT metadata, then repeat the read-only Create inventory | A failed preview is not PREPARE consent |
| `requirements_inventory_contract_invalid` | Verify the installed STL executable, bundled canonical installer and provenance/version; report the failed read-only inventory without unredacted source details | A malformed, mismatched, duplicated or hash-invalid inventory is not an APT source problem; it never authorizes PREPARE |
| `requirements_inventory_oversized` | Confirm the official STL binary/source integrity; an unexpected inventory or diagnostic stream exceeded its collection limit | Truncated output is not a trusted package plan; PREPARE is not authorized |
| `github_release_api_limited`, `release_lookup_timeout`, or `release_catalogue_invalid` | Check [official releases](https://github.com/ach1992/simple-tun-link/releases) and HTTPS reachability to `api.github.com` | No binary update began; do not substitute an unverified tag |
| `apt_index_unverified` (`APT_INDEX_REFRESH`) | Inspect configured signed repositories and APT index availability; distinguish mirror failure from a positively identified lists lock | Index refresh failed; no package install was started by this attempt, but inspect existing APT state before a new PREPARE |
| `apt_dependency_plan_unverified` (`APT_DEPENDENCY_PLAN`) | Inspect `apt-cache policy` for missing packages and signed candidate indexes | The planned transaction was rejected before package installation; refresh the preview and obtain new PREPARE consent |
| `installed_prerequisite_unusable` | Inspect whether the selected installed tool can start and where its executable resides; repair the existing package/tool explicitly if needed | The package is reported installed but its executable is not usable; no automatic reinstall, upgrade or APT transaction |
| `apt_plan_would_modify_installed_packages` | Inspect the rejected APT simulation, `apt-cache policy` and configured signed sources | An attempted upgrade or removal of installed packages is not an approved prerequisite; no PREPARE and no forced package transaction |
| APT lists lock held by another `apt-get` during an explicitly consented package operation | Inspect legitimate package-manager processes (`ps -ef`) and `dpkg --audit`; let the existing process finish | The canonical installer's bounded index-refresh retry is part of package preparation, **not** the read-only `requirements` preview. Never delete lock files, kill APT or run a whole-host upgrade |
| `apt_transaction_incomplete` (`APT_PACKAGE_INSTALL`) | `dpkg --audit`, then verify selected installed packages with `dpkg-query -W` | Package/service hooks may persist. Inspect and reconcile before beginning another transaction; never blindly retry |
| `STL ownership record is missing or not regular` on `update` | `namei -l /usr/local/lib/simple-tun-link/install-record` and `stat` the `stl`/`stlink` installation paths | An incomplete first install is not an update; never forge ownership metadata or replace existing foreign binaries |
| Installer partial publication or failed identity verification | Check the reported private recovery directory, installed executable identity and ownership record, without changing them | Stop before another update/uninstall; retained rollback evidence is authoritative |

The `[INFO] Installing verified missing packages on ...` line is printed
**before** PREPARE may refresh package indexes, recheck its dependency plan
and confirm vendor ownership. It is not evidence that `apt-get install`
started. A `Reported stage` is assigned from a recognized terminal installer
failure where available; interruption or missing/incomplete diagnostics must
remain `unverified` rather than guess the transaction stage. Regardless of
the diagnostic category, after an attempted PREPARE inspect `dpkg --audit`
and actual package/service state before a new consented attempt.

The selected-package **read-only pre-PREPARE preview** streams the full
canonical installer/APT diagnostics only when both the human menu output
and actual diagnostic destination are terminals. Redirected/scripted output
gets stable reason codes and safe next steps, not arbitrary APT text or
private repository URLs. A malformed canonical inventory (including a
missing, empty or incorrect `apt_install_sha256`) is reported as an
installer contract failure and blocks MASQUE and IPsec guided continuation.
A valid no-dependency plan still supplies the canonical SHA256 of the empty
plan. The read-only `requirements` action runs a dependency simulation,
**not** an APT index refresh; the latter's lists-lock retry messages are
not evidence available from the current preview.
This does not run PREPARE, change APT sources, or grant root consent.

Avoid posting raw APT source configuration, package logs, State files, or
private Setup Links publicly: they can contain credentials or sensitive
host details. Provide redacted reason codes and relevant command exit
statuses instead. A completed installer alone does not prove that live
Links can reach their peers or survive reboot.

Since Stable `v0.1.25`, the guided PREPARE and Update menus forward
authenticated canonical installer and APT stdout/stderr to the local operator
**as it happens**,
including download and dependency-resolution failures. They additionally
show the last **reported** stage (not proof of host effects), the actual
child exit code when available, a typed reason, and a read-only recovery
check. Quick Install likewise preserves real download, Bash and installer
errors instead of silently suppressing diagnostics. The canonical APT index
refresh streams progress continuously, retrying verified lists-lock failures
and once retrying a positively identified transient mirror synchronization
size mismatch. Every retry is a complete authenticated refresh; signature
failures or other repository errors still stop preparation; the read-only APT simulation streams complete diagnostics and retains
only exact install/removal facts in private temporary storage. Guided PREPARE
cross-checks the complete selected plan before and after confirmation; large
plans use the SHA256 of the **exact full package=version list** so OS argv
limits cannot truncate the authorization. No extra packages, upgrades,
removals or foreign repositories are silently approved.
When a PREPARE operation already has a complete verified dependency plan,
STL uses native APT index-to-source metadata where available to refresh
the configured source records that supply the selected packages, rather
than requiring unrelated repositories to be reachable. It snapshots
complete selected files, checks native APT's source-record associations,
and preserves complete one-line or Deb822 records, including options and
multiline keys. Native APT must identify all selected signed indexes in
the temporary scope. Native list locks and unrelated cached indexes are
retained. STL then re-resolves the exact plan, signed index and source
identities using the original configuration. No original source file is
rewritten. Unavailable record metadata or ambiguous record syntax falls
back to the qualified whole-file scope or normal complete authenticated
refresh. A genuine selected-source refresh failure still stops preparation.
Multiple suites, URIs or components within one selected Deb822 record are
retained together. Fresh installation first attempts the normal complete
authenticated refresh. If that returns a positively identified network-only
failure, successfully downloaded metadata may be used to resolve a complete
verified dependency plan, **not** as permission to install. STL must then
successfully refresh all selected authenticated source records/files and
re-resolve the identical plan, index identities and source association
before package installation. Unknown diagnostics, trust errors, unresolved
scope, changed plans or failed selected refreshes still stop installation.
No original source is rewritten. Explicit trust-bypass sources remain rejected.
STL uses an available distribution archive verifier: existing gpgv retains its signature-status checks, while sqv supports hosts such as Debian 13 without gpgv. Both verify against the official distribution keyring; missing co-signers are harmless only when a valid official signature remains, and invalid co-signatures still fail. The selected package source and APT's own authentication remain required. STL never retries a failed signature using another verifier. Only if neither verifier is usable does it report **distro_signature_verifier_missing**; restore the distribution-supported verifier through authenticated APT or verified offline media.
Official GitHub release-list and exact-tag lookups use a cancellable 30-second default deadline. For slow networks, set `STL_RELEASE_LOOKUP_TIMEOUT=2m` in the STL process environment (or `0` to remove the outer deadline while retaining signal cancellation). The trusted HTTPS origin and release identity checks are unchanged.
For slow asset transfers, set the optional `STL_DOWNLOAD_TIMEOUT_SECONDS` to
integer seconds (for example `900`, or `0` without a total transfer deadline)
in the installed STL process or an already downloaded standalone installer /
bootstrap. This applies to selected online companion downloads, verified
HTTPS Update snapshots and canonical release-file transfers. Unset retains
each existing transfer default. Connection limits, outer installer/transaction
deadlines, cancellation, HTTPS/source checks, hashes and byte limits remain
independent. The hardened public first-hop command is unchanged; to use the
override after installation, for example run
`sudo env STL_DOWNLOAD_TIMEOUT_SECONDS=900 stl menu`.
Never infer that a transaction completed just because a status line printed.
Review outputs before sharing them externally, since repository or host details
may be sensitive; protected Link/PSK/Setup-Link material remains absent from
general-purpose machine/status output.

## Read-only diagnosis of setup or persistence failure

If Create or Import reports a failure at `persistence`, an unconfirmed
rollback or an unfamiliar systemd state, **do not infer that the tunnel
traffic, GRE, peer firewall or packet routing is at fault**. Both
workflows depend on the same owned restore-unit transaction.

On the affected, authorized host gather only safe observations:

~~~sh
stl version --json
ps -p 1 -o comm=
systemctl --version | head -n 1
systemctl is-enabled simple-tun-link-restore.service
printf 'is-enabled exit=%s\n' "$?"
systemctl show simple-tun-link-restore.service --no-pager -p LoadState -p UnitFileState -p FragmentPath -p Result
namei -l /usr/local/bin/stl
namei -l /etc/systemd/system/simple-tun-link-restore.service
~~~

Capture the exact return status **and stdout**: on some supported
systemd versions a missing restore unit yields exit 1 with empty
stdout and must be independently confirmed with
`LoadState=not-found` plus empty unit-file/fragment properties.
An incomplete/failed read, foreign unit or unexpected root-owned
path does not become an absent resource. A successful cleanup
return without independent host-state verification may still mean
rollback is **unconfirmed**.

Never manually overwrite, enable, disable or delete an uncertain
systemd unit, rewrite private State, flush network rules, or blindly
repeat a mutating operation. Refer to
[OPERATOR-RECOVERY.md](OPERATOR-RECOVERY.md) and provide
redacted observations only—never private Setup Links or keys.

## Private receiver handoffs and backup

Guided WireGuard/IPsec Create retains the original SENSITIVE
receiver Setup Link separately in
`/var/lib/simple-tun-link/receiver-handoffs/` with private
`0700` directory and `0600` Link-identity-bound file.
Only a fresh real-terminal `SHOW` displays a retained offer;
`DELETE` independently retires just that offer while the Link remains
active. After a successful confirmed Remove, STL also automatically
deletes the exact verified menu-saved offer. If Remove fails or its
post-commit cleanup cannot be verified, the private file is preserved
with specific recovery guidance. Explicit noninteractive creators use
their own operator-specified private `--output` path; STL never deletes
these unrelated operator-owned files automatically.

A consistent operator-owned backup must include private State,
the separate credentials store and retained handoffs where needed.
Do not share these bytes in Issue/PR/CI logs, and do not wildcard
delete leftover protected temporary material.

## Interactive on-demand companion installation (online or local)

For an **already installed, installer-owned** STL Core, choose **Create
tunnel -> WireGuard / WSS + TLS** or **WireGuard / QUIC + TLS** (or the same
type under Import) in a real **`sudo stl menu`** terminal. If the exact
pinned optional companion is absent, STL presents two separate paths:

- **Install online:** after explicit `INSTALL` confirmation, download
  only the selected, fixed-version official wstunnel/Hysteria asset over
  HTTPS, verify its built-in pinned SHA-256 in a protected temporary
  directory, and call the byte-identical canonical embedded installer.
  STL does not need a separate shell command or STL Core reinstall.
- **Install local:** on a device with Internet access, obtain the exact
  architecture-matched upstream asset listed below. Transfer it **unchanged**
  to `/root/stl/EXACT_FILENAME` on the destination, owned by root
  (folder 0700; regular file 0600/0644). Select **Install local** in the
  menu and confirm `INSTALL`. The same canonical installer validates and
  installs the selected companion.

A failed online fetch **does not prove the host is offline**: DNS,
routing, firewall, proxy, provider filtering, GitHub reachability, or the
remote release can be responsible. The menu reports a bounded reason and
offers the precise local fallback; never use an unverified mirror or disable
TLS/checksums. A mismatched hash, foreign executable/record or uncertain
partial install is **not** automatically overwritten. Inspect the
STL-owned identity before another attempt. Seeing a menu or declining
`INSTALL` never downloads or installs a helper. A successful helper
install does not create a Link or enable a carrier: the later Link
`YES` confirmation is independent.

Authorized noninteractive consumers can use the same selected package,
service and companion preparation with the installed STL executable:
see [the versioned external provider contract](CLI.md#versioned-external-provider-contract).
The explicit `--runtime` plan covers the selected IPsec private service
or WSS/QUIC companion, with online/local source selection for companions.
It does not replace Core, create a Link or authorize interruption of an
existing foreign VPN. The existing pinned assets and ownership checks are
shared with the guided workflow.

The offline **one-file initial Core install** below remains separate and
unchanged: `--with-wss` / `--with-quic` explicitly select locally
transferred companion files. If signed distribution APT dependencies are
also missing, STL's selected-backend `PREPARE` handles only verified
configured repositories; fully air-gapped machines may need trusted distro
packages pre-provisioned. Core Update and helper acquisition are different
operations.

## Local installation: choose a published asset

### Quick start: three steps, including optional Carriers

1. **Download on an Internet-connected device.** On the target run
   `uname -m`; for `x86_64` choose `amd64`, for `aarch64` choose `arm64`.
   Download exactly one `stl_vX.Y.Z_linux_ARCH_local-install.sh` from the
   [latest official STL Stable](https://github.com/ach1992/simple-tun-link/releases/latest).
   `vX.Y.Z` means the actual published version. Optionally also download
   the architecture-matched [wstunnel v11.0.0](https://github.com/erebe/wstunnel/releases/tag/v11.0.0)
   archive for **WSS**, or [Hysteria app/v2.13.0](https://github.com/HyNetworks/hysteria/releases/tag/app%2Fv2.13.0)
   executable for **QUIC/Salamander**. Select the matching upstream asset
   listed under [WSS companion](#optional-pinned-wss-companion-available-in-stable-v0110)
   or [QUIC companion](#optional-pinned-quic-companion), where the exact
   AMD64/ARM64 filenames and pinned SHA256s are maintained.
2. **Upload unchanged files** to root-owned `0700` `/root/stl/` on each
   destination. Files must be root-owned `0600`/`0644`; no extraction,
   renaming or executable bit is needed. Keep exactly one matching
   `*_local-install.sh` plus whichever optional helper files you selected.
3. **Copy the one trusted command** under
   [One transferred file and one trusted command](#one-transferred-file-and-one-trusted-command-new-release-format)
   below and execute it via SSH. With `sudo`, it works for an authorized
   non-root admin; root may omit `sudo`. Append `--with-wss`, `--with-quic`,
   or both **after the command's final `stl`** only for helpers you chose.
   No flag means Core only. The installer validates the selected files,
   installs the canonical Core and helpers, and opens the menu when
   interactive. On a noninteractive session use `sudo stl menu`.

Example destination folder for AMD64 with both helpers (all three names
must match the downloaded official assets):

~~~text
/root/stl/
  stl_vX.Y.Z_linux_amd64_local-install.sh
  wstunnel_11.0.0_linux_amd64.tar.gz
  hysteria-linux-amd64
~~~

**No automatic Carrier enablement:** helpers are installed only when
their matching flags are explicitly supplied; creating a Link requires
the separate guided Create/Import confirmation. The folder may contain
only the Core installer, or either/both helpers. The short trusted
first hop rejects nonregular sources, oversized input and unauthenticated
installer bytes before executing any transferred code. The authenticated,
build-bound launcher then checks the original source ownership/modes,
private companion snapshots and pinned hashes of only the selected
helpers before canonical Core or companion installation.

**Offline is not zero-dependency:** the destination needs no GitHub access,
but missing selected distro packages can still require accessible **signed
APT repositories**. No installer silently rewrites APT sources or bypasses
signatures. An air-gapped fresh OS with missing packages needs separate
trusted distro-prerequisite provisioning.

**SFTP without root login:** first upload the selected files to a private
directory under your sudo-capable administrator's home. Create the root
destination once with `sudo install -d -o root -g root -m 0700 /root/stl`,
then copy each chosen file as root using
`sudo install -o root -g root -m 0600 ~/upload/EXACT_FILENAME /root/stl/`
(replace `EXACT_FILENAME` with the actual file name, and repeat for any
optional helpers). Use the unchanged original filenames, then run the
one trusted install command below. Do not loosen `/root` permissions
or enable root SSH just to transfer files.


### Simple HTTPS Mirror copy (without extra signer or manual SHA256)

An operator may copy the official GitHub Release assets byte-for-byte to a
trusted HTTPS web server. For a new installation, download the matching
`stl_vX.Y.Z_linux_ARCH_local-install.sh` from that URL into protected
`/root/stl` and execute it. An already installed STL that supports the
new direct-asset Update mode can use:

```bash
sudo stl update --url https://YOUR_MIRROR/releases/vX.Y.Z/stl_vX.Y.Z_linux_ARCH_local-install.sh
```

The official GitHub Release file URL is also accepted by `--url`, including
GitHub's normal HTTPS download redirect. This mode does **not** require a
publisher Ed25519 key, an extra Mirror bootstrap or a manually typed
SHA256. The user explicitly trusts the HTTPS file origin (and redirects);
internal SHA256 checks verify the archive inside the chosen file but cannot
independently prove that an attacker did not replace the complete launcher.
No GitHub API is needed by a Mirror-only destination. For the exact complete
download/install commands, architecture selection and older-version
`--update` fallback, see [MIRROR.md](MIRROR.md#simple-copy-as-is-mirror-recommended).
The independently SHA-pinned local/Mirror paths below remain optional.

### One transferred file and one trusted command (new release format)

This is the **optional independently SHA256-pinned local-transfer procedure**.
For an operator-trusted HTTPS source that does not require a separately
obtained digest, use the [simple original Release-file workflow](MIRROR.md#simple-copy-as-is-mirror-recommended)
instead. Do not confuse the two trust models: both use the same canonical
installer, but only the advanced procedure independently authenticates the
complete transferred shell file before running it.

**[Stable v0.1.9](https://github.com/ach1992/simple-tun-link/releases/tag/v0.1.9)
was the first release with the self-contained `*_local-install.sh` format.**
Use the [latest published Stable](https://github.com/ach1992/simple-tun-link/releases/latest)
for a new installation. The filename patterns below use `vX.Y.Z` for
the **actual published tag** shown by that release, not a literal or
guessed version. Verify that the exact file exists in the release and
matches the published manifest/checksums before transferring it.
Open the official release on an Internet-connected device and verify its tag,
publisher and exact published asset before privileged use. The matching file
already embeds all required STL core files; no extra STL binary, installer,
manifest or checksum transfer is necessary. Optional Carrier helpers are
*not* included in the core archive. From Stable v0.1.10, WSS is supported
through a separately verified, explicit
`--with-wss` companion selection. Stable v0.1.16 adds managed QUIC through
the separately pinned Hysteria companion selected with `--with-quic`;
Paqet remains unshipped.

| Server CPU | Exactly ONE file to download | Official release source |
| --- | --- | --- |
| `x86_64` | `stl_vX.Y.Z_linux_amd64_local-install.sh` | [Latest Stable assets](https://github.com/ach1992/simple-tun-link/releases/latest) |
| `aarch64` | `stl_vX.Y.Z_linux_arm64_local-install.sh` | [Latest Stable assets](https://github.com/ach1992/simple-tun-link/releases/latest) |

Transfer the selected single file
**without renaming, extracting or making it executable** into `/root/stl/`.
Create `/root/stl/` using your SFTP client as root if necessary. No additional
manifest, checksum file, compiler or separate shell helper is required on the
*target*. Each explicitly selected optional Carrier requires a separate
verified architecture-matched companion: the `wstunnel` archive for WSS
or the Hysteria executable for QUIC. Selecting both requires both files.
The folder/file must be owned by root, not
group/other writable; typical root-SFTP file modes `0600`/`0644` work,
and the directory must be root-owned `0700`.
**Keep exactly one matching `*_local-install.sh`** in `/root/stl/`: move
older installers to a separate private directory before running the glob.
Either or both selected companion files may coexist with that one installer.
With one matching installer present, obtain the **whole-file SHA256** from a
separately verified official published release on your trusted downloading
device. Replace `TRUSTED_SHA256` with its 64 lowercase hexadecimal characters.
A checksum copied from an untrusted mirror is not a publisher trust anchor.

For an authorized **root** terminal, use the literal guarded command:

~~~sh
/usr/bin/env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -c 'set -euo pipefail; umask 077; fail(){ echo "STL_$1" >&2; exit 1; }; f=(/root/stl/*_local-install.sh); [[ ${#f[@]} == 1 && -f ${f[0]} && ! -L ${f[0]} ]] || fail INVALID_FILE; s=$(stat -c%s -- "${f[0]}"); (( s>0 && s<=134250000 )) || fail INVALID_SIZE; d=$(mktemp -d /root/.stl-preflight.XXXXXXXX); trap '\''rm -rf "$d"'\'' EXIT; p="$d/${f[0]##*/}"; head -c 134250001 -- "${f[0]}" >"$p"; [[ $(sha256sum <"$p") == "$1  -" ]] || fail SHA256_MISMATCH; bash "$p" "${@:2}"' stl TRUSTED_SHA256
~~~

From a **non-root** account with genuine sudo permission:

~~~sh
/usr/bin/sudo /usr/bin/env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -c 'set -euo pipefail; umask 077; fail(){ echo "STL_$1" >&2; exit 1; }; f=(/root/stl/*_local-install.sh); [[ ${#f[@]} == 1 && -f ${f[0]} && ! -L ${f[0]} ]] || fail INVALID_FILE; s=$(stat -c%s -- "${f[0]}"); (( s>0 && s<=134250000 )) || fail INVALID_SIZE; d=$(mktemp -d /root/.stl-preflight.XXXXXXXX); trap '\''rm -rf "$d"'\'' EXIT; p="$d/${f[0]##*/}"; head -c 134250001 -- "${f[0]}" >"$p"; [[ $(sha256sum <"$p") == "$1  -" ]] || fail SHA256_MISMATCH; bash "$p" "${@:2}"' stl TRUSTED_SHA256
~~~

Both variants execute identical authenticated snapshot logic. The early
refusals are `STL_INVALID_FILE` (no unique, regular non-symlink installer),
`STL_INVALID_SIZE` (empty or over 134,250,000 bytes), and
`STL_SHA256_MISMATCH` (the private copy differs from the independently
supplied whole-file digest). These reason codes mean **no transferred shell
code executed**; recheck the release asset and trusted SHA before retrying.
The short form still creates and hashes a protected bounded snapshot and
never runs the mutable transferred source directly. Absolute
`/usr/bin/env -i` clears inherited Bash startup hooks (`BASH_ENV`, exported
functions, `SHELLOPTS`/`BASHOPTS`) **before** the first `/bin/bash` starts;
only trusted `PATH` and root `HOME` are passed to nested processes. The
non-root variant uses absolute `/usr/bin/sudo`, so inherited `PATH` cannot
substitute the initial executable. The install command intentionally does
not forward terminal/session variables; run `sudo stl menu` afterward for
normal user-specific terminal settings. The first hop selects one regular,
non-symlink local installer, rejects an empty or oversized source, reads at
most 134,250,001 bytes into a newly created root-only
`/root/.stl-preflight.*` directory (even if the source changes
after its size check),
compares the snapshot's whole-file SHA256 directly with the independently
verified operator digest (no checksum-file parser), and executes **only
that authenticated snapshot**. The transferred source is never executed
before authentication and a subsequent source swap cannot affect execution.

The authenticated, build-bound launcher then validates the exact Stable
filename or the isolated build's `dev-<12-hex>` filename shape, including
control-character rejection. It refuses unsafe original `/root/stl`
ownership, permissions, or symlinks before canonical installation.
For explicitly selected WSS/QUIC companions, it snapshots only those
files in another protected staging directory with a copy limit of the
maximum selected-helper size plus one byte, even if the source grows,
then verifies the
architecture-specific pinned SHA256 of **each private copy before core
installation**, and passes only those authenticated helper copies to the
canonical installer. It never rereads mutable transferred helpers during
installation. Canonical installer, embedded bundle validation, platform,
signed-APT rules, maintenance lock, ownership and rollback remain intact.

The checksum must be independently verified on the trusted downloading
device: a digest copied from an untrusted mirror is not a publisher
authentication source. Root administrators must still trust their shell,
the original publisher and their download/transfer machine.

**Explicit Update:** append `--update` after the final trusted digest.
The one-file launcher's explicit `--update` option first shipped in
**published Stable `v0.1.23`**. The historical `v0.1.22` one-file launcher
does not recognize this option; its published assets remain unchanged.
To upgrade an older installer-owned STL, obtain and independently authenticate
the newer `v0.1.23` (or later) one-file launcher, then run it with its trusted
whole-file SHA256 and explicit `--update`. Do not try to update an older
installation with the `v0.1.22` launcher.
An ordinary Install on an older installer-owned version now refuses replacement
and explains that Update must be selected. A same-artifact install is a no-op.
To install an optional WSS or QUIC helper, additionally append
`--with-wss`, `--with-quic` or both after the digest. The launcher verifies
the selected companion's official pinned SHA256 before core/helper mutation;
unselected helpers are untouched. No companion or other tool is automatically
enabled as a Link.

A non-interactive success prints `[OK]` and `stl version --json`, followed by
`sudo stl menu` guidance. On an interactive terminal, the normal menu opens.
A new host installs; an existing verified same-version installation is a no-op;
a newer Stable replaces an older installer-owned Stable only with explicit
`--update` and the canonical atomic update. Downgrades and channel changes fail closed and require explicit
reviewed manual canonical action. The launcher **does not modify Links,
credentials, State, unrelated services or networking**, and it does not stage
IPsec or Paqet; a WSS helper is staged only if explicitly selected with
`--with-wss` and independently verified. Only genuinely missing selected
native and WireGuard distro packages may trigger the host's configured signed
APT path; fully installed
prerequisites require no APT/network operation.

**If it fails:** “wrong file” means download the other architecture; “SHA256
mismatch” means re-download and verify the official publisher/release; an
untrusted folder/file means re-transfer as root to `/root/stl/`; a foreign or
incomplete install requires inspecting the canonical install record/recovery
without overwriting it. If APT cannot fetch **signed** selected packages,
inspect the reported missing package/plan and manually configure an accessible
properly signed distro mirror, then rerun the same command. STL never changes
APT sources or permits `trusted=yes`/signature bypass. See
[signed APT recovery](#signed-regional-apt-recovery-when-required-prerequisites-are-missing).

**Trust boundary:** identify the real publisher (`ach1992/simple-tun-link`),
exact tag/commit and the official release asset *on the downloading device*
using a trusted channel/source review. A release-wide `SHA256SUMS` may also be
checked there but, when delivered by the same publisher, is **not** an
independent digital signature. The generated single-file launcher internally
checks its embedded archive's build-bound SHA256, manifest, exact architecture,
binary identity and safe private extraction. It cannot cryptographically
authenticate a completely replaced malicious launcher whose publisher was
never independently verified; do not execute an unauthenticated mirror.

### Older v0.1.8 release: manual archive transfer

The [immutable v0.1.8 release](https://github.com/ach1992/simple-tun-link/releases/tag/v0.1.8)
contains architecture-specific `*_local-install.tar.gz` archives, **not** the
self-contained `*_local-install.sh` entrypoint. If you deliberately maintain
this legacy tag, verify its published assets and use the
[verified archive unpack procedure](#verified-archive-unpack-procedure)
below with its actual version-specific filenames and checksum.
For new installs use the current release's simpler verified `.sh` format.

### Legacy manual inventory: v0.1.7 (no local archive)

The [immutable v0.1.7 release](https://github.com/ach1992/simple-tun-link/releases/tag/v0.1.7)
shipped neither self-contained `*_local-install.sh` nor
`*_local-install.tar.gz`. Deliberately maintaining that version requires
its exact-tag binary, license, manifest, checksums and matching canonical
[installer source from that tag](https://github.com/ach1992/simple-tun-link/blob/v0.1.7/scripts/install.sh),
with independently verified publisher identity before any privileged execution.
Do not invent nonexistent release assets; prefer a separately verified newer
Stable for new installations.

### Exact optional component checklist

| Enable only if needed | External GitHub downloads | Local/system requirements |
| --- | --- | --- |
| GRE/IPIP Native, FOU/GUE | **None** besides STL core | Locally inspect kernel capability, `iproute2`, `iptables`, `kmod`; install genuinely missing distro packages via signed APT |
| Native kernel WireGuard | **None** besides STL core | Kernel capability and distro `wireguard-tools` (`wg`) if selected |
| Native IPsec/XFRM | **None** besides STL core | Only selected signed distro `charon-systemd`, `strongswan-swanctl`, `libstrongswan-standard-plugins`, under separate exact-plan PREPARE and foreign-service protection; direct `--backends all` is not consent |
| WireGuard over WSS (optional since **v0.1.10**) | No WSS binary is included in the STL core file; obtain the exact official `wstunnel v11.0.0` architecture archive separately with the pinned SHA-256 specified below | Pass explicit `--with-wss` to the canonical one-file installer; kernel WireGuard, mTLS identity, scoped nft ingress guard and host ownership preflight are required |
| Paqet/PCK (research only, **not shipped**) | **None** | Not an STL prerequisite; do not compile or stage it by default |

For a published release that contains an architecture-specific
`stl_vX.Y.Z_linux_amd64_local-install.tar.gz` **or**
`stl_vX.Y.Z_linux_arm64_local-install.tar.gz`, use the archive format
documented for **that exact release**. The new AGPL package format
(prepared for `v0.1.35`) contains **seven regular members**: the matching
single-architecture `stl_<version>_linux_<arch>` binary, `install.sh`,
`LICENSE`, `THIRD-PARTY-NOTICES.txt`, `BUILD-MANIFEST.txt`,
`LOCAL-INSTALL.txt`, and internal `SHA256SUMS`. The internal
`SHA256SUMS` authenticates **the other six members**, including the
third-party notices. The *separate* official release-wide `SHA256SUMS`
identifies the complete downloadable archive. Historical MIT release
archives through `v0.1.34` used the earlier **six-member** format without
`THIRD-PARTY-NOTICES.txt`; use their immutable release-specific installer
and checksums, not the new AGPL archive contract.
Verify its exact tag/source and digest against an independently
trusted publisher reference on the Internet-connected device, then transfer
the selected archive into a **root-owned, 0700** `/root/stl-transfer` on the
destination. Do not create `/root/stl` ahead of time: extraction requires a
fresh destination. The following procedure is only for a verified,
actually published archive:

#### Verified archive unpack procedure

~~~sh
# On the destination as root (sudo -i), after transferring the selected archive:
set -euo pipefail
umask 077
cd /root/stl-transfer   # root-owned 0700 transfer directory
archive=stl_vX.Y.Z_linux_amd64_local-install.tar.gz  # use arm64 on aarch64
trusted_sha256=PASTE_INDEPENDENTLY_VERIFIED_64_HEX_SHA256
# First isolate the transferred bytes: an open writer of the original cannot
# modify the private snapshot used for authentication or script execution.
verified_dir=$(mktemp -d /root/stl-verified.XXXXXXXX)
[[ -n "$verified_dir" && "$verified_dir" == /root/stl-verified.* &&
   -d "$verified_dir" && ! -L "$verified_dir" ]] ||
  { printf 'Private verified archive staging failed\n' >&2; exit 1; }
install -m 0600 -- "$archive" "$verified_dir/$archive"
cd -- "$verified_dir"
printf '%s  %s\n' "$trusted_sha256" "$archive" | sha256sum --check -
# Materialize the complete authenticated script privately before execution.
tar -xOzf "$archive" install.sh > ./verified-installer.sh
chmod 0600 ./verified-installer.sh
bash -n ./verified-installer.sh
bash ./verified-installer.sh unpack \
  --archive "$PWD/$archive" --destination /root/stl --sha256 "$trusted_sha256"
cd /root/stl
sha256sum --check SHA256SUMS
bash -n install.sh
bash ./install.sh install --bundle /root/stl --backends native,wireguard
stl version --json
~~~

**Do not execute a script extracted from an archive before independently
confirming its exact publisher identity and SHA256**. The administrator
first makes a new root-owned, mode-`0700` verified directory and a mode-`0600`
copy: never hash a writable transfer and later execute different bytes.
The canonical `unpack` operation also rejects group/world-writable source
archives and untrusted writable ancestors, then authenticates **its own
private immutable-for-operation copy** and uses exactly that copy for every
member inspection and extraction. For the new AGPL format, it validates
seven exact regular members (six payloads and an internal checksum file),
size bounds, owners, a fresh destination, internal checksums and
executable identity. It performs **no** APT or binary installation.
For an already installer-owned host, run the existing `update --bundle /root/stl`
instead of silently replacing a different version via `install`.

The archive is an additional release artifact, not a second installation
engine, bundled Carrier set or permission to change host networking.
**No such archive is published at `v0.1.7`.**

### Signed regional APT recovery when required prerequisites are missing

If all selected distro prerequisites are installed, no `apt update`, `apt
install`, distro download or unrelated restart is needed. Otherwise the
canonical installer uses only the host's existing configured, signed
Debian/Ubuntu sources and rejects unauthenticated or upgrade/removal plans.
A failed `APT_INDEX_REFRESH`, `APT_DEPENDENCY_PLAN`, or
`APT_PACKAGE_INSTALL` identifies the missing selected packages and stage.

1. Read `cat /etc/os-release`, `apt-cache policy <missing-package>` and
   inspect `/etc/apt/sources.list` and `/etc/apt/sources.list.d/` without
   changing them. Inspect `dpkg --audit` and running APT tasks first if an
   install may have started; do not blindly retry a partially failed dpkg
   transaction or delete lock files.
2. If connectivity to the existing mirror is the cause, **the operator**
   chooses an accessible Debian/Ubuntu official-archive mirror (an Iranian
   or regional mirror is fine), appropriate to the host distro/codename,
   architecture and enabled security channels. Back up the actual sources
   and edit them manually; preserve distro keyrings and the signed
   `InRelease` / Release verification and official repository identity.
3. Confirm signed metadata/package candidate integrity using the host APT
   tools, then rerun the same verified local STL operation. Never enable
   `trusted=yes`, `AllowUnauthenticated`, disabled signature/expiry checks,
   arbitrary signing keys, or an unattended whole-host upgrade to force
   success. Changing a mirror does **not** independently establish trust.

These are operator-owned system configuration changes, **not** an STL installer
action. Debian 11's expired ordinary security support remains a separate
availability/security limitation; a mirror cannot recreate unsupported
signed packages. See [supported systems](SUPPORTED-ENVIRONMENTS.md) and
existing IPsec recovery and consent procedures below.

## Install from an official released tag

**Source trust:** a tag name, successful `bash -n`, HTTPS or
a checksum from the same downloaded release is not an independent
signature of the publisher. Before root execution, confirm the
official tag's immutable publication, source commit and
`BUILD-MANIFEST.txt`, inspect the exact-tag installer and
cross-check the published artifact `SHA256SUMS`.
Unverified or mutable releases require manual review and are not
eligible for automatic privileged menu update.

Read the [canonical installer source](../scripts/install.sh) and the
official release contract before running any privileged installer.
**Do not use a raw, caller-selected historical tag as root shell source**:
HTTPS and `bash -n` alone cannot authenticate a published immutable release.
Use the permanent, current-immutable Stable bootstrap below, optionally
passing a verified exact historical Stable tag as **data**. To audit the
installer manually, obtain the current immutable Stable's canonical source
and cross-check its publisher/tag identity before any root execution.

### Verified Stable bootstrap commands (Latest or exact Stable tag)

The version-free `releases/latest/download/stl-bootstrap.sh` URL selects
the newest published **Stable**, excluding RC and draft releases. GitHub
serves a tag-bound immutable bootstrap asset generated from the reviewed
quick installer source. A newly published Stable bootstrap built from current
source pins **both** its exact release tag and the whole-file SHA256 of the reviewed canonical
`install.sh`. The complete downloaded canonical file must match that
build-bound digest **before** syntax checking or any sudo/root execution.
A substituted canonical script fails closed even if it is valid Bash.
It never executes mutable `main` as root. The canonical SHA256 pin first
shipped in reviewed Stable `v0.1.23`; historical `v0.1.22` assets remain
unchanged and lack this protection. Before installing, verify source,
SHA256SUMS and release identity. The **version-free official URL and
Install/Update contract** stay stable, although the literal first-hop
command was hardened to start with a clean `env -i` environment:

~~~sh
/usr/bin/env -i HOME=/ PATH=/usr/sbin:/usr/bin:/sbin:/bin TERM="${TERM-}" ${NO_COLOR+NO_COLOR=1} STL_NO_CLEAR="$([ "${STL_NO_CLEAR:-}" = 1 ] && printf 1)" /bin/bash -c 'set -eo pipefail; umask 077; f=$(/usr/bin/mktemp); trap '\''/bin/rm -f -- "$f"'\'' EXIT; /usr/bin/curl -q -fLSs --proto "=https" --proto-redir "=https" --connect-timeout 10 --max-time 45 https://github.com/ach1992/simple-tun-link/releases/latest/download/stl-bootstrap.sh | /usr/bin/head -c 131073 > "$f"; [ -s "$f" ] && [ "$(/usr/bin/wc -c < "$f")" -le 131072 ] && /bin/bash -n "$f" && /bin/bash "$f" "$@"' stl
~~~

To install a specific published Stable, append its tag to that same
command (for example the final suffix stl v0.1.9 instead of stl). The one-line
entry point stays unchanged across releases. With no suffix, the immutable
Latest Stable asset supplies its exact pinned default version.

~~~sh
/usr/bin/env -i HOME=/ PATH=/usr/sbin:/usr/bin:/sbin:/bin TERM="${TERM-}" ${NO_COLOR+NO_COLOR=1} STL_NO_CLEAR="$([ "${STL_NO_CLEAR:-}" = 1 ] && printf 1)" /bin/bash -c 'set -eo pipefail; umask 077; f=$(/usr/bin/mktemp); trap '\''/bin/rm -f -- "$f"'\'' EXIT; /usr/bin/curl -q -fLSs --proto "=https" --proto-redir "=https" --connect-timeout 10 --max-time 45 https://github.com/ach1992/simple-tun-link/releases/latest/download/stl-bootstrap.sh | /usr/bin/head -c 131073 > "$f"; [ -s "$f" ] && [ "$(/usr/bin/wc -c < "$f")" -le 131072 ] && /bin/bash -n "$f" && /bin/bash "$f" "$@"' stl v0.1.9
~~~

The literal official commands start via `/usr/bin/env -i` and an absolute
`/bin/bash`: inherited `BASH_ENV`, exported shell functions, unsafe `PATH`
and `curlrc` cannot alter the first-hop authentication. Explicit `TERM="${TERM-}"`
preserves a known or missing terminal type without inventing `xterm`.
`${NO_COLOR+NO_COLOR=1}` forwards an explicitly present color opt-out,
including empty values. The published first hop carries only the normalized
`STL_NO_CLEAR=1` selection (other values become empty). On a real interactive
TTY with unknown `TERM`, the menu clears/redraws without colored styling;
`NO_COLOR` independently disables styling, not screen redraw. Explicit
`TERM=dumb`, `STL_NO_CLEAR=1`, and redirected output suppress ANSI controls.
After success, non-root `sudo` restores these menu-only preferences via explicit
arguments; the privileged canonical installer still runs with a separate
restricted environment. No shell startup code, extra
PATH entries or other caller environment are admitted into the privileged
installer. On a noninteractive or `TERM=dumb` terminal, ANSI screen control
is not attempted. For deliberately
configured HTTPS proxy or private CA access, insert only
`HTTPS_PROXY=...`, `NO_PROXY=...`, and/or
`CURL_CA_BUNDLE=/absolute/trusted/ca.pem` after `PATH=...` and before
`/bin/bash`. These explicit values are also forwarded by the reviewed
bootstrap to its privileged phase; other caller environment is not copied.
Avoid inline proxy secrets (they may appear in shell history/process lists);
configure authenticated proxy access through administrator-controlled
mechanisms instead. APT connectivity is configured separately using the
existing signed distribution sources; never pass untrusted flags or use
`sudo -E`.

The first hop is first **fully downloaded into an owned temporary file**. Only after
curl returns success within 45 seconds, the script is nonempty and no
larger than 128 KiB (including chunked responses), the actual transfer size is checked without Bash command-substitution byte loss, and syntax validation passes
can the bootstrap execute. Do not replace this with bare `curl | bash`:
a failed transfer can otherwise be hidden or its partial script executed. An
optional historical Stable suffix is checked against the official exact-tag
GitHub release API before privilege elevation; it requires Python 3 and a
published, complete, `immutable:true` non-prerelease release. Missing,
mismatched, truncated, redirected, unavailable or mutable metadata fails
closed. **The executable canonical installer is always downloaded from the
bootstrap's own immutable Latest Stable tag** (and, on a newly
published pinned Stable, must match its embedded canonical SHA256), never from
the separately selected older tag. That older version remains data
(`--version`) for the canonical installer, which independently validates release SHA256SUMS, binary
metadata and installed ownership/rollback rules. The bootstrap reattaches a
real /dev/tty for menu input after a successful Install or Update. This PTY
handoff first shipped in `v0.1.23`, but that release could report
`exec: stl: not found` **after a successful installation**, because its
clean `PATH` omits `/usr/local/bin`. Stable `v0.1.24` fixes both root and
sudo automatic menu handoffs using absolute executable paths, without
weakening the clean-environment boundary. On a previously installed
`v0.1.23`, verify with `/usr/local/bin/stl version --json` and open
`/usr/bin/sudo /usr/local/bin/stl menu` (or `/usr/local/bin/stl menu` as
root). Without an interactive TTY, start the menu with the displayed absolute
command. In `v0.1.23` and later, the bootstrap also binds the **bytes
executed by Root** to the pinned canonical digest:
after sudo authentication, privileged Bash copies at most 1 MiB + 1 byte to
a root-owned `0700` private directory, checks the copied file's complete
SHA256 and size, executes only that authenticated copy, and cleans up.
Another process with the calling operator's UID cannot replace the
verified executable during sudo's password prompt. Digest mismatch or
unsafe snapshot fails before installing packages or changing STL. The
older published `v0.1.22` lacks this remediation; `v0.1.23` includes it.

Default prerequisites are native and WireGuard. To update an existing
installer-owned STL, **do not run install again**: use this equally fixed
update command:

~~~sh
/usr/bin/env -i HOME=/ PATH=/usr/sbin:/usr/bin:/sbin:/bin TERM="${TERM-}" ${NO_COLOR+NO_COLOR=1} STL_NO_CLEAR="$([ "${STL_NO_CLEAR:-}" = 1 ] && printf 1)" /bin/bash -c 'set -eo pipefail; umask 077; f=$(/usr/bin/mktemp); trap '\''/bin/rm -f -- "$f"'\'' EXIT; /usr/bin/curl -q -fLSs --proto "=https" --proto-redir "=https" --connect-timeout 10 --max-time 45 https://github.com/ach1992/simple-tun-link/releases/latest/download/stl-bootstrap.sh | /usr/bin/head -c 131073 > "$f"; [ -s "$f" ] && [ "$(/usr/bin/wc -c < "$f")" -le 131072 ] && /bin/bash -n "$f" && /bin/bash "$f" "$@"' stl update
~~~

The entire bootstrap download must succeed before it can execute; the private temporary file is removed even on error. This selects the unchanged canonical installer update transaction,
including identity-verified existing ownership and rollback journals.
The three published examples (latest install, exact Stable, latest update) use the default native,wireguard prerequisites.
An advanced operator who separately obtains and verifies the immutable
bootstrap asset may invoke it as `bash ./stl-bootstrap.sh native update`
for a narrower backend selection. **Append only a validated exact Stable tag where documented**; use STL Update
for installed-version switching and do not append unrecognized arguments. The installer refuses foreign or
inconsistent installed state rather than silently replacing it.
Confirm rollback-compatible
State and backups before starting.

These Stable commands contain no changing version string or variable.
The selected release still carries its exact-version manifest. No RC is
selected by `releases/latest`. On a supported, positively qualified clean
host, **interactive** IPsec PREPARE may install signed distribution packages
and provision only the verified STL-exclusive service; it will not adopt
foreign VPN resources. The bootstrap itself does not provision IPsec. The read-only
`sudo stl doctor ipsec --json` report now includes the independent
`provisioning_readiness` check on a real host when the fallback
prerequisite report is needed. A positively identified stale running
`charon-systemd` executable instead reports
`ipsec_native_executable_stale` and conditional manual restart/recheck
guidance, not a new service preparation plan. Installed but
**inactive and disabled** vendor StrongSwan is not by itself a
request to stop a service; incomplete systemd ownership, an
occupied socket/port, foreign daemon or private publication can
still block the separate STL-exclusive runtime. The IPsec
menu shows the specific failed preflight reason and safe next step.
A failed `RECHECK` does not repair anything; prefer investigating
the reported blocker over repeating `PREPARE`.
Offline bootstrap failure/PTY tests: bash scripts/test-quick-install.sh.
For a self-hosted HTTPS mirror that operates with **zero GitHub access on
the destination host**, see [MIRROR.md](MIRROR.md).

The canonical installer selects native GRE/IPIP prerequisites by default. `--backends all` requests every dependency
family, but it does **not** authorize unsafe IPsec package/service
preparation: absent qualifying strongSwan prerequisites may stop the
direct installer with a guided alternative. For qualified
interactive IPsec preparation use the reviewed PREPARE path,
with a separate actual Create confirmation. `curl` is required
for the one-command wrapper before host package preparation.

To preview without changing anything:
```sh
bash scripts/install.sh requirements --backends all
```

The published short Stable command starts Bash via `/usr/bin/env -i` with
`set -eo pipefail`. It downloads the **bootstrap** over HTTPS into an owned
temporary file from `mktemp` with `umask 077`: `curl` is piped through
`head -c 131073`, bounding the received file to 128 KiB plus one byte.
It requires successful pipeline completion, checks that the file is nonempty
and no larger than 131072 bytes, and validates it with `bash -n` **before
execution**. An `EXIT` trap deletes the temporary file; no in-memory
first-hop execution or sentinel is involved. Failed transport, oversized,
empty or syntax-invalid downloads fail before the bootstrap executes.
The version-bound bootstrap separately downloads the canonical installer
into a bounded private temporary file, verifies its build-pinned whole-file
SHA256 before any sudo/root execution, and after elevation reauthenticates
a new root-private snapshot before executing the installer.
An optional older exact-version suffix
first passes official immutable-release metadata verification and is used
only as an installer argument. The canonical installer then fetches
`SHA256SUMS`, `BUILD-MANIFEST.txt`, `LICENSE`, and the one
architecture-specific `stl_vX.Y.Z_linux_<arch>` executable from the **fixed
project GitHub release URL** over HTTPS. It checks the relevant SHA-256 entries,
declared license/commit/version metadata, and the executable's `version --json` identity
**before** publication. The default GitHub path accepts no caller-provided
download URL. A separately generated, version-specific self-hosted mirror
bootstrap uses the same installer with a strict HTTPS release directory
and a trusted pinned `SHA256SUMS` digest; see [MIRROR.md](MIRROR.md).

For `--bundle` system-wide installs, use a private administrator-controlled
bundle source; bundle-local checksums do not authenticate a hostile source.

SHA-256 checksums protect against accidental damage/mismatched bytes, **not**
against a compromised release account or replacement of checksums and binaries
together. Trust the GitHub project/tag and review the script; pinned tags and
HTTPS do not make the checksum file an independent signature.

For an auditable two-step alternative, download the script from the exact tag
into a private location, inspect it, then run:

~~~sh
sudo bash ./install.sh install --version vX.Y.Z
stl version --json
stlink version --json
~~~

## Update

### First upgrade from MIT releases to AGPL

**MIT → AGPL transition:** The `v0.1.34` (and older) embedded canonical
Installer checks `license=MIT`. Thus the **old installed binary's
official-catalogue/Menu embedded-installer update path** must not be
assumed to accept an incoming `AGPL-3.0-only` manifest. Use a complete
**new** architecture-matched `*_local-install.sh` with explicit
`--update`, or the guarded new-release bootstrap. A `v0.1.34`
`stl update --url HTTPS_RELEASE_FILE_URL` is also a valid one-file
delivery path: it downloads and invokes the **new release's embedded
installer**, not the old MIT-only one. This requires an approved HTTPS
source; it is not an independently signed update. Preserve State/rollback
preconditions and never alter manifests or prior published releases.

### Explicit Update from an installed STL (local or HTTPS mirror)

Installed STL versions with `stl update` support the existing
independently pinned local file and HTTPS bootstrap paths. **Newer STL
versions that include `stl update --url`** also support a copied official
`*_local-install.sh` directly from any explicitly trusted HTTPS Mirror,
without an external SHA256 or publisher-key enrollment. This calls the
**same canonical Update/rollback engine**. The basic pinned CLI first shipped
in `v0.1.23`; older installed binaries lack the new direct-file URL option.
On those binaries, download the newer original one-file installer and use
its explicit `--update` mode; see [MIRROR.md](MIRROR.md#simple-copy-as-is-mirror-recommended).

**Local file:** On a trusted Internet-connected device confirm the official
publisher, exact immutable Stable tag, architecture and full-file SHA256.
Transfer the original, unchanged `stl_vX.Y.Z_linux_ARCH_local-install.sh` into
root-owned, mode-`0700` `/root/stl/`, with the file mode `0600` or `0644`.
Then, replacing both placeholders with the *real* official version/CPU and
an independently verified lowercase 64-character digest, run:

~~~bash
sudo stl update --local /root/stl/stl_vX.Y.Z_linux_ARCH_local-install.sh --sha256 TRUSTED_FILE_SHA256
~~~

**Interactive pinned-source menu:** In installed `v0.1.23` through
`v0.1.25`, choose **Update → Verified local file** or **Update → Trusted
HTTPS mirror**. In newer builds that support `update --url`, choose
**Update → Verified local file** or **Update → Pinned HTTPS bootstrap**
for the same pinned modes. **Update → HTTPS release file** is instead the
operator-trusted, no-manual-SHA256 method described above.
The pinned choices ask for the exact local path or HTTPS `install.sh` URL
and the independently obtained 64-character lowercase SHA256, review both,
then requires a fresh `UPDATE` confirmation before invoking the **same**
`stl update` first-hop verification and canonical installer. The source
chooser does not contact GitHub for these two methods; the official
release-picker option is separate. The menu retains no remembered
mirror/digest and never switches Update authority implicitly. This is
available from official Stable `v0.1.23`; installed `v0.1.22` has neither
this menu nor the short `stl update` CLI. Use the documented older
canonical installer Update procedure on those hosts, not a CLI command
they do not support.

**Optional independently pinned HTTPS bootstrap:** On the trusted
preparation device, use the `BOOTSTRAP_SHA256` reported by `scripts/prepare-mirror.sh` *before uploading*
the static mirror. On the destination, with an exact HTTPS URL (no redirects),
run:

~~~bash
sudo stl update --mirror https://stl.example.com/install.sh --sha256 TRUSTED_BOOTSTRAP_SHA256

# On a release that includes Signed Mirror, after one-time independent
# publisher-key enrollment; no per-release digest needs to be typed:
sudo stl update --signed-mirror https://stl.example.com/install.sh
~~~

Neither example can be run with a literal placeholder. The command refuses a
missing, wrong-architecture, symlinked, hardlinked, writable, oversized,
truncated or incorrectly pinned local file, or an untrusted/redirecting/
malformed/oversized HTTPS response **before executing the downloaded script**.
It places only bounded, independently hashed bytes in root-private staging;
then a clean-environment child uses the authenticated, build-bound launcher or
pinned mirror bootstrap. The HTTPS Mirror's downstream canonical installer
(1 MiB), release metadata (64 KiB each) and requested binary (128 MiB)
are also capped **during reception**, including when Content-Length is
absent. Excess bytes cannot fill temporary storage before SHA256 rejection.
The **same canonical installer** checks the release,
owned installation, exact version/State compatibility, signed distro APT,
and recovery journal before any update. This entrypoint does not download
optional helpers by default, persist a mirror authority, use GitHub API, or
bypass installed-version/rollback rules. A failed canonical transaction may
have partially applied packages: inspect `dpkg --audit`, STL ownership and
retained recovery before attempting another update. After completion verify
`sudo stl version --json` and the status of your existing Links.

For builds that include the new direct-file URL mode, the Update menu
offers **Official GitHub releases**, **Verified local file**, **HTTPS
release file**, **Pinned HTTPS bootstrap** and **Publisher-signed HTTPS
bootstrap**. Only the first choice queries `api.github.com`. The
ordinary HTTPS release-file mode assumes the selected operator-trusted
origin and independently validates the **internal** archive, manifest,
filesystem ownership and canonical install transaction; it does not prompt
for an external digest. The pinned and signed advanced modes remain
unchanged. A failed attempt exits the old in-memory menu so it cannot
operate against a replaced executable. The original selector first shipped
in Stable `v0.1.23`; the new direct-file option is not present in that
published version.

The official release-picker option reads official release metadata.
**Only an installed executable
that already contains the newer Stable-patch menu gate** can automatically
delegate a forward same-major/minor Stable patch update. A later Stable patch is eligible only when the **installed** executable
contains this newer menu gate *and* the target release passes immutable-tag,
lineage and fresh-consent checks. Publication of a newer version alone never
retroactively adds an update capability to an older executable.

**Legacy migration (one time):** already-published `v0.1.4` and `v0.1.6`
executables contain the original **RC-only** menu gate. They cannot
automatically update Stable → Stable themselves, even if the target release
is immutable or has this fix. On such hosts, first perform one independently
verified update using the canonical manual installer instructions below.
After installing the first release that includes this newer menu, eligible
subsequent Stable patch releases can be selected directly in Update.

All menu-driven updates and compatible requested downgrades require
positively verified `immutable:true` official releases, installed-root/TTY
checks, exact selected release identity and fresh action-specific consent
(`UPDATE` or `DOWNGRADE`). Forward same-line RC transitions remain supported.
A same-line Stable **downgrade** is only eligible when the installed Engine
itself implements the current guarded compatibility command and confirms
zero saved Links, no pending journals/receipts, no owned restore unit and an
explicitly known historical State reader. The only supported downlevel
conversion is a strictly empty v4-to-v3 snapshot; never strip a live Link or
unknown State fields. The original JSON must have exactly one `schema_version`
and one genuinely empty `links` array; duplicate keys (including JSON-escaped
duplicates), case aliases, null arrays, unknown fields and any retained
journal/receipt are rejected without replacing the State. Major/minor jumps,
RC-to-Stable, mutable or unverified
releases and unsafe downlevel State remain blocked, not silently installed.

**Bridge from an already-installed v0.1.12 (and older Stable):** the published
v0.1.12 binary lacks the new `maintenance stage-downgrade` command. It
cannot perform a direct v0.1.12-to-v0.1.9 downgrade, even when the newer
installer source is separately downloaded. Official **v0.1.13** contains the
reviewed guarded release-selection workflow: first invoke the unchanged
permanent Latest Stable **update** command above to upgrade the installed
Engine. Then open `sudo stl menu`, select the exact older immutable Stable
and confirm `DOWNGRADE` only after STL validates zero Links, State schema,
pending journal, restore-unit and resource compatibility. This is an explicit
two-step managed transition, not a claim that v0.1.12 already provides the
action. Never skip State/Link checks or replace a binary manually to simulate
this migration.
The menu delegates to the same canonical installer and rollback machinery;
it does not implement a second installation engine. No menu selection is an implicit
privileged mutable-tag download or a waiver of State backups.

For manual operations, verify the intended source commit and published
tag against the release manifest, verify the selected artifact against
`SHA256SUMS`, and **inspect the downloaded installer before any privileged
execution**. Never pipe a mutable-tag download directly into a root shell.
After independent verification, use
`sudo bash ./install.sh update --version vX.Y.Z`. The installer refuses
a foreign or locally modified
`stl`, an unrecognized/missing `stlink`, or malformed installation metadata.
A failed **initial install** that stopped before binary publication has no
`install-record`; calling `update` on that incomplete installation must
fail closed. Inspect both canonical executable and alias paths plus retained
recovery material. Use the official `install` action only after proving no
existing installer-owned, foreign or uncertain installation remains; never
fabricate the ownership record to make `update` pass.

- Each installer is serialized with `flock`.
- A verified executable is staged on the **same filesystem** as canonical
  `stl`; `mv -T` publishes it by atomic rename, never truncating in place.
- The old executable is retained in a private transaction directory until
  the new binary, alias, and ownership record have been checked and synced.
  Ordinary post-rename failures attempt identity-guarded restoration of the
  previous binary/record. Uncertain recovery **fails with an explicit path**
  to retained private material, never reports success.
- Update does not restart systemd, change the kernel, or reapply Links.
  Runtime/backend/state compatibility must be reviewed before each release.

### Existing managed WSS Dial helper after updating to v0.1.12

The v0.1.12 WSS Dial reconnect wakeup is attached to **newly created**
verified STL-owned transient helper units, not to the installed STL binary
itself. A successful v0.1.11 → v0.1.12 core update **does not refresh
already loaded** WSS units; even a plain `systemctl restart` of an old
loaded unit keeps its old properties. The WSS Listen role does not need a
wakeup, and an existing working Link does not need to be recreated or
re-paired. Do not stop a service merely to make its version match.

For an **explicitly authorized maintenance window** on a Dial host, record
the exact Link ID, confirm `stl version --json` and its installer record,
then inspect `stl link status LINK_ID --json` and verify that the actual
helper unit is the expected STL-owned WSS Dial unit, with no foreign systemd
lifecycle hooks. Preserve consistent private State/credential backups and
original SSH/default routes. Only after the exact managed unit is verified:
stop **that unit alone**, confirm systemd has completely collected it
(`LoadState=not-found`), and use the canonical
`sudo stl link restore --all` to reconcile persisted Links. **Restore --all
is mutating and applies to every persisted Link**: first verify all saved
Links are in scope and maintenance is approved; never use it to blindly
refresh one Link on a multi-Link host. When no safe maintenance window or
full-restore scope exists, leave the old helper running and defer activation.

After an authorized refresh, recheck the original Link ID and verified
WireGuard interface/guard, the Dial unit's `ExecStartPost` and
`ExecStartPostEx` readback, real two-way private traffic, SSH and routes.
The systemd extended property must describe only the reviewed bounded
`ignore-failure` ICMP wakeup. If stop/restore/update fails or any original
resource identity is uncertain, preserve credentials and State; use the
[identity-checked rollback guidance](OPERATOR-RECOVERY.md#managed-wss-dialer-restart-reliability-stable-v0112)
instead of deleting the Link/unit or rerunning arbitrary host commands.

The actual IRPT-101 ↔ DE-Hamed-Test field trials of the **reviewed source**
measured 15.5s consecutive loss on the old v0.1.11 loaded Dial unit versus
0.5s in each of two v0.1.12-source candidate trials. Exact public v0.1.12
asset installation and physical version-specific reboot are **separate**
checks; see [Issue #93](https://github.com/ach1992/simple-tun-link/issues/93).

### Persisted State v3: upgrade and safe rollback boundary

The private `/var/lib/simple-tun-link/state.json` format is versioned **separately**
from CLI request/response and Quick Link/pairing formats. State schema **v3**
adds endpoint-local managed MTU. A genuinely valid State v1/v2 document remains
readable by a v3-capable STL executable and its old Links stay **unmanaged**:
reading alone never changes State or host MTU. The first *successful State
mutation* subsequently persists v3. A legacy State document that already
contains an `mtu` field is rejected, not silently granted permission to
change a kernel interface.

**Before updating a host with committed Links**, quiesce concurrent STL
mutations, verify the intended released executable and its source manifest,
and retain a consistent, access-restricted, recoverable backup of the current
State **and any separately protected credentials** through the host's approved
backup mechanism. Never paste State, pairing URLs, keys or secrets into an
issue, terminal transcript or troubleshooting report. Keep an inventory of the
existing Link IDs and the owned restore-unit status without dumping secrets.
A successful installer update by itself neither validates a newly running
Link nor proves persistence after reboot; those are separate Engine/release
acceptance steps.

**State v4 is a separate, non-downgrade-safe boundary.** The
Stable v0.1.10+ WSS-capable runtime writes schema v4 even on hosts
with only Native Links once State is updated. A pre-v4 STL binary must not parse, restore or mutate
that snapshot; failure to read State does **not** prove no Links are configured.
Safe rollback requires an independently verified, unchanged, consistent and
credential-matched pre-v4 backup, and proof that no later operation committed
a newer recovery/ownership identity. Otherwise use a v4-capable forward fix.
Restoring only an old binary while retaining schema v4 is NOT a valid rollback.
Never manually rewrite schema_version or strip pre-effect journals, original
WSS fingerprints, receipts or resource claims.

### State v5: managed QUIC and rollback

Stable **v0.1.16** writes **State v5** on successful State mutation,
including when only existing Native or WSS Links are present. Valid v1–v4
State is readable without mutation, preserving historical MTU, journal and
ownership rules. Older schemas cannot inject managed QUIC generation or
retirement authority. Historical source-only QUIC attempts remain reserved;
a new binary does not promote their receipts into managed Links.

A pre-v5 executable cannot safely manage a snapshot after v5 publication.
Keep a consistent restricted backup of State, credentials and original
receiver handoffs before update. Prefer a v5-compatible forward fix after
an uncertain update; never strip fields, edit the schema number or discard
a journal to make an older binary accept it. This v5 boundary is additional
to the earlier v3 and v4 compatibility requirements.

### State v6: explicit QUIC obfuscation and rollback

**Historical State v6** introduced selected QUIC obfuscation mode and
optional Salamander material fingerprint. State v7 added MASQUE lifecycle
and retirement receipts. Existing Plain configuration/material bytes remain
valid; old State cannot graft new mode or fingerprint fields.
See [current State compatibility](#current-state-compatibility-and-rollback)
for the current writer and migration boundary.

Preserve a consistent private backup of State, credentials and original
receiver handoffs before upgrade. A pre-v6 executable, including official
**v0.1.17** (State v5), must not manage a retained v6 snapshot. Prefer a
v6-compatible forward fix after an uncertain operation. Do not strip fields,
change schema numbers or regenerate a missing obfuscation secret to make
old material appear compatible.

The canonical confirmed downgrade path has one additional verified
**historical** empty conversion: **v6 → v5 for target v0.1.17**, only
when the original snapshot contains exactly `schema_version` and an
empty `links` array, with no duplicate or aliased fields. State **v7 or newer cannot be directly downleveled through this v6-to-v5 path**.
Any saved Link, operation journal, removal/abandonment receipt (including
a retired receipt), extra field or ambiguous evidence refuses conversion.
This does not provide active-Link or credential rollback, and does not
infer contracts for other unverified release tags.

### Current State compatibility and rollback

Stable **v0.1.38** introduced State v11. Stable **v0.1.41**
wrote **State v12**. The current writer publishes **State v15** on successful
State mutation and reads valid historical State v1–v14. State v15 reserves interrupted Spoof setup identities. State v14 retains
original sender handoff digests in pending/committed pairing receipts.
Legacy records do not gain invented issuance evidence. State v13 adds
durable local host recovery reservations for GRE, IPIP, L2TPv3, native
WireGuard and Spoof. State v12 records committed provider identity/revision and
optional native WireGuard routed cryptokey policy. State v8 added local pause intent, v9 local TX
Queue policy, v10 staged replacement journals, and v11 separates original
MASQUE material MTU from endpoint-local helper startup MTU and binds tuning
edits to exact prior intent. Legacy State cannot grant authority through
fields introduced in newer schemas. Reading or installing alone does not
rewrite State; older saved Links retain their applicable legacy intent and
protected material.

**Do not treat installer binary rollback as State rollback.** Once v0.1.38
or a later v11 writer has written State v11, a pre-v11 reader (including
v0.1.37) cannot manage it. Likewise, a v11 executable cannot manage State
v12 after publication; a v12 executable cannot manage State v13 after publication; a v13 executable cannot manage State v14 after publication. A v14 executable cannot manage State v15. Back up matching State, credentials and original handoffs before upgrading. A long-running older helper must not be assumed to
be compatible with newer State. In particular, Spoof's authenticated peer
binding and startup queue policy access saved State; qualify the installed
helper generation and scoped recovery/restart before declaring a mixed
runtime upgrade accepted. Do not bypass the existing executable-identity
maintenance gate or restart unrelated Links. For a planned Spoof upgrade,
inspect `stl link status <link-id> --json` after the canonical installation.
A verified owned active unit with `spoof_state.helper_executable_generation`
equal to `stale` may still carry an established session, but must not be
assumed able to complete new enrollment. Coordinate the selected Link's
brief interruption before restarting its exact verified systemd unit
(`simple-tun-link-spoof-<link-id>.service`) using the installed executable.
Verify current executable generation, original committed intent and local
runtime/queue/MTU, then separately verify peer connectivity and application
traffic. Unknown ownership or generation requires investigation, not an
unconditional restart. Do not interpret a local helper refresh as WAN
qualification. No automatic fleet-wide restart is implied.
On a failed new-version rollout, prefer a verified
**schema-compatible roll-forward** after reconciling installer transaction journals,
installed executable identity, protected State and systemd/Link ownership. An
older binary may be restored only if an operator has independently established
that the preserved State format and runtime/backend dependencies still match
that binary and no State mutation/uncertain publication has crossed the
compatibility boundary. Never fake a downgrade by editing `schema_version`,
stripping MTU policy fields, discarding state/credentials, or manually deleting
owned network/systemd resources. Escalate unresolved or ambiguous state rather
than reporting a successful rollback.

**Restore-unit compatibility:** The canonical Restore unit no longer
has an aggregate systemd startup ceiling. An existing exact canonical
35-minute unit is migrated through successful Engine persistence Ensure
(for example, during an operator-planned Restore or Repair); installing
only a new executable does not rewrite an existing unit. Until migration,
the previous unit's startup deadline still applies at boot. No service
restart is performed by unit migration. An older executable may reject
the new exact unit or State beyond its former size ceiling. Verify the
State and unit together when assessing rollback compatibility; do not
manually edit an owned unit to bypass ownership admission.

A fatal interruption (power loss, `SIGKILL`) between rename and record sync
may require manual reconciliation. The installer synchronizes prepared binaries and rollback sources before
publication, syncs canonical identities and directories after rename, and
retains a durable `COMMITTED` transaction journal for safe subsequent retirement.
At the next invocation, it removes a committed journal only if the current
binary, alias and ownership record still prove the recorded operation. A
non-committed journal always requires explicit manual reconciliation.

The `COMMITTED` v1 journal contains **exactly three newline-terminated
fields**, in this order: `status=committed`, `operation=install|update|uninstall`,
and `sha256=<64 lowercase hexadecimal characters>`. The Installer and the
Engine maintenance gate both reject incomplete, malformed or identity-
inconsistent journals; the marker filename alone is not commit proof.
For install/update, the recorded hash must match both the current canonical
executable and its valid installer ownership record, with the exact
`stlink -> stl` alias. For uninstall, all three installed identities must
be absent. After securing a separate durable recovery copy, uninstall
**unlinks** the canonical executable rather than moving its live inode into
the recovery directory; a running stale process therefore retains the
`stl (deleted)` identity and must be denied before any Engine mutation.

If the installer retains a
`/usr/local/bin/.stl-install.*` recovery directory, **do not delete or blindly
restore it**: inspect the installed binary hash, installation record, unit and
Links, then choose an explicit recovery/roll-forward. Check executable identity
again before retrying. Unreconciled `.stl-install.*` recovery directories block all
further installer transactions; inspect and reconcile the binary, record and
retained evidence before explicitly retiring any recovery material.
Never blindly delete a journal, or reuse the recorded old binary without
checking state schema and Engine compatibility.

## Uninstall: never tear down live Links implicitly

The interactive `sudo stl menu` Uninstall task now performs the canonical
verified binary removal after a fresh `UNINSTALL` confirmation on the installed
root terminal. The embedded installer holds the exclusive maintenance lock,
checks Link/State/restore ownership, and never silently removes active Links,
private credentials or foreign host resources. A genuinely STL-generated
lock-only footprint with no committed State is retired by STL itself.
When saved Links remain, the menu guides each confirmed
`Remove this tunnel` operation, **without listing opaque IDs or display
names**. A successful verified Remove also retires the matching original
STL-saved receiver Setup Link for WireGuard/IPsec/WSS/QUIC/MASQUE; no
separate KEEP/DELETE decision is needed. Independent `--output` files
remain operator-owned, and only an exact menu-origin-attested original
is deleted automatically. Historical unmarked originals are preserved
for explicit inspection. If credential cleanup is incomplete, reconcile
the exact original private file without repeating Remove.
With no saved Links, a zero count is **not** proof of safe uninstall; the
installer still performs the canonical Go preflight under exclusive
maintenance locking.

First quiesce concurrent Link operators and inspect the saved Links:

~~~sh
sudo stl link list --json
~~~

For each existing Link ID, explicitly inspect it, then remove it through
`stl link remove <link-id> --confirm <link-id>`; the canonical Engine owns
resource and persistence cleanup. Verify no Links remain. A failed removal,
ambiguous state or unverified restore-unit identity requires
safe Link/Engine reconciliation **before** uninstall. If the only obstacle
is a positively verified STL-owned restore unit with zero saved Links and
no pending operations, the new menu presents an **explicit
`UNINSTALL` confirmation** and passes that consent to the canonical
installer. Under its exclusive maintenance lock, the installed Engine
rechecks State and guarded systemd ownership, disables/retires only the
identified orphan unit, rechecks absence and then permits core binary
uninstall. A public STL marker alone is never ownership evidence: the exact
canonical restore-unit template (all directives and the installed executable
`/usr/local/bin/stl`), trusted file/parent path, pinned inode and systemd
enablement must match. In addition, a bounded read-only inspection of the
**manager-loaded effective unit** must confirm the exact canonical
`FragmentPath`, an empty `DropInPaths`, `NeedDaemonReload=no`,
`LoadState=loaded`, and the canonical effective `ExecStart` before any
owned disable or removal. The installed Engine rechecks this evidence after
external systemctl inspections and before deleting the main unit; a missing
unit must independently show an absent effective identity without leftover
drop-ins. Some systemd releases report a manager-wide `NeedDaemonReload=yes`
even for unrelated, genuinely absent units. STL distinguishes that flag from
a selected-unit identity conflict: for a missing unit it independently checks
the installed file inventory and the manager's actual unit search paths for
the selected fragment, applicable drop-ins, aliases and installed dependencies.
Read-only inspection never reloads the manager. First publication retains
the existing daemon-reload and fresh loaded-unit verification before enablement.
Unknown, altered, stale loaded, or foreign effective configurations must not
be adopted, disabled or deleted by STL. Foreign drop-ins are never purged
by STL. These checks also cover **failed-operation compensation**: after
partial enable/disable, the manager-loaded unit is re-attested before any
compensating systemctl operation; after guarded source-inode restoration, a
read-only manager check must precede daemon-reload and a fresh full canonical
check must precede any re-enable. If a foreign drop-in appears during
recovery, STL refuses to enable/disable that effective service, preserves
foreign configuration, and reports explicitly incomplete recovery. A proven
STL-owned source file may still be restored without granting authority to
re-enable the service. These checks are deliberately fail-closed; preserve
any uncertain host resources and reconcile them explicitly.
Interrupted/uncertain systemctl or foreign units remain blocked.
For a loaded QUIC or MASQUE transient helper, a pending
`NeedDaemonReload=yes` alone cannot establish whether the selected
definition is stale or only an unrelated unit changed. Even identical
current fragment bytes are not proof of the manager's loaded definition.
STL retains its existing refusal for a loaded definition in this
ambiguous case and distinguishes the freshness diagnostic from observed
identity conflicts. For managed QUIC only, independently established
not-found/inactive vacancy, an empty effective unit identity, complete
trusted disk inventory and dependency checks can establish absence even
when the manager has unrelated pending changes. This permits observation
and already-absent cleanup/retirement, not a new service launch. Empty
trusted drop-in directories (including non-configuration documentation
files) do not themselves configure the unit; actual .conf entries,
foreign references, untrusted directories and unknown identity remain
conflicts. If systemd reports pending changes and the loaded definition
is unverified, review the pending unit changes on this host. If appropriate,
the administrator may run `sudo systemctl daemon-reload` manually (this
reloads the entire manager, not just the selected Unit). Verify the selected
Link and reconcile any pending STL operation before retrying if safe.
STL does not automatically reload the entire manager as a diagnostic or
recovery shortcut.

Managed QUIC's existing cold-boot provenance requires the initial PID
namespace and an unshadowed, kernel-issued boot identifier. A container
restart or virtualized boot ID cannot replace that witness. A full VM with
its own Linux kernel can meet this requirement; a nested container cannot
be qualified for that lifecycle merely by making its systemd sandbox
properties match. Other supported backends retain their separate capability
checks. Do not change the host's type-wide security settings simply to
make one STL helper start.
Do **not** delete interfaces, route/firewall rules, or the restore unit
manually as a shortcut.

After Link State is proven empty, open `sudo stl menu`, choose
**Uninstall**, and type **UNINSTALL** after the verified preview.
An owned orphan restore unit can be retired through this same confirmed
workflow in the successor release; no separate installer download or manual
lock-directory cleanup is needed. Advanced offline/legacy fallback:

~~~sh
sudo bash ./install.sh uninstall
~~~

Uninstall calls `stl maintenance pre-uninstall --json` under the exclusive
maintenance lock. That Go command distinguishes a never-used host from a
missing state snapshot in an existing root and uses the canonical systemd
installed/enabled checks. The original private `state.json` bytes are
also inspected before *any* Uninstall or owned-orphan retirement decision.
Unknown, duplicate, JSON-escaped duplicate, or case-aliased State fields that
could conceal saved Links, pending operations or receipts are rejected even
when the ordinary State loader would decode zero Links. The inspector checks
the same file's identity and bytes again after the Engine preflight.
Missing, malformed, symlinked or otherwise ambiguous State fails closed;
the installed binary/record and committed State remain untouched.
After a Link is removed, its **fully retired, individually validated** WSS,
WireGuard or IPsec credential receipts are historical non-secret identity
reservations, not active Links. The official **Stable v0.1.14** inspector
admits these fully retired receipts for **core-only Uninstall** while
preserving their original State bytes, but rejects any unfinished retirement,
pending journal, missing WSS original-termination proof, or duplicate/
case-aliased nested receipt field (including Unicode SimpleFold aliases).
**Availability:** previously published Stable `v0.1.13` does *not* have
this fix. Use the trusted Latest Stable **update** to install v0.1.14 or
newer before attempting receipt-aware menu Uninstall.
Remove each live Link through the canonical Link lifecycle first.
A preflight refusal with `credential_retirement_pending` means to finish the
specific receipt-bound STL credential-retirement workflow, **not** delete the
State folder. This exception is never a State-erasure grant: a requested
**Downgrade still requires a canonical truly empty State**, with zero
historical receipts (even retired), because older readers cannot safely
inherit those reservations.
Uninstall removes only the hash-verified installer-owned canonical executable,
its exact `stlink -> stl` symlink, and the installer ownership record. It keeps
the installer lock and does **not** delete committed `/var/lib/simple-tun-link`
State, retained protected credentials, optional companion binaries, other
systemd units, network resources, arbitrary `stl` files, or host packages.
Only exactly verified uncommitted lock-only State residue may be retired
and only an explicitly confirmed, separately verified orphan restore unit
may be disabled and deleted. Uninstall is **not** a universal data purge.
This deliberate separation prevents an installer from inventing a second
Link-removal lifecycle. Empty historic state may be archived or retired later
through a distinct explicit audited operation, not silent uninstall.

If any state read or ownership check is inconclusive, uninstall fails closed.
The installer holds an **exclusive maintenance flock** across the read-only
canonical Go pre-uninstall check and entire uninstall transaction. Ordinary
Engine mutations hold shared locks and stale queued binaries are rejected after
update/uninstall. Multiple unrelated Links still mutate concurrently.

## Offline/disposable validation

~~~sh
bash scripts/test-install.sh  # includes the offline requirements matrix
~~~

The nonprivileged test uses disposable prefixes and locally generated fake
release bundles. It covers checksum refusal, foreign ownership, install,
update/idempotence, post-swap failure recovery, modified-binary refusal,
Link-presence refusal, uninstall and uninstall failure recovery. It neither
accesses production releases nor performs privileged networking/systemd
operations. To test an actual build bundle without publication:

~~~sh
bash scripts/install.sh install --bundle /path/to/build-bundle --prefix /path/to/private/test-prefix
~~~

The test prefix must already contain `bin` and `lib` directories. An offline
snapshot bundle is not a supported public release. Do not claim these fake
bundle tests prove arm64 execution, real distro support, service restart,
firewall safety, or kernel traffic. Actual backend/platform release evidence belongs to the
reproducible operations runbooks and GitHub release/check records.
Publication remains a separately authorized action.

## Optional pinned WSS companion (available in Stable v0.1.10+)

Core STL remains the official single-file local installer. WSS is **optional**.
For official Stable v0.1.10 or later, obtain the
official upstream **wstunnel v11.0.0** Linux archive for the target CPU:
- x86_64: wstunnel_11.0.0_linux_amd64.tar.gz, archive SHA-256
  9708a99717b5a951453c2ff7c14c25d3418d02ca7fcb96fdb382a8f2083bab5e.
- aarch64: wstunnel_11.0.0_linux_arm64.tar.gz, archive SHA-256
  b86abf73e340ed0c3ff9a77a5458aa27213784920ec65513132b36def45edc94.

Upstream source: https://github.com/erebe/wstunnel/releases/tag/v11.0.0.
Do not rename or extract this file. Put it **beside** the official single-file
STL local installer and run the **same single-file installer** with the
explicit --with-wss option. Mere archive presence is not consent to install
an optional Carrier. When selected, the installer detects that exact filename, snapshots the archive into
installer-controlled private staging, validates SHA-256 of the entire archive
and the extracted executable plus exact version, then stages the helper at
/usr/local/libexec/stl/wstunnel with an ownership record. No helper unpack step or alternate helper installer is required of
the operator. On an existing STL installation, the selected interactive menu
can also download this same fixed asset online with fresh consent. Ordinary STL users, including those leaving an unselected
companion beside the installer, get unchanged core behavior. A bad archive, wrong CPU or foreign target binary fails closed.

**Run the verified trusted preflight one-liner shown in the local-install
section**, but **append `--with-wss` after its final `stl` argument**.
After copying the verified `wstunnel` archive beside the selected STL
file, take **the complete original preflight command above** (root or
`sudo`) and append exactly ` --with-wss` after the last `stl`.
Its closing fragment will therefore read
`bash "$d/${f[0]##*/}" "$@"' stl --with-wss`.
That fragment is an illustration of the end of the command, **not** a
standalone command or a replacement for the complete trusted preflight.
The wrapper snapshots the optional archive into **the same private
directory** as the STL installer, because the official one-file installer
resolves that companion relative to the executable file it was given.
The canonical installer re-verifies its pinned hash before admitting it.
Do **not** bypass the root-owned preflight for either file merely to
shorten the command.
Use the real file for the host's CPU and a published Stable version with WSS
support (v0.1.10 or newer). Missing or mismatched selected archives are rejected
before the core installer is started. An existing verified WSS installation
does not need a new sidecar merely to upgrade its core STL executable.

For an **already installer-owned** STL installation, the equivalent standalone
administrator recovery action is available when the interactive menu cannot
be used (the menu is the preferred on-demand setup path):
~~~sh
sudo bash scripts/install.sh companion-wss --archive /absolute/path/wstunnel_11.0.0_linux_amd64.tar.gz --prefix /usr/local
~~~
Run that action only using the verified canonical installer from the exact
release being operated or a separately authorized test candidate. Never
copy binaries into `/usr/local/libexec/stl` or forge the installer record manually; the read-only Engine admission checks the
whole trusted executable path, digest and ownership before each activation.

WSS uses real kernel WireGuard plus TLS. Private mTLS is the default;
Stable v0.1.29+ also supports an explicit PublicTLS handshake with
per-Link bearer/path authorization on WebSocket Upgrade, not anonymous
private forwarding. The selected TCP endpoint must be reachable across
the two servers; kernel WireGuard UDP must **not** be exposed publicly and
is restricted by STL's scoped nftables guard. Conflicts
with other host firewalls/interfaces/services cause refusal, not takeover.
A completed local installation does NOT prove WSS connectivity, authenticated
TLS/Upgrade admission or a WireGuard handshake. See the exact pairing examples in
[CLI.md](CLI.md), evidence gates in Issue #142 and the scope in
[SECURITY.md](SECURITY.md). Do not treat a development-only source build
or a locally selected helper as a published Stable artifact; verify the installed exact release and
authenticated private connectivity before production use.


## Optional pinned QUIC companion

Starting with **Stable v0.1.16**, managed QUIC uses one separate official
**Hysteria app/v2.13.0** executable. Select the exact STL release and
architecture-matched companion described below. Core installation alone
never creates a QUIC Link or starts a helper.

| CPU | Exact upstream asset | SHA-256 of the executable |
| --- | --- | --- |
| x86_64 | `hysteria-linux-amd64` | `907ba8c9693edb104b20582681fb7dc15639d5b64a9cbb616a7b539190a86691` |
| aarch64 | `hysteria-linux-arm64` | `a68a61a84452ca250ce0368202521965ca9cc9d801a404f1dc9008ac6cf677a7` |

Obtain the asset from the exact official
[Hysteria release](https://github.com/HyNetworks/hysteria/releases/tag/app%2Fv2.13.0).
Keep its filename unchanged; this is an executable asset, not an archive.
Place it beside the one architecture-matched STL local installer in the
protected `/root/stl` directory. Use the **complete trusted root/sudo
preflight command** in the local-install section and append ` --with-quic`
after its final `stl` argument. Its last fragment is therefore
`bash "$d/${f[0]##*/}" "$@"' stl --with-quic`; that fragment is not a standalone
command. Select both optional companions only by supplying both flags.

The preflight snapshots each explicitly selected companion beside the
installer in the same private directory. The one-file launcher checks the
architecture, filename, size and exact pinned digest before core
installation. The canonical installer then verifies its private immutable
snapshot, exact version and installer-owned destination under the maintenance
lock, installing the helper at `/usr/local/libexec/stl/hysteria` with an
ownership record. A foreign executable is never overwritten. An already
identical verified companion is a no-op. Unselected files are not installed,
and this operation never creates a Link, changes nft rules or starts a unit.

The QUIC prerequisite selection includes native networking tools,
`wireguard-tools` and `nftables`; only missing packages from configured
signed APT sources are requested. Missing manager/kernel capabilities still
make this optional carrier unavailable. No package or service preparation
is hidden inside normal status, diagnostics or runtime construction.

For an existing verified installer-owned core, the canonical administrator
recovery action is:

```sh
sudo bash scripts/install.sh companion-quic --binary /absolute/path/hysteria-linux-amd64 --prefix /usr/local
```

Use the canonical script from the exact verified release/candidate. Do not
manually copy a binary into the runtime directory or fabricate its ownership
record. An isolated `--prefix` is for installer acceptance; production
managed Links always use the fixed canonical executable path.

After installation, verify `stl version --json`, create/import the private
pair, check local status, then test bilateral private ICMP, TCP and UDP.
Successful installation or local helper readiness does not prove the remote
TLS identity, a WG handshake, peer traffic, host reboot restoration or WAN
reachability. See [CLI.md](CLI.md#managed-wireguard-over-quictls)
and [SUPPORTED-ENVIRONMENTS.md](SUPPORTED-ENVIRONMENTS.md).
