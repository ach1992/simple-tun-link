# Supported Environments

This document owns STL's **supported platform and capability contract**.
It is not a list of historical release-candidate test milestones.
Runtime preflight is authoritative for actual backend capability on a host.

## Initial platform policy

- Linux only.
- Installer package-manager integration: Linux hosts identifying as Debian or
  Ubuntu and supplying functioning, authenticated APT/dpkg tooling. No numeric
  OS-release floor is imposed: signed repository availability, requested
  package availability and per-backend runtime preflight determine whether an
  installation is possible. Other distributions and unverified derivatives
  are not silently treated as compatible with Debian/Ubuntu package names.
  Old/EOL releases may no longer have working signed default repositories or
  security maintenance; acceptance is not a promise of vendor support and STL
  never rewrites repositories, disables signature verification or ignores APT
  expiry. Prefer a maintained distribution, or operator-managed supported
  extended-security archives where applicable.
- Selected prerequisite planning: native GRE/IPIP/L2TPv3 installs/verifies
  iproute2, iptables and kmod (module introspection and explicit on-demand
  module loading). Optional WireGuard selects wireguard-tools; WSS and QUIC
  also select nftables for the scoped ingress guard; optional
  IPsec selects charon-systemd, strongswan-swanctl and
  libstrongswan-standard-plugins (OpenSSL/GCM) explicitly to avoid
  surprising an existing strongSwan daemon. Only missing packages are requested from the distro's configured,
  signed APT sources. IPsec package/service preparation is separately
  gated by observed host ownership and explicit operator approval;
  direct installer invocations must not bypass that gate.
- Initial tested kernel baseline: **5.4 or newer**; Linux tunnel features
  on other kernels are assessed per backend rather than accepted or rejected
  solely by a parsed kernel version.
- Initial tested iproute2 baseline: **5.1 or newer**; actual commands and
  kernel readback are required instead of trusting a version number.
- Initial release architectures: **linux/amd64** and **linux/arm64**.
- systemd is the initial persistence/service target, but STL must not require or replace systemd-networkd, NetworkManager, Netplan, or another primary host network manager.
- On systemd hosts, persistence file operations require a protected root-owned unit-directory chain and Linux filesystem support for atomic no-replace creation and renameat2 guarded exchange/retirement; unsupported filesystem primitives fail explicitly rather than using an unsafe overwrite fallback.

The tested kernel baseline is newer than the first XFRM-interface kernel.
strongSwan documents XFRM interfaces from Linux 4.19/iproute2 5.1 and an
inbound-policy limitation before Linux 5.1. These are feature-specific
compatibility facts, not a blanket installer prohibition on other versions.
Release acceptance still exercises explicitly recorded maintained hosts.

## Capability-based backends

A supported host may still lack one optional backend. Preflight must detect the actual capability and report that backend as unavailable without making unrelated backends unusable.

### GRE / IPIP

Require the selected kernel/iproute2 support for the requested mode. Native, FOU, and GUE support are detected independently. Missing FOU/GUE support does not disable Native GRE/IPIP.

### L2TPv3 Direct-IP

Requires Linux L2TPv3 **IP encapsulation** and Ethernet pseudowire support
(`ip l2tp`, `l2tp_ip`, `l2tp_eth` and their kernel dependencies);
the distro/kernel/version floor alone does not prove this optional
capability. Runtime and guided readiness checks are read-only until the
operator explicitly approves selected kernel-module preparation. A
successful local interface and peer ping on a given test host do not
guarantee that a provider transports **IP protocol 115** in the wild.
Unlike IPsec and WireGuard, this method has no authentication/encryption.

Ubuntu minimal kernels can omit configured L2TPv3 modules. The selected
package inventory can resolve a matching signed running-kernel provider
before module loading; see [installation and runtime ownership](INSTALL.md#installation-and-runtime-ownership).
A package or module artifact alone does not prove local kernel operation.
A different installed kernel must be assessed separately before boot.

### WireGuard

Requires the WireGuard kernel/module capability and the userspace `wg` tooling used by the implementation. Absence disables only the WireGuard backend.

### IPsec/XFRM

The native-exclusive IPsec backend is **conditionally registered**
only when current STL-origin protected configuration and service-unit files
and inode receipts, the already loaded exact systemd unit and effective
settings, exclusive strongSwan process/netns/cgroup/executable/configuration
and logging, protected VICI peer credentials, UDP 500/4500 and collision-free
XFRM identity are all independently attested. A foreign/unverifiable
same-namespace service, process, port or XFRM/VICI owner disables **only
IPsec**, never GRE/IPIP/WireGuard. No package installation or service start
occurs in ordinary runtime assembly. A SENSITIVE IPsec Quick Link may be staged/activated only under
its separately verified prerequisite and runtime admission contracts.

### Managed WireGuard over QUIC/TLS

Available starting with **Stable v0.1.16**, this optional carrier requires
real kernel WireGuard, `wg`, iproute2, nftables, usable loopback UDP, IPv4 underlay and
private Link routes, and the exact official Hysteria **app/v2.13.0** binary
for linux/amd64 or linux/arm64. The companion is separately selected and
pinned by digest; its mere presence never enables a Link. Source compilation
or a process reporting the expected version does not establish executable
trust. See [companion installation](INSTALL.md#optional-pinned-quic-companion).

Managed helpers require systemd **249 or newer** with the exact effective
unit, process, sandbox and dependency observations accepted by preflight.
The 249/250 incoming `Upholds` check uses a complete trusted manager dump;
newer managers must provide the required effective properties. Missing or
ambiguous evidence makes QUIC unavailable. The general Debian 11 baseline
does not promise QUIC on its older stock service manager. Trusted host-kernel
birth evidence also requires the initial PID namespace and unshadowed
kernel boot identity; a container UUID is not host-reboot evidence.

The selected QUIC UDP port must be reachable on the listener. The local
WireGuard UDP port is intentionally protected against physical ingress by
a Link-scoped nft DROP guard. Existing foreign firewall hooks, occupied
ports or unverifiable objects cause refusal. Independent managed WSS/QUIC
Links may coexist only after their full saved and live guard identities
are verified. No proxy mode or direct-WireGuard fallback is enabled.

Starting in Stable **v0.1.30**, the local-route readiness check uses the
pinned Hysteria v2.13.0 helper's experimentally observed minimum UDP
handshake capacity rather than the generic QUIC RFC minimum.

Creation uses an explicit conservative inner MTU of **1280**. This is not
measured peer PMTU. The pinned helper's message framing limits managed
inner datagrams to a conservative aligned **4032 bytes**; native WireGuard's
fixed overhead is not a QUIC MTU calculation. A verified local IPv4 route
must support at least **1308 bytes for Plain** or **1316 bytes for Salamander**
for the pinned Hysteria v2.13.0 handshake (including its observed larger
packets, not only the RFC 9000 minimum). These are local readiness bounds
that do not depend on remote reachability; they are not measured peer PMTU
or proof of a successful handshake. Actual end-to-end QUIC connectivity
still requires a peer traffic test.

## Validation and deployment boundaries

Supported OS/kernel/architecture **baselines are not a blanket promise**
that every optional tunnel backend works on every host. Verify the
actual kernel features, service manager, module availability, package
state, port/interface ownership and endpoint network conditions at
deployment time.

Runtime and released-artifact acceptance must distinguish:

- Source and unit tests from **actual native kernel traffic**.
- Container tests (which use their runner's host kernel) from
  independently booted distro guests and host reboot tests.
- Whole-guest committed-Link reboot/reapply evidence from **physical
  two-server WAN, NAT, provider-firewall and systemd 249** acceptance.
- A valid source/build/checksum from a downloaded published release
  installed and exercised on the target platform.

Reproducible tests, their explicit environments and their limitations
belong to [Cross-backend E2E](operations/CROSS-BACKEND-REAL-E2E.md),
[IPsec real E2E](operations/IPSEC-REAL-E2E.md),
[RELEASE-ARTIFACTS.md](RELEASE-ARTIFACTS.md) and their exact GitHub
CI/release records. The separate Owner field gate is tracked by
[Issue #93](https://github.com/ach1992/simple-tun-link/issues/93);
absence of field evidence must not be advertised as verified WAN
compatibility.

For a release, test at least one maintained Ubuntu LTS and current
Debian stable where practicable, execute native amd64/arm64
artifacts with appropriate available facilities, and record exact
distro/kernel/iproute2/backend and installed-build identity **with
that release's verification evidence**, not in this durable baseline.
Other Linux distributions/derivatives remain best-effort until a
specific supported capability policy and acceptance are added.
Unsupported capability is a visible unsupported/unknown result, never
a silent passed test or a reason to disable an unrelated backend.

### MASQUE CONNECT-IP (HTTP/2/TLS since v0.1.28; optional H3 since v0.1.37)

The released backend requires Linux TUN, iproute2, systemd transient-unit ownership,
a trusted local IP source (IPv4 or IPv6), private IPv4 `/32` routing, and
TCP/TLS connectivity to an operator-selected HTTPS listener. It is native Go
(no pinned Hysteria/wstunnel helper, no WireGuard/strongSwan). Validated
local resource ownership is not proof that TCP/443 or another configured port
is reachable across a particular WAN; test the real two-host path.
Local readiness is not evidence of peer reachability or path MTU.
The optional H3 transport uses the same local prerequisites,
explicit UDP connectivity and TLS 1.3 instead of TCP. System-trust server
certificates require operator-managed local certificate references and a
matching trusted name; H2 remains the default. Isolated native H3 tests
do not establish supported WAN throughput or full installed-host lifecycle.
See [MASQUE Carrier](MASQUE-CARRIER.md) for exact feature boundaries.
Release- and environment-specific traffic, active-Link full OS reboot,
and remaining WAN/NAT/platform coverage are tracked in
[product readiness #142](https://github.com/ach1992/simple-tun-link/issues/142)
and [physical field acceptance #93](https://github.com/ach1992/simple-tun-link/issues/93).
The original Iranian QUIC recovery case is documented in
[closed Issue #253](https://github.com/ach1992/simple-tun-link/issues/253).
No performance benchmark is a release prerequisite.
