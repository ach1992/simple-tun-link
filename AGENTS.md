# Agent Instructions

This repository is the authoritative implementation home for simple-tun-link.

Before coding:
1. Read the applicable sections of docs/PROJECT-SPEC.md and
   docs/ARCHITECTURE.md (use headings/search; read the full relevant contract
   for broad or architectural changes). Do not repeatedly load unrelated
   carrier runbooks, historical test reports or already established facts.
2. Read the current owning GitHub Issue and applicable ADRs. Follow linked
   evidence only for material decisions, gaps or acceptance.
3. Inspect current code/tests before changing behavior.

Hard boundaries:
- GRE Native is the v0.1 default.
- Current core backends include native GRE/IPIP, L2TPv3 Direct-IP,
  WireGuard, exclusive IPsec/XFRM, and authenticated MASQUE CONNECT-IP.
  Optional WSS/TLS and QUIC/TLS Carriers reuse managed kernel WireGuard,
  not a second Link Engine.
- GRE/IPIP support Native/FOU/GUE.
- Go is the control plane; native backends keep packet data out of Go.
- For future Carriers, reuse the existing Engine and native L3 backends;
  no planned GOST or mandatory new userspace L3 engine. The approved
  direction is **lean Provider/Carrier composition**: keep one Link/Engine
  lifecycle, no speculative plugin ABI and no runtime Carrier without
  proven framing, physical/local/private endpoints, security, MTU and
  resource-ownership compatibility. Internal planning/rendering does not
  grant permission to start a helper or advertise a public Carrier.
  See [Issue #142](https://github.com/ach1992/simple-tun-link/issues/142)
  for current Owner gates.
- **Spoof Direct TUN exception:** [Issue #262](https://github.com/ach1992/simple-tun-link/issues/262)
  is the canonical Direct Linux TUN + authenticated Spoof backend, shipped
  since Stable v0.1.34. It is **not** WireGuard-over-Spoof or a second
  Link manager; real Linux runtime uses independent operator-owned Source
  IPv4 lists and only explicitly confirmed, reversible host adjustments.
  Isolated VM/source success and official publication **do not prove public
  ISP/WAN delivery**. Public-source packet testing, real host mutations,
  reboot and production installation need fresh host/action authorization;
  do not bake a temporary test-only restriction into the product.
  #262 owns distinct outstanding physical acceptance.
- No geography-specific data-model roles.
- No global host tuning merely for convenience.
- No firewall flush/default-route rewrite.
- No swallowed correctness errors or unconditional success messages.
- Operations must become idempotent and rollback owned partial state.
- Multi-Link is first-class: support 0..N Links per host, including multiple independent Links to the same peer pair when the backend/kernel can distinguish them.
- Do not invent product-imposed Link-count, bandwidth, transport, or external-consumer quotas; reject only real unsupported capability, conflicting resource identity, unsafe ownership, or unapproved host effects.
- Never assume one Link per host, peer, or backend; allocate collision-safe per-Link resources and keep create/update/repair/remove isolated from other Links.
- Interactive UI must not own engine logic. Follow
  `docs/CLI.md` interactive-operation contract and
  `docs/ARCHITECTURE.md` section 13 for semantic, width-aware screens;
  retain NO_COLOR/nonTTY and machine/JSON compatibility.
- Preparation should be a selected-backend, one-consent guided
  workflow using the existing canonical installer, kernel
  adapters and exclusive IPsec provisioner. Follow the exact service
  eligibility and separate STOP consent boundaries in
  `docs/SECURITY.md` and `docs/decisions/ADR-0005-scoped-vici-ipsec.md`.
  Do not duplicate service managers or substitute generic warnings
  for verified resource-ownership boundaries.
- Preserve standalone use plus generic reuse by arbitrary external software without designing STL around any specific future product.
- Never make interactive text an automation API; machine-readable outputs are versioned and secret-safe, and desired-state automation is idempotent.
- v0.1 secret-bearing pairing defaults to Quick Link: payloads are SENSITIVE, may carry receiver credentials, must never leak into ordinary logs/status/diagnostics, and must remain schema-extensible for a future secure/local-key exchange mode.

Validation economics:
- During implementation, use the narrowest high-signal test that can change the next decision; do not repeatedly run the full suite while the candidate is still changing.
- Do not add tests for trivial/compiler-guaranteed behavior or duplicate an already stronger behavioral proof.
- Race/fuzz/repeated stress/cross-compile/privileged E2E are risk-triggered, not default rituals.
- Once the candidate is stable, apply the affected validation described in
  [Development Guide: CI selection](docs/DEVELOPMENT.md#ci-selection-and-evidence).
  Full Go formatting/vet/test remains the fallback for shared, unknown or
  broad Go changes. Do not run functional CI locally or remotely merely
  because prose or a proven ordinary comment changed. Follow exact-candidate
  required CI; rerun only invalidated evidence.

Privileged/network tests run only in disposable namespaces/environments and must preserve the AI Server Agent control plane.

Use Issues for unresolved work, ADRs for lasting decisions, and code/tests for implementation truth. Do not create chat-dependent handoff state.
