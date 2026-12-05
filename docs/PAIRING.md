# Setup Link format and trust boundary

This is the **wire-format and compatibility contract** for
`internal/pairing`. User commands are documented in
[CLI.md](CLI.md); key storage and recovery rules belong to
[SECURITY.md](SECURITY.md). Pairing decodes and inverts
configuration; it must **never mutate a host by previewing**.

## Spoof offline handoff (distinct managed Carrier; Stable v0.1.34+)

Issue #262 introduces the separate sensitive `stl-spoof-v1.`
Setup Code. It is a **single manual A-to-B transfer**,
not a second normal export/answer or a modified legacy `stl://`
schema. It contains the unpredictable 256-bit bootstrap secret, the
creator's **public** X25519 identity, one stable Link ID, both known
**real** reachable IPv4 receive endpoints/port-or-identifiers, the
two private IPv4 addresses and one permitted *outer profile policy*.
Omitting the outer field in the original version preserves UDP;
explicit values may be `auto`, `udp`, `icmp`, `tcp`, `gre`, `ipip`,
`proto58`, `proto58-echo`, or `l2tpv3`. These are STL-owned
packet formats and **not** interoperable conventional tunnel session
negotiations; `auto` permits each endpoint to discover its own
outgoing profile separately. For `--outer auto`, the optional
`--tx-outer PROFILE` is **only local**, not carried in the Code,
and does not authorize an unrelated peer identity.

For ICMP, the endpoint numeric `PORT` is an Echo identifier,
not a UDP/TCP listener; other raw profiles use a link-scoped
discriminator or protocol data Session ID. B generates and retains
its own long-term private identity on Import. Neither endpoint's
Source candidates, selected outgoing Source, history file nor
private identity are exchanged in the Code. Generic JSON, Status,
Diagnose and logs must never expose the confidential Code.

Noise `XKpsk0_25519_ChaChaPoly_SHA256` establishes fresh in-band
sessions. The creator's first accepted authenticated enrollment
durably pins B's public identity; later sessions must match it.
The real peer cryptographically acknowledges the actually received
Source/profile before claiming a connected outgoing path. A stolen
**valid** Code before first enrollment can win that first binding;
the protocol cannot infer a leak. Revocation of an unbound Code
uses canonical committed Link Remove and a fresh Link ID/Code;
the retired identity cannot be repurposed. Same-Link recovery from
outage and reboot reuses the original identities and saved root-only
working path history without a second transfer.

The 8 raw packet formats, including experimental protocol 58 and
L2TPv3-style/115, and both independently chosen outgoing directions
were validated as an STL-managed authenticated TUN with private
bidirectional ICMP in two task-owned isolated Debian containers.
This historical isolated qualification does not prove external provider/WAN
reachability or interoperability with full L2TP/GRE/IPIP peers. The Spoof
backend is published since Stable v0.1.34; outstanding physical acceptance
remains tracked separately. See [the runbook](SPOOF-CARRIER.md) and
[Issue #262](https://github.com/ach1992/simple-tun-link/issues/262).

## Why a versioned Quick Link?

STL uses a simple one-step `quick` offer so that the receiving
operator can configure the complementary endpoint without a
second key-exchange round trip. That simplicity means an offer
containing the recipient's WireGuard private key or an IPsec PSK
is **SENSITIVE** credential material. Base64 encoding is **not
encryption**, and the embedded SHA-256 checksum detects accidental
damage, **not** malicious rewriting or sender identity.

A future local-key/`secure_exchange` flow would need a
separately versioned protocol, not a reinterpretation of an
existing Quick payload. Treat Setup Links as untrusted input.

## Wire formats and compatibility

The canonical GRE/IPIP/IPsec v2 form is:

~~~text
stl://2.<unpadded-base64url-of-JSON>.<lowercase-sha256-of-JSON>
~~~

Its JSON contains integer `schema_version:2`,
`mode:"quick"`, creator-oriented public `link` fields
and optional `recipient_secret` with `kind` and Base64
`data`. Typed `link.gre` includes key presence/value,
GRE advanced flags and FOU/GUE UDP port so that importing
does not manufacture a collision-sensitive setting.

Custom IPIP FOU/GUE receive ports use **v4** (`stl://4.`), with an
explicit `link.ipip.udp_port` from 1 to 65535. Native IPIP does not
have a UDP receive port; ordinary IPIP FOU/GUE v2 offers with the
original Link-ID-derived port remain valid. Both hosts import/export
the same explicit port; matching an arbitrary port is not a reason to
weaken receive-port collision or kernel endpoint identity checks.
The older v1/v2 fields remain frozen rather than silently widened.

Configured WireGuard uses **v3** (`stl://3.`): a public-only
`link.wireguard` carries
`local_public_key`, `peer_public_key`, `listen_port`,
`peer_port`, `local_keepalive` and `peer_keepalive`.
The receiver private key belongs only in the deliberately
sensitive credential payload and must derive the recipient's
declared public key; a recomputed checksum cannot bypass that
identity requirement. Two distinct canonical public keys and
explicit configured ports are required for new operational offers.

Since Stable **v0.1.41**, native WireGuard creator request v3 optionally carries
`wireguard_routing` with `local_routed_prefixes` and
`peer_routed_prefixes`, arrays of canonical IPv4 network CIDRs.
Nonempty sets require Quick Link v5 (`stl://5.`); empty routing preserves
the v3 offer. Import swaps endpoint attribution. Each endpoint retains its
original peer Link Address /32 and explicitly adds the peer's declared
prefixes to native AllowedIPs. The same set controls native cryptokey
destination selection and authenticated peer source admission. STL does not
add policy routes or a default route, allocate logical addresses, or
implicitly authorize additional prefixes. Earlier request and offer schemas
remain frozen; WSS/QUIC retain their default native peer /32 policy.

| Offer | Decode/preview | Confirmed import |
| --- | --- | --- |
| GRE/IPIP v2 with valid options | Yes | Yes, after token and identity checks |
| IPIP FOU/GUE v4 with explicit receive port | Yes | Yes, after token and exact port/identity checks |
| GRE/IPIP v1 with supported Native options | Yes | Only supported validated configurations |
| WireGuard v3, public config + matching receiver secret | Yes | Yes, through protected credential provision |
| Native WireGuard v5, explicit routed prefixes + matching receiver secret | Yes | Yes, through the same protected credential provision |
| Legacy credential-only WireGuard v1/v2 | Yes, redacted | **No**; missing operational public peer config |
| IPsec v2 with nonzero exactly 32-byte PSK | Yes | Only with fresh native-exclusive admission |
| IPsec v1 or v2 with unsupported PSK size | Yes where structurally valid | **No**; never silently rekey |
| Unsupported version, incompatible backend/mode or invalid checksum | No | No |

A legacy decoded v1 offer retains its format on intentional
re-export. GRE FOU/GUE v1 is rejected when its missing UDP port
would require inventing identity; v1 does not accept new v2 GRE
fields and v1/v2 cannot carry v3 WireGuard public extensions.

Decode bounds are **24 KiB entire input** and
**16 KiB decoded JSON**. Require canonical Base64/checksum,
known fields and compatible backend/mode options, no duplicate
or case-variant keys, valid UTF-8/surrogate handling, no shell
evaluation and no arbitrary file/command interpretation.
Different valid local/peer IPv4 CIDR prefix lengths are allowed by
the wire contract and are preserved exactly on receiver inversion.
This is a configuration transfer, **not proof that each host has an
on-link route to the other tunnel address**. On GRE/IPIP and the
WireGuard family (native WireGuard, WSS, QUIC), a /32 or non-overlapping
prefix may require external reciprocal routing that STL does not
install automatically. A successful local import or configured
AllowedIPs does not establish a host route or peer handshake.
The selected backend still enforces its actual prefix requirements
(for example L2TPv3 same-subnet and IPsec /31), and connectivity
diagnostics must report reality.

Scoped IPv6 zone identifiers are not portable and are rejected;
IPv6 underlay without zones may be valid even though IPv4
Link Addresses are the initially supported link dataplane.

## Creator / recipient perspective

The offer describes the **creator's** local/peer underlay
endpoints and Link Addresses. `Offer.ReceiverLink()`
centralizes inversion at the recipient, swapping those
endpoints/addresses and—for WireGuard—the public key,
listen/peer port and endpoint keepalive roles. Stable Link ID,
backend/encapsulation and display name stay unchanged.
Individual Link IDs are distinct even for same-peer Links.

**Setup creator is not public connection dialer.** For the separate managed
WSS/QUIC creator/offer contracts, the creating endpoint resolves its own
`dial` or `listen` role (guided: Enter for provisional default or 1/2
for manual; versioned machine requests: explicit), and the protected
recipient handoff receives the complementary role. TLS listener identity,
public port and private forwarding belong to the selected roles, regardless
of which endpoint authored the offer. Generic `Offer.ReceiverLink()` above
covers its supported native backends; it is not an alternate WSS/QUIC
credential or role-inversion contract. Private application initiation and
public Carrier initiation are separate from creator/recipient identity.

The ordinary application `Link` is public configuration:
- GRE/IPIP carry no private credential (GRE key is a
  nonsecret identifier, not an encryption key).
- WireGuard receiver secret is exactly a recipient-bound
  private key and is never inserted into the initiator's
  ordinary State.
- IPsec v2 protected import requires a fresh, nonzero
  256-bit PSK shared by the intended two endpoints.

`PreviewSetupLink` / `Offer.Preview()` return only
receiver-facing public metadata and credential
**presence/type**. `Offer.MarshalJSON`, `String` and
`GoString` must remain redacted. Only deliberately
named export methods such as `EncodeSetupLink()` and
`HumanReadableBlock()` may produce full sensitive bytes,
with explicit private-handling responsibility. The
`RecipientCredential()` call returns a private copy only
for authorized backend provisioning.

## Preview, consent and Engine integration

`stl link preview --stdin --json` reads an original URL on
**stdin** and never performs network, State or credential
mutations. A supported importable payload emits a
`import_confirmation` (lowercase SHA-256 of the exact
normalized input, tolerating at most one trailing newline).
The token binds the **bytes** reviewed, not the sender's
authority. No secret or arbitrary display name enters
generic JSON or logs.

`stl link import --stdin --confirm <import_confirmation>`
re-decodes that same original URL and uses the
canonical Link-locked Engine to activate the inverted
recipient Link. It never replaces an existing Link ID
with different configuration. Credential-bound import
requires protected key/PSK storage and fresh backend
admission; local success is not proof of peer traffic.

`stl link export` intentionally re-creates a saved
**credential-free GRE/IPIP** offer, including its network
metadata, but does not rebuild a missing WireGuard/IPsec
receiver credential from public saved State. Guided
sender Share instead retains the **original** owner-private
SENSITIVE receiver handoff with fresh `SHOW` consent.
Sender Create stages its own key plus full public pending
Link and exact offer digest **before** protected no-replace
handoff publication; exact Resume or
`recover-handoff` can reuse only intact original
material. Unknown orphan keys, mismatched receipts or a
missing offer are not authority to regenerate secrets or
delete resources. Consult [SECURITY.md](SECURITY.md)
and [CLI.md](CLI.md) for protected file/recovery commands.

## WireGuard over WSS R1 confidential peer JSON (distinct from stl:// Quick Link)

WSS R1 deliberately does **not** reinterpret existing v1/v2/v3 stl://
payloads. Its bounded JSON receiver file uses schema_version=1,
sender/receiver public Link objects, receiver_wireguard_private_key and
receiver_tls (four receiver-local mTLS CA/leaf/key/bearer files). WSS fields
were introduced in versioned ordinary State v4 **without** private material
and remain readable under the
[current State compatibility rules](INSTALL.md#current-state-compatibility-and-rollback).
The creator generates both endpoint keys and the independent Link-specific
authorization token once. The CA signing key is intentionally discarded,
not stored with the receiver file. Receiver import checks exact reciprocal
peer roles, addresses, ports and WireGuard key identity.

The separate preview-wss command has no host effect. Its lowercase SHA-256
confirmation binds the exact reviewed private JSON byte sequence (ignoring
a single trailing newline); it does **not** prove sender authority. Transport
the original handoff by an authenticated encrypted channel and verify peer
details out of band. A copied WSS JSON file is a secret, **not** a shareable
public Setup Link. Reissuing a revoked or retired Link requires a fresh ID,
CA, leaf identities and bearer; do not recycle any retired credentials.

## Managed QUIC confidential peer JSON (distinct schemas 1 and 2)

Managed QUIC uses a dedicated private JSON handoff with public `sender` and
`receiver` Links, `receiver_wireguard_private_key`, and receiver-local
`receiver_tls` byte values. Frozen schema **1** permits Plain only and four
credential files. Schema **2** adds the matched `quic.obfuscation` choice;
Salamander carries a fifth private `obfs-secret` file, generated independently
from the bearer. A missing or explicit `plain` choice has the original empty
internal representation. A schema-1 offer rejects the new field even when
empty and cannot carry the additional secret. It is not a native
`stl://` v1/v2/v3 offer and is not a WSS offer. Each public Link explicitly
selects `wireguard-quic` and its endpoint-local role, forwarding port and
MTU policy. Validation checks reciprocal physical/private addresses,
WireGuard keys and ports, complementary roles, exact TLS SAN, trust anchors,
leaf/key pairing, credential lifetime and the complete allowed field set.

A receiver must preview the original bytes and confirm their SHA-256 before
import. The sender publishes only a protected no-clobber private handoff,
after its own material is durably staged under the Engine's managed
pre-effect journal. It retains no CA signing key. The receiver private key, bearer and obfuscation secret never enter public
State or normal command output. Treat every
external copy as a live secret and transfer it through an authenticated
private channel.

Saved handoff sharing verifies the original public topology and protected
sender generation before showing the original token, including both shared
secret fingerprints for Salamander. Retaining the old bearer while replacing
the obfuscation secret is not authority to re-export a new offer. Repeated import can
reuse only the same committed recipient identity and material. Sender
Resume uses the original sender Link and existing credentials; it cannot
silently replace keys or consume an unresolved operation. See
[the QUIC command contract](CLI.md#managed-wireguard-over-quictls).
