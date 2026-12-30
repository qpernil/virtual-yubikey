# Virtual YubiKey

Hostnames and device/account identifiers below are illustrative; replace them with your own configured values.

[![CI](https://github.com/qpernil/virtual-yubikey/actions/workflows/ci.yml/badge.svg)](https://github.com/qpernil/virtual-yubikey/actions/workflows/ci.yml)

`virtual-yubikey` is an unprivileged device worker that makes a Raspberry Pi
enumerate as a YubiKey-compatible test device with FIDO HID and CCID by default.
FIDO/CTAP is available through both HID and the FIDO2 CCID applet; CCID also
exposes YubiKey Management, PIV, OpenPGP, OATH, YubiHSM Auth, and the Issuer Security Domain.
It is a software test double, not a security device:
keys on a general-purpose Pi do not have the tamper, extraction, or side-channel
protections of a real YubiKey.

Privileged ConfigFS, FunctionFS mount, UDC, and process-lifecycle operations
belong to the separate
[`usb-gadget-supervisor`](https://github.com/qpernil/usb-gadget-supervisor)
project. This repository owns only its independent protocol implementation,
state, worker-owned USB personality, and declarative launch profile.

The logical device lives in
the transport-neutral `virtual-yubikey-core` workspace crate, which implements
YubiKey Management, PIV, OpenPGP, OATH, YubiHSM Auth, Issuer Security Domain, U2F, and CTAP 2.1
behavior including GlobalPlatform secure messaging, PIN authorization,
credential management, resident credentials, and `previewSign`.

## Current behavior

| Layer | Behavior |
| --- | --- |
| Default USB identity | Full-speed (12 Mbit/s) `1050:0406`, manufacturer `Yubico`, product `YubiKey Gadget FIDO+CCID`, `bcdDevice` `0x0580`, no USB serial string |
| FIDO HID transport | FIDO Alliance HID report descriptor, 64-byte reports, CTAPHID 2, INIT, PING, MSG (U2F), CBOR and CANCEL |
| CCID transport | Class `0x0b`, T=1, one slot with configurable touch-eject, bulk OUT/IN and interrupt IN; routes Management, PIV, OpenPGP, OATH, YubiHSM Auth, Issuer SD, and FIDO2 APDUs |
| Management | AID `A000000527471117`, firmware 5.8.0, identity, independent USB and NFC application settings, timeouts, device flags and configuration lock; see [Management](docs/management.md) |
| PIV | Persistent objects, PIN/PUK and management authentication, RSA, NIST EC, Ed25519, X25519, ML-DSA, ML-KEM, and concrete hybrid PQ/T KEM operations |
| YubiHSM Auth | Persistent symmetric and P-256 credentials, management and credential retry counters, touch policy, SCP03 session-key derivation, and asymmetric SCP11 authentication |
| OATH | Persistent HOTP/TOTP with SHA1/SHA256/SHA512, application password authentication, touch, continuation and SCP; see [YKOATH](docs/oath.md) |
| OpenPGP | Persistent RSA/ECC/Ed25519/X25519 keys, PIN/recovery policy, certificates, signing, decipher, touch and applet reset; see [OpenPGP](docs/openpgp.md) |
| Issuer Security Domain | Persistent SCP03/SCP11 keys, certificate and host-CA administration, allowlists, and a factory P-256 SCP11b identity at KID `13`/KVN `1` |
| GlobalPlatform secure messaging | Target-side SCP03 and SCP11a/b/c establishment plus C-MAC, C-ENC, R-MAC, and R-ENC around every selectable CCID applet |
| FIDO U2F | REGISTER, AUTHENTICATE and VERSION over HID MSG and the shared CCID FIDO AID; authenticated wrapped handles, fresh touch, attestation and a persistent global counter; see [U2F](docs/u2f.md) |
| FIDO2 | Shared CTAP 2.1 authenticator over HID and CCID, Client PIN protocols 1/2, a 100-slot discoverable-credential store, credential management, [credential protection and configuration](#fido-credential-protection-and-configuration), classical and ML-DSA assertions, and `previewSign` |
| Persistent state | Starts with factory applet identities; credentials, private keys, PIN changes, counters, and Security Domain keys and policy are atomically stored per serial under `/var/lib/virtual-yubikey` |
| Diagnostics | Lifecycle, CCID, SELECT, APDU status, and unsupported-command events in stderr/journal |

The implemented applets share one logical device across USB and embedded
forms. Yubico OTP, biometric verification, and NFC
transport are not implemented. [Management](docs/management.md) supplies
identity and capability discovery, persistent USB and NFC application settings
and a configuration lock. Applet-specific
compatibility gaps are documented in the linked applet guides.

### USB identity

The [enabled USB applications](docs/management.md#usb-re-enumeration)
select FIDO+CCID (`1050:0406`), FIDO only (`1050:0402`), or CCID only
(`1050:0404`). A Management reboot replaces the USB attachment after the
reply. If all applications are disabled, CCID remains available for recovery.

The default development profile uses the USB VID/PID and naming pattern of a YubiKey 5
for host-tool compatibility. The manufacturer and product strings produce the
PC/SC reader name `Yubico YubiKey Gadget FIDO+CCID`. Its `Yubico YubiKey` prefix
lets public tools identify the USB connection. `Gadget` distinguishes
the virtual reader. YubiKit 5.9.2 identifies the device as `YubiKey 5 NFC`
from its Management capabilities. NFC settings are testable over USB.
A [virtual contactless reader](docs/applet-roadmap.md#future-extension--virtual-nfc-reader-over-pcsc)
is a future extension.

Implementation provenance and public sources are recorded in
[`PROVENANCE.md`](PROVENANCE.md). Dependency and trademark notices are in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
The card-side channel model, factory selectors, trust boundary, and host-tool
behavior are documented in
[`docs/globalplatform-secure-messaging.md`](docs/globalplatform-secure-messaging.md).

RSA generation and PIV/OpenPGP private imports share the
[`software-key-core` RSA boundary](https://github.com/qpernil/software-key-core/blob/main/docs/rsa-key-validation.md).
All supported sizes, including intermediate OpenPGP sizes, receive the same
size-dependent key-quality validation and pairwise test. Applet algorithm and
exponent acceptance remains separate. The library recalculates CRT parameters;
PIV's supplied CRT fields retain their wire-format bounds but are discarded.
Trusted persisted keys are reconstructed without repeating import-time tests.
Legacy RSA-1024 support does not claim NIST key-establishment acceptance.

Ed25519 private keys use 32-byte seeds; seed expansion derives the public key.
Public-point validation and signature verification use the shared
[Edwards validation policy](https://github.com/qpernil/software-key-core/blob/main/docs/edwards-key-validation.md),
including Dalek weak-key rejection and strict verification. Applet support
remains Ed25519; the shared library also supports Ed448 for other consumers.

## Worker process tests on macOS and Linux

Check out the [sibling dependencies](#build-and-run). From this repository
run the worker suite once with the default 500 ms batch interval and once
with immediate writes.

```sh
cargo test --locked --features worker-harness --test worker_harness
VIRTUAL_YUBIKEY_TEST_PERSISTENCE=immediate cargo test --locked --features worker-harness --test worker_harness
```

These tests launch the real worker executable through the separate
[`usb-gadget-harness`](https://github.com/qpernil/usb-gadget-supervisor/tree/main/crates/usb-gadget-harness)
crate in `usb-gadget-supervisor`. The harness supplies FD 3 control messages,
named local resources, and fresh endpoint handles. Production Linux builds use
the real file, GPIO, and display APIs. The `worker-harness` build feature links
compatible fake implementations on Linux; macOS uses the compatible APIs.
There is no runtime backend detection or worker-mode flag. Worker I/O calls,
protocol handlers, and lifecycle flow remain the same; source adaptations are
platform gates, imports, and dependencies. Display output is inert, and button
inputs require explicit test actions. Authentication, presence, state, and
persistence use the production paths.

Deployment builds omit `worker-harness`; `--all-features` includes the fake APIs.

CI runs both modes on macOS and Linux. The environment variable affects
only the test launcher. Coverage includes [HID and CCID recovery](#usb-request-recovery),
touch, U2F and OpenPGP persistence across restart, ejection, re-enumeration,
configuration rejection, suspend/resume and disable/re-enable.
Physical USB gadget operation requires Linux. Kernel, GPIO/display,
browser and host-driver qualification remain separate. Embedded integrations keep using the transport-independent
core directly. The harness adds no requirement to that API.

The [native USB emulation proposal](https://github.com/qpernil/usb-gadget-supervisor/blob/main/docs/macos-usb-supervisor.md)
describes how an unmodified Yubico Authenticator could discover Virtual YubiKey
on the same Mac. The process harness does not expose a USB device to macOS.

## Source layout

| Module | Responsibility |
| --- | --- |
| `../software-key-core` | Sibling path dependency providing protocol-neutral key ownership, signing, verification, key serialization, standard X.509 signing/SPKI adapters, symmetric helpers, RSA encodings, ECDH/X25519 agreement, ML-DSA and ML-KEM operations, and ARKG-P256 derivation shared with clients such as `pkcs11rs` |
| `crates/virtual-yubikey-core` | Logical firmware: profile, ISO 7816 routing, shared secure messaging, and persistent applet state |
| `main.rs` | Worker startup and signal handling |
| `cli.rs` | Log level and shared USB worker options from `usb_gadget_worker_io` |
| `diagnostics.rs` | Structured logging with optional raw APDU traces |
| `functionfs.rs` | Worker startup, supervisor control handling, and direct FunctionFS FIDO/CCID transports |
| `ctaphid.rs` | CTAPHID channels, packet reassembly, command routing and response fragmentation |
| `ccid.rs` | CCID framing, reader state, and smart-card activation |
| `smartcard.rs` | Diagnostics adapter between CCID and `virtual-yubikey-core` |
| `usb_gadget_worker::runtime` | Shared supervisor channel, descriptor validation and USB generation lifecycle |
| `usb_identity.rs` | Complete typed USB personality published by the worker as CBOR |
| `profiles/` | Root-installed worker launch and resource boundary |

The logical core separates key identity from cryptographic operations:
`KeyKind` is used only at generation/import/restore boundaries, while
`SignatureScheme` is selected when an applet signs or verifies. PIV, FIDO,
OpenPGP, and YubiHSM Auth retain parsed private keys in memory, so seed expansion
and key validation are not repeated for every APDU. PIV stores signing and X25519 keys
through the shared `SoftwarePrivateKey` union; applet algorithms and policy stay
in the PIV object. Existing applet-specific CBOR records remain persistence DTOs
rather than runtime key objects.

For a visual explanation of Raspberry Pi USB gadget mode, its direct endpoint
data paths, the supervisor's privilege boundary, and the Virtual YubiKey,
Virtual Trezor, and Virtual YubiHSM profiles, see the
[`USB gadget architecture guide`](docs/usb-gadget-architecture.md), also
available as a [printable PDF](output/pdf/usb-gadget-architecture.pdf).

## Developing virtual firmware

The workspace deliberately separates the logical device from its physical
transport. `virtual-yubikey-core` is the firmware layer: a profile supplies the
firmware version, serial number, capabilities and form factor, while the core
owns installed applets and their state. The worker acts as the endpoint-owning
device firmware. The external supervisor provides the board's privileged USB
controller setup.

New firmware behavior should therefore be developed and tested as APDU vectors
in the core first, then exercised through CCID and finally against real host
applications. USB descriptors and Management capability reports must continue
to derive from the same profile so the device never advertises behavior its
firmware does not implement.

See [`docs/applet-roadmap.md`](docs/applet-roadmap.md) for implemented
applet behavior, GlobalPlatform secure-messaging boundary, and host-qualification
steps.
The planned content-addressed persistence and cross-token PKCS #11 key identity
model is recorded separately in
[`docs/future-storage-model.md`](docs/future-storage-model.md); it is not the
active on-disk format yet.

## PIV development status

The logical PIV applet starts with factory PIN/PUK and attestation identity,
without provisioned user keys or data. Its record is managed by the same shared
storage runtime as the other applets. It supports the ordinary `yubico-piv-tool`
lifecycle: factory PIN/PUK and
3TDEA/AES management authentication, retry configuration/reset, data and
certificate objects, RSA-1024/2048/3072/4096, P-256/P-384, Ed25519/X25519,
ML-DSA-44/65/87, ML-KEM-512/768/1024, and concrete hybrid PQ/T KEM key generation, classical private-key
import and seed/expanded/combined standalone PQC import, metadata, signing, raw RSA private operations,
ECDH/X25519 agreement, ML-KEM and hybrid-KEM decapsulation, and key move/delete. Reads of the
four biometric and printed-information objects enforce PIV PIN verification.

PIV reset requires both PIN and PUK to be blocked. For a correctly sized
`RESET RETRY COUNTER` request the applet checks the PUK before validating the
replacement PIN. This lets `ykman piv reset` exhaust the PUK with empty padded
fields. An invalid replacement never changes the PIN.

Standalone ML-DSA signs messages or 64-byte external μ values. For
HashML-DSA the host computes μ from the public key, context, hash algorithm
and digest. The PIV applet performs the private signing operation.
Standalone ML-DSA/ML-KEM imports and persistence share software-key-core
validation with the PKCS #11 software token and virtual YubiHSM. PIV import
uses YubiKit seed tags `09` (ML-DSA) and `0A` (ML-KEM). Extension tag `0B`
carries an expanded key. The applet checks consistency when both the seed
and expanded key are present. Persistent records retain seeds when known
and expanded keys otherwise. Hybrid imports use one 32-byte seed for both components.

Generated RSA, EC, Ed25519, ML-DSA, and ML-KEM keys can be attested by the
persistent RSA, EC, Ed25519, or ML-DSA key in slot F9. Changing F9 refreshes
its matching self-signed certificate in object `5FFF01`; imported user keys
are not represented as device-generated by attestation. PIV state is atomically
replaced as `piv-<serial>.cbor` in the configured state directory.

See [PIV standards and compatibility](docs/piv-conformance.md) for
[PIN and touch policies](docs/piv-conformance.md#pin-and-touch-policies),
[RFC 10073 composite signatures and YubiKit tests](docs/piv-conformance.md#post-quantum-piv-operations)
and the limits of the contact-interface profile. Biometric verification is
outside this profile.

## YubiHSM Auth development status

The YubiHSM Auth applet implements the firmware 5.8 command set used by
`ykman` and `pkcs11rs`: version and retry discovery, credential listing,
symmetric and P-256 credential creation/import, public-key and challenge
retrieval, session-key calculation, deletion, password and management-key
changes, and factory reset. Management authorization is the submitted 16-byte
management key; credentials retain their own padded 16-byte password and
eight-attempt retry counter.

Symmetric credentials derive SCP03 ENC, MAC, and RMAC session keys. Asymmetric
credentials perform the ephemeral and static P-256 agreements, X9.63 SHA-256
derivation, and receipt validation required by YubiHSM asymmetric
authentication. A touch-required credential requests a fresh physical touch on
every session-key calculation. The wait expires after 15 seconds without a
touch, while CCID time-extension frames keep the host transaction alive. ISO
command chaining and `61xx`/`GET RESPONSE`
response chaining are handled once in the shared APDU router rather than by the
applet. The shared storage writer atomically replaces its
`hsmauth-<serial>.cbor` record after mutations. See the
[YubiHSM Auth command reference](https://docs.yubico.com/yesdk/users-manual/application-yubihsm-auth/commands/yubihsm-auth-commands.html).

## OATH

The [YKOATH applet](docs/oath.md) shares persistent HOTP/TOTP credentials,
SHA1/SHA256/SHA512 calculation, password authentication and touch policy across
USB and embedded CCID. OATH uses `SEND REMAINING` for response continuation,
including fragmented SCP03/SCP11 protected responses. pkcs11rs embedded virtual
YubiKeys opt in through `embedded.yubikeys` with `"applets": ["oath"]`; their
native OATH path and PKCS #11 mapping use the same protocol as physical readers.

## OpenPGP

ECDSA accepts hashes up to 64 bytes. On smaller curves the applet passes
the leftmost bytes up to the curve width to the raw signer. Supply SHA-512
without padding. Review the signing history of P-521 keys in
`openpgp-<serial>.cbor`, including imported keys and replicas. If an affected
signer may have used a deterministic prehash of 66 bytes or more, follow
[the rotation guidance](https://rustsec.org/advisories/RUSTSEC-2026-0662.html)
before signing again.

The OpenPGP card 3.4.1 applet provides separate signature, decipher, and
authentication key slots; key generation and import; public-key reads;
certificates; fingerprints and creation times; PIN/recovery administration;
touch policy; and applet reset. Its algorithms include RSA 2048–4096 in 256-bit
steps, NIST and Brainpool EC curves, secp256k1, Ed25519, and X25519. Like the
qualified physical YubiKey, its algorithm-information object advertises RSA
2048, 3072, and 4096 while direct attribute writes accept the intermediate sizes.
GnuPG `gpg --card-status` and `gpg-card list` have been exercised against the USB
gadget. Embedded and USB hosts use the same implementation and persistent record.
The exact commands, access rules, supported algorithms, qualification results,
and remaining gaps are documented in [OpenPGP](docs/openpgp.md).

## Issuer Security Domain and secure messaging

The Issuer Security Domain provides factory SCP03 keys, a persistent
certificate-backed P-256 SCP11b identity, and authenticated administration of
SCP03/SCP11 keys, certificates, host CAs, allowlists, and key deletion. Public
GET DATA provides recognition data, key information, certificate chains, card
and host CA identifiers, and host CA identifier lookup. SCP03 and
SCP11a/c authenticate administrative clients; SCP11b authenticates the card.
The CPLC object uses the standard 42-byte field layout with the configured
device serial as its synthetic IC serial, with unspecified production fields. It is available publicly
and through secure messaging; see the CPLC encoding in
[secure messaging](docs/globalplatform-secure-messaging.md).
Shared GlobalPlatform SCP03/SCP11a/b/c secure messaging protects every selectable
CCID applet through command/response authentication, encryption, and chaining.
Factory reset requires the documented blocked-key conditions and preserves the
other applets. See [secure messaging](docs/globalplatform-secure-messaging.md)
for selectors, trust and authorization boundaries, and
[Security Domain reset](#security-domain-reset) for reset conditions.

## FIDO U2F

U2F and CTAP2 share the FIDO HID interface and CCID AID, with independent USB
enablement through [Management configuration](docs/management.md). U2F uses `CTAPHID_MSG`
and authenticated 64-byte wrapped handles, without per-credential storage or
credential enumeration. Its global counter and wrapping key persist across
restarts. CTAP2 reset invalidates all handles. See [U2F commands, presence,
interoperability and persistence](docs/u2f.md).

CTAP2 GetAssertion defaults to requiring user presence. Explicit `up=false`
requests produce silent assertions with the signed UP flag clear; PIN verification
controls the independent UV flag. GetNextAssertion retains the presence and
verification flags of the initiating request. This applies to ordinary credentials
and CTAP2 assertions of U2F handles over both HID and CCID.

FIDO2 touch waits have a 30-second deadline on HID and CCID. HID
`CTAPHID_CANCEL` terminates a pending CBOR touch request immediately with
`CTAP2_ERR_KEEPALIVE_CANCEL` (`0x2D`); expiration returns
`CTAP2_ERR_USER_ACTION_TIMEOUT` (`0x2F`). Silent `up=false` assertions skip
both the prompt and wait. U2F samples the physical button once per eligible
request and returns `6985` promptly if released. Its indication keeps the same
blink phase across retries and expires one full 768 ms cycle after the last poll,
or ends when a presence-authorized operation succeeds. The FIDO2 deadline follows the
[CTAP user-action timeout guidance](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#user-action-timeout):
at least 10 seconds, with 30 seconds suggested. A physical YubiKey 5.8.0
measured approximately 28.5 seconds for HID and CCID FIDO2 creation and selection
without touch; creation returned `OPERATION_DENIED`, while selection returned
`USER_ACTION_TIMEOUT`.

### Browser touch qualification

The reusable [browser test and manual checks](docs/fido-browser-test.md) run
with `python3 scripts/fido-browser-test.py` on the USB-connected browser host.

Chrome 155.0.8059.40 on macOS 27.0.1 completes WebAuthn ES256 credential creation
and authentication on the gadget-host USB gadget with physical joystick touches.
U2F and CTAP2 are qualified independently by temporarily disabling the other
protocol through Management; the original configuration with both enabled is
restored afterward. See [U2F browser polling measurements](docs/u2f.md#browser-polling-and-indication)
for the immediate-response path and indication expiry.

For CTAP2, native PIN entry succeeds before MakeCredential. An untouched request
waits 30.007 seconds and returns `USER_ACTION_TIMEOUT`; the user observes the
same steady 384 ms on / 384 ms off indication, followed by a stop. Physical touch
completes MakeCredential and GetAssertion with status `00`, and the browser
reports a 32-byte credential ID. Cancelling the native dialog during a separate
GetAssertion ends the pending wait with `KEEPALIVE_CANCEL` (`2D`). These checks
verify browser interoperation and touch handling, with independent cryptographic
verification covered by the core and host-client tests.

## FIDO PIN handling

Client PIN protocols 1 and 2 enforce an eight-attempt persistent retry counter.
Three consecutive wrong PINs require a device power cycle; reaching zero blocks
PIN authentication even after restart. Successful PIN verification restores eight
attempts. Invalid change-PIN MACs are rejected without consuming a PIN attempt.
Transport resets, Management reboots and CTAPHID INIT preserve the temporary
block. Restarting the worker or using KEY3 to reinsert the gadget starts a new
power cycle. PIN-counter changes are persisted before the HID response and
cannot be undone by CANCEL.
These retry and error-code rules follow
[CTAP ClientPIN](https://fidoalliance.org/specs/fido-v2.3-rd-20251023/fido-client-to-authenticator-protocol-v2.3-rd-20251023.html#authenticatorClientPIN).

Operation tokens are random, protocol-bound, permission-checked, and RP-scoped.
They expire after 30 seconds without first use, or 600 seconds after issuance,
and are invalidated by a new operation token, PIN change, transport reset, or
completed touch-authorized credential creation/assertion. Legacy tokens grant
only make-credential/get-assertion permissions, not modern credential management.
Protocol 2 supports a separate persistent read-only credential-management token;
it survives restart but cannot create, sign, delete, or update credentials, and
PIN changes invalidate it. Its secret also protects the encrypted device identifier.
Protocol-1-only configurations use ordinary credential-management tokens.

## FIDO credential protection and configuration

A discoverable registration occupies one of 100 slots. Re-registering the same
RP ID and binary user ID replaces the previous discoverable credential, even
at capacity. The new credential has a fresh ID and key. An exclusion match
or failed registration leaves the previous credential intact. If a saved
image has duplicates, the next successful registration for that account
replaces them together. Non-discoverable credentials remain independent.

The [CTAP 2.1](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html)
`credProtect` extension sets the policy for each credential. Registration signs
the selected level when requested. Credential management reports the stored
level. A touch establishes presence, while PIN authorization establishes user
verification.

| Level | Without user verification |
| --- | --- |
| 1 (default) | Discoverable credentials can be found and used. |
| 2 | The client must supply the credential ID. |
| 3 | The credential is unavailable, including for exclusion checks. |

Profiles with permissioned PIN tokens support `authenticatorConfig` over both
transports. With a PIN set, each command requires the `acfg` permission and an
authenticated subcommand and parameter map. Before PIN setup, configuration is
available unless Always UV is on, in which case only disabling it is allowed.

- **Always UV** requires user verification for registration and assertions and
  disables U2F registration and authentication.
- **Minimum PIN length** starts at four Unicode code points and can only
  increase until reset. A PIN shorter than the new minimum or an explicit
  force-change request blocks token issuance until the PIN changes. The
  `minPinLength` registration extension discloses the value only to configured
  relying parties. As on a YubiKey 5C Nano (5.7.4), GetInfo reports a limit
  of one RP ID. A longer list returns `KEY_STORE_FULL` (`28`) without changing
  policy. Saved lists of up to eight entries survive until replaced or reset.
- **Enterprise attestation** is unavailable on the default profile, as on the
  tested Nano. GetInfo omits `ep` and an authenticated enable request returns
  `INVALID_PARAMETER` (`02`). Fixtures can opt in with
  `FidoConfiguration::with_enterprise_attestation(true)`. Once enabled, mode 2
  uses a separate virtual, self-signed identity and returns `epAtt=true`.
  Mode 1 uses ordinary packed attestation. A saved enterprise identity remains
  active until reset.

FIDO reset restores these defaults, clears the RP list and discards the
enterprise identity. The ordinary attestation identity survives reset.

## Credential algorithms

The FIDO applet can create, persist, restore, assert with, and independently
verify credentials using these COSE algorithms:

| Family | Algorithms |
| --- | --- |
| ML-DSA | ML-DSA-44 (`-48`), ML-DSA-65 (`-49`), ML-DSA-87 (`-50`) |
| ECDSA | ES256 (`-7`), ESP256 (`-9`), ESP384 (`-51`), ESP512 (`-52`), ES256K (`-47`) |
| Edwards | Ed25519 (`-19`) |
| RSA-PSS | PS256 (`-37`), PS384 (`-38`), PS512 (`-39`) |
| RSA PKCS #1 v1.5 | RS256 (`-257`), RS384 (`-258`), RS512 (`-259`) |

Credential creation follows the client's preference order and selects its first
supported algorithm, as required by CTAP/WebAuthn. Post-quantum compatibility
tests can request ML-DSA first or offer it alone; ordinary clients that prefer
ES256 therefore receive ES256 credentials.

ML-DSA uses the RustCrypto `ml-dsa` implementation in ordinary Raspberry Pi
software. It is suitable for interoperability development, not as evidence of
hardware protection or production side-channel resistance. ML-DSA-87 assertions
are large; the CTAPHID transport tests complete multi-report responses of the
same size without truncation.

PreviewSign ARKG derivation produces a temporary ordinary P-256 signing key.
Both normal assertions and PreviewSign use the same FIDO signing routine and
ASN.1 DER encoding for ECDSA signatures. Normal assertions hash their signed
message; PreviewSign signs the caller-supplied digest directly. The host
converts DER into fixed-width `r || s` when exposing a PKCS #11 signature.

## Security Domain reset

Each SCP03 key set and SCP11 card/CA key has a persistent budget of 64
establishment attempts. Completed successful authentication restores its budget;
incomplete SCP03 establishment also consumes an attempt. Exhausting a key blocks
and removes it and its certificates and policy, returning `6983`; missing keys
return `6982`. Once every key is blocked, the domain restores factory SCP03 keys
and generates a fresh attestable SCP11b identity. Other applets remain intact.

This implements the key-blocking workflow used by
[Yubico's SecurityDomainSession.reset](https://developers.yubico.com/yubikey-manager/API_Documentation/_modules/yubikit/securitydomain.html#SecurityDomainSession.reset).
The 64-attempt budget is the emulator's policy, compatible with the client's
65-iteration bound; it is not a claim about every physical firmware's threshold.
Counters survive connection resets and persisted worker restarts. Blocking clears
secure-channel and connection authorization. Administrative writes still require
an authenticated protected command.

## FIDO attestation

`authenticatorMakeCredential` returns certificate-backed
[packed attestation](https://www.w3.org/TR/webauthn-3/#sctn-packed-attestation),
including the nested `previewSign` registration. A FIDO-specific P-256 key signs
`authenticatorData || clientDataHash` with ES256. Its self-signed X.509 v3 leaf
has the required subject, non-CA constraint and matching AAGUID extension.
The identity is generated on first registration and persists with FIDO state;
connection resets and worker restarts preserve it. Older state files migrate
without losing credentials or PIN authorization state.

Verifiers must explicitly trust or pin this virtual certificate. It proves
possession of a virtual device key and does not claim Yubico hardware provenance.
PIV and Security Domain identities are separate. Attestation uses ES256 for
all credential algorithms, including ML-DSA; the trust chain is classical.
Complete registration responses for every supported credential algorithm are
checked against the 7,609-byte CTAPHID limit. A wholly ML-DSA certificate and
attestation chain exceeds that limit and is not advertised.

## Hardware and operating system

A Pi Zero 2 W is the simplest target. Use its **USB** micro-USB connector, not
`PWR IN`. Pi 4 and Pi 5 use the USB-C power connector for gadget mode. The Pi
3B/3B+ power connector is not wired as a USB device port.

The cable must carry USB 2 data as well as power. Early Pi 4 revision 1.1
boards can reject e-marked USB-C cables; a known data-capable, non-e-marked
cable or USB-A-to-USB-C data cable is a useful fallback.

The deployment is tested on both 64-bit Ubuntu and 64-bit Raspberry Pi OS with
systemd. On both systems, enabling the Raspberry Pi's DWC2 controller in
peripheral mode is the only board-specific gadget prerequisite. The supervisor
then uses the resulting UDC through the kernel's ConfigFS and FunctionFS APIs.

## Install prerequisites

Raspberry Pi OS based on Debian 13 and Ubuntu 24.04 through 26.04 provide
`rustup` through APT. This is the preferred installation on Raspberry Pi
ARM64, Ubuntu ARM64, Ubuntu AMD64, and Ubuntu under WSL2. APT owns the rustup
launcher and proxy commands, while rustup keeps the selected compiler
toolchain in the invoking user's home directory.

```sh
sudo apt update
sudo apt install --yes git build-essential rustup
rustup set profile minimal
rustup toolchain install 1.95.0
rustup default 1.95.0

rustup show active-toolchain
rustc --version
cargo --version
```

Use the exact `1.95.0` toolchain rather than the moving `stable` channel so a
later rustup update cannot silently change the compiler used with the checked-in
`Cargo.lock`. Rustup automatically selects `aarch64-unknown-linux-gnu` on
64-bit Raspberry Pi and ARM Ubuntu, and `x86_64-unknown-linux-gnu` on AMD64
Ubuntu and Ubuntu under WSL2. On a minimal Ubuntu installation, enable the
Ubuntu `universe` repository first if APT cannot find `rustup`.

Build the virtual YubiKey worker from source on the deployment host, including
gadget-host. This project does not distribute prebuilt workers. The separate I2C
YubiHSM deployment on i2c-target-1 and i2c-target-2 uses its own prebuilts;
those constrained hosts are not virtual YubiKey build targets.

Enable the device controller in `/boot/firmware/config.txt` on current images,
or `/boot/config.txt` on older images. Add this under `[all]`:

```ini
dtoverlay=dwc2,dr_mode=peripheral
```

Do not load a legacy single-function gadget such as `g_ether` or
`g_mass_storage`. Reboot and verify that the kernel exposes a controller:

```sh
sudo reboot
ls /sys/class/udc
```

A Pi 4 normally reports `fe980000.usb`.

## Build and run

Place `virtual-yubikey` beside these sibling checkouts. The worker uses
[`software-key-core`](https://github.com/qpernil/software-key-core),
[`display-backends`](https://github.com/qpernil/display-backends) and the worker
crates in [`usb-gadget-supervisor`](https://github.com/qpernil/usb-gadget-supervisor).
The supervisor also requires [`raspberry-pi-i2c-target`](https://github.com/qpernil/raspberry-pi-i2c-target).
Build both binaries from the common parent directory.

```sh
cargo build --release --locked --manifest-path virtual-yubikey/Cargo.toml \
  --bin virtual-yubikey-worker
cargo build --release --locked --manifest-path usb-gadget-supervisor/Cargo.toml
```

Launch the worker through the [supervisor service](#install-as-a-service).
The supervisor reads the root-owned profile and passes resources over a
private control socket on FD 3. The worker publishes the
[USB layout](#usb-identity) as CBOR. The supervisor configures
FunctionFS and passes endpoint files with `SCM_RIGHTS`. FIDO uses two
endpoints, CCID uses three and the composite device uses five. The worker
reads and writes these endpoints directly.

### Worker settings and storage

Set worker arguments in the launch profile.

| Option | Values | Default |
| --- | --- | --- |
| `--serial` | Decimal Management serial | `12345678` |
| `--log-level` | `off`, `info`, `debug`, `trace` | `info` |
| `--display` | `st7789-spi`, `sh1106-spi`, `sh1106-i2c` | `st7789-spi` |
| `--persistence` | `batched`, `immediate` | `batched` (500 ms) |

**Use only test credentials.** Trace logs can contain PINs and key material.
The worker stores unencrypted applet files in `/var/lib/virtual-yubikey`.
Each serial has an exclusive lock. Invalid records stop startup, and writer
failures stop the worker. Ejection and shutdown flush pending writes.
Choose immediate mode to make every mutation durable before its reply.
See [shared storage](docs/storage.md) for the forced writes in batched mode,
schema compatibility and the limits of per-file atomicity.

### Buttons and display

The SPI profiles use joystick center (GPIO13) for touch and KEY3 (GPIO16)
for USB ejection. Hold KEY3 to detach, then release it to reinsert the
device with fresh endpoints and cleared session state. KEY1 and KEY2 are
unassigned. [CCID touch-eject](docs/management.md#ccid-touch-eject) controls
only the card slot. Suspend and resume keep the same USB generation.

The `virtual-yubikey-sh1106-i2c.toml` profile drives a 128×64 SH1106 over
`/dev/i2c-1` and supports the Pi 3B `virtual-display --display=sh1106`
SDL target. Its GPIO5 supplies touch and GPIO26 controls reinsertion.

During a blocking touch prompt, the local `virtual-yubikey-touch` helper
can send a single `T` byte to the mode-0600 Unix datagram socket
`/run/virtual-yubikey/touch.sock`. The socket exists only for that wait.
U2F samples the button level directly. See the
[USB architecture guide](docs/usb-gadget-architecture.md) for display
timing, input handling and lifecycle details.

### USB request recovery

**FIDO HID.** A fragmented request expires after 500 ms without a valid
continuation. Its channel receives `ERR_MSG_TIMEOUT` and other channels
can proceed. Competing commands receive `ERR_CHANNEL_BUSY`. Stray
continuations do not disturb the active transaction.

During a CBOR touch wait, HID sends `KEEPALIVE(UP_NEEDED)` every 100 ms.
Long-running computations use `KEEPALIVE(PROCESSING)`. An active-channel
`CANCEL` ends a cancellable request with `KEEPALIVE_CANCEL` on the original
CBOR command. The worker never replies to `CANCEL` itself. An active-channel
`INIT` discards partial input or interrupts a pending wait or staged
computation and returns the synchronization reply. ClientPIN operates on
live state so cancellation cannot undo a retry or PIN change.
See [CTAP HID arbitration](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#usb-hid).

**CCID.** Separate threads handle bulk OUT, bulk IN and slot notifications.
While an APDU runs, the worker sends time extensions every 500 ms using
the original slot and sequence. To cancel, send the class control `ABORT`
and bulk `PC_to_RDR_Abort` (`72`) with the same slot and abort sequence.
The abort sequence can differ from the command sequence. The worker
interrupts touch waits and reports `CMD_ABORTED` (`FF`) for the interrupted
command and intervening requests. The matching pair clears unfinished
chains and replies and returns successful `RDR_to_PC_SlotStatus`.
Wait for that reply before issuing another command.

An applet calculation already underway can finish before the worker
acknowledges the abort. Cancellation suppresses its response payload and
preserves completed mutations. The selected applet stays active. If the bulk abort arrives first, the
worker allows 250 ms for its matching control request.
See [USB CCID 1.1, sections 5.3.1 and 6.1.13](https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf).

## Install as a service

Install the generic supervisor once as described in its README, then build this
repository in place. Choose `profiles/virtual-yubikey.toml` for the 240x240
ST7789 color display or `profiles/virtual-yubikey-sh1106-spi.toml` for the
128x64 SH1106 monochrome OLED. Copy the selected neutral profile to a temporary
file and set its
`command` and `run_as` fields to the worker's absolute path and dedicated
unprivileged service account; do not put machine-local paths into the checked-in
template.

```sh
cargo build --release --locked
sudo install -o root -g root -m 0755 target/release/virtual-yubikey-worker \
  /opt/usb-gadget-supervisor/virtual-yubikey-worker
cp profiles/virtual-yubikey.toml /tmp/virtual-yubikey.toml
editor /tmp/virtual-yubikey.toml
sudo install -o root -g root -m 0644 \
  /tmp/virtual-yubikey.toml \
  /opt/usb-gadget-supervisor/profiles/virtual-yubikey.toml
sudo /opt/usb-gadget-supervisor/usb-gadget-supervisor --check-profile \
  --profile /opt/usb-gadget-supervisor/profiles/virtual-yubikey.toml
sudo systemctl enable --now \
  usb-gadget-supervisor@virtual-yubikey.service
```

Use `/opt/usb-gadget-supervisor/virtual-yubikey-worker` for `worker.command`.
The service hides home directories. The profile and executable must have
root-owned parents without symlinks or group/other write access. Reinstall
the worker after each rebuild and restart the service. Reinstall the profile
when it changes.

The supervisor rejects a profile that is not a regular root-owned file. It
accepts a worker owned by root or its configured unprivileged user, but rejects
set-ID, world-writable, or unrelated-group-writable executables. Verify the
service and physical link with:

```sh
systemctl --no-pager --full status \
  usb-gadget-supervisor@virtual-yubikey.service
cat /sys/class/udc/fe980000.usb/state
```

With a data-capable host connection, the UDC state should be `configured`.

To run the installation manually, first stop the service and invoke the
supervisor with the installed profile:

```sh
sudo systemctl stop usb-gadget-supervisor@virtual-yubikey.service
sudo /opt/usb-gadget-supervisor/usb-gadget-supervisor \
  --profile /opt/usb-gadget-supervisor/profiles/virtual-yubikey.toml
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. Report
security-sensitive findings according to [SECURITY.md](SECURITY.md), not in a
public issue.

## Independence and trademarks

Project independence, trademarks, and identity-use restrictions are documented
in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md#standards-and-compatibility-names).

## License

This project is licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option.
