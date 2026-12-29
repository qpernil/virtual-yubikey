# PKCS #11 reuse boundary

## Decision

Keep `virtual-yubikey` and `pkcs11rs` as separate Git repositories. The Pi
gadget must not depend on the complete PKCS #11 provider. The transport-neutral
`virtual-yubikey-core` crate therefore lives in this repository. Reusable
device behavior is implemented in the core and exercised over standalone, USB,
and in-process CCID paths. `pkcs11rs` uses `virtual-yubikey-core` through its
optional `embedded-virtual-yubikey` feature. Runtime configuration can create
one or more embedded virtual YubiKeys through `embedded.yubikeys`, each with
Management identity and any implemented PKCS #11 applet explicitly enabled. Those applets pass through the
ordinary pkcs11rs CCID discovery and slot-construction path.

CI builds an embedded virtual YubiKey with `--no-default-features`, compiling
out native USB, HID, and PC/SC support while retaining the ordinary CCID controller. A
feature-enabled build without that flag makes configured embedded virtual
YubiKeys additive to external hardware. Devices are ephemeral by default; persistent
virtual YubiKeys use an ID-scoped directory under pkcs11rs token storage and
the same [per-applet files, loader, lock and writer](storage.md) as USB workers.

Shared-core protocol changes apply to embedded builds through the sibling
checkout. pkcs11rs CI clones the current default branch of each first-party
dependency, including this repository's `main`, into the same sibling layout.
The repositories' applet contracts, manifests and lockfiles are maintained
together. Joystick polling, blink scheduling, blocking touch deadlines and HID
cancellation are USB-worker responsibilities. The embedded
CCID connector calls the core directly and provides no physical-presence
handler, so its tests do not qualify those USB interactions.

Protocol-neutral software key operations live in the independent sibling
`software-key-core` repository. Both this workspace and `pkcs11rs` consume the
same working tree through dependency-by-path, so neither device emulation nor
the PKCS #11 provider owns the shared implementation.

The Linux device layers remain split across the gadget projects. The generic
supervisor owns ConfigFS, the FunctionFS mount and `ep0`, UDC lifecycle,
privilege separation, and systemd integration. This repository owns CTAPHID,
CCID framing, direct FunctionFS data-endpoint I/O, and device behavior. PC/SC,
CryptoTokenKit, PKCS #11 slots, and provider policy remain in `pkcs11rs`.
The default USB layout exposes both CCID and FIDO HID because Yubico Authenticator uses
HID for FIDO operations even when the same physical device has a CCID interface.
The physical USB CCID reader also exposes the FIDO2 applet alongside Management,
PIV, OpenPGP, OATH, YubiHSM Auth, and Issuer SD. HID and CCID route FIDO requests to one
authoritative authenticator state and one shared Management configuration. U2F uses HID MSG or the same CCID FIDO AID;
its wrapped handles are not discoverable PKCS #11 objects. Runtime FIDO callbacks
receive `FidoProtocol` to distinguish CTAP2 status/CBOR responses from U2F
data/ISO-status responses. `pkcs11rs` should normally use HID or its
direct-USB connector for FIDO and CCID for the smart-card applets, matching
ordinary host-tool behavior, while CCID remains available for FIDO qualification
and secure-messaging coverage.

## Host ownership and command lifetime

Reader ownership belongs to the host, not the virtual firmware. For USB CCID,
pkcs11rs retains an exclusive desktop PC/SC connection; on iOS it retains a
sensitive CryptoTokenKit smart-card session. Its local operation guard covers
the APDUs of one device-backed PKCS #11 call, while the selected applet and
live SCP channel can be reused across calls. Another applet selection or
connection loss invalidates that transport state. Recreating SCP does not
resubmit an applet PIN or restore lost applet authorization.
The provider retains the SELECT response only for the active applet and reuses
it for selection metadata. An actual SELECT replaces that response and the
live channel. Public Issuer SD certificate bundles are shared with SCP11 setup
for the same connection and are validated against the configured trust policy.

The USB worker does not enforce PC/SC process ownership. Other host clients
must establish their own ownership and authentication policy. In-process
embedded virtual YubiKeys use the same applet/SCP controller without a native
PC/SC connection. See [pkcs11rs operation granularity](https://github.com/qpernil/pkcs11rs/blob/master/docs/ccid.md#applet-state-and-operation-granularity)
and [its ownership boundary](https://github.com/qpernil/pkcs11rs/blob/master/docs/ccid.md#pcsc-ownership-and-external-daemons).

## Shared APDU definitions

The dependency-free [`yubikey-apdu`](../crates/yubikey-apdu/README.md) crate
supplies one ISO wire codec and applet-owned `ApduSpec` definitions to both
pkcs11rs and the card core. Host applet clients and card applet handlers use
the same CLA/INS, P1/P2 constraints, envelope lengths, and response policies.
The generic codec and ISO fragmentation preserve command parameters. TLV
contents, supported keys/algorithms, authorization and state transitions remain
with the corresponding implementation. A definition does not imply that every
card profile supports the command. PKCS #11 errors remain host-owned.

## Current boundary

| Component | Responsibility |
| --- | --- |
| `yubikey-apdu` | ISO command/response wire framing and applet-owned envelope specifications used by host and card |
| `virtual-yubikey-core` | Firmware profile, ISO 7816 transport state, applet selection, Management, FIDO U2F/CTAP2, PIV, OpenPGP, OATH, YubiHSM Auth, Issuer Security Domain, shared SCP03/SCP11 secure messaging, persistent USB capability configuration, and logical device state |
| `software-key-core::post_quantum` | Raw ML-DSA parameter sets, seeds, public keys, contexts, verification, and deterministic/required/preferred randomization policy |
| `software-key-core::rsa_signing` | Raw RSA, PKCS #1 v1.5 payload/digest signing, and PSS with independent message hash, MGF1 hash, and salt length |
| `software-key-core::software_signing` | Protocol-neutral ECDSA, Ed25519, RSA-profile, and ML-DSA keys, signing, verification, RSA CRT reconstruction, and compact private-key serialization |
| `software-key-core::software_key_agreement` | Raw ECDH for any compatible RustCrypto short-Weierstrass curve, persistent X25519 keys, public projection, serialization, contributory key agreement, and shared-secret handling |
| `software-key-core::software_symmetric` | AES block, ECB/CBC, CMAC, CCM, KWP, and Yubico OTP AEAD operations |
| `software-key-core::secure_channel` | SCP03-style KDF, cryptograms and padding plus X9.63 and Yubico password KDFs; callers retain sessions, counters, and framing |
| `software-key-core::arkg` | ARKG-P256 public derivation, authenticated tickets, and matching private-scalar derivation; previewSign retains COSE/CBOR and device seed state |
| `usb-gadget-supervisor` | ConfigFS, FunctionFS publication and `ep0`, UDC lifecycle, resource capabilities, privilege separation, and systemd integration |
| `virtual-yubikey` binary | Native USB personality, direct FunctionFS data endpoints, CTAPHID, CCID, display/input policy, and diagnostics |
| `pkcs11rs` embedded virtual YubiKeys | Implement the provider's internal connector trait and exercise configured core applets through normal Management discovery and PKCS #11 slot construction without USB or PC/SC |

```text
virtual-yubikey USB HID/CCID ----> virtual-yubikey-core <---- pkcs11rs embedded virtual YubiKeys
                                      |
                                      v
                                 software-key-core <---- pkcs11rs software backend
```

The core does not depend on either top-level application. This avoids a cycle
and keeps standalone Pi builds reproducible.

The reusable crypto modules contain no COSE, CTAP, USB, PKCS #11 mechanism,
object, authorization, or error-code types. FIDO maps COSE identifiers and DER
signature encoding around them. PreviewSign derives a temporary ordinary
P-256 key and uses the same signing and DER-encoding routine as other FIDO
keys; it supplies a precomputed digest instead of an assertion message.
`pkcs11rs` maps mechanisms, attributes, and
`CKR_*` results around the same raw operations.

The general RSA layer covers raw signatures, caller-controlled PKCS #1 v1.5
payloads, SHA-1/SHA-2/SHA-3 DigestInfo encodings, and PSS configurations whose
MGF digest differs from the message digest. The higher-level WebAuthn profiles
select only the combinations advertised by their COSE algorithms.

## Integration sequence

1. Freeze successful Management SELECT/device-info and FIDO SELECT/GetInfo
   transcripts from macOS PC/SC, iOS CryptoTokenKit, Yubico Authenticator, and
   `pkcs11rs` as conformance fixtures.
2. Run the core's FIDO, PIN, credential-management and `previewSign`
   registration/signing tests through the standalone logical device.
3. Exercise FIDO through the Pi's USB HID and CCID transports and Management,
   PIV, OpenPGP, OATH, YubiHSM Auth, and Issuer Security Domain through CCID, including
   shared GlobalPlatform secure messaging.
4. Keep the `pkcs11rs` embedded YubiKey tests running against the core for every
   configured applet, including OpenPGP key lifecycle and persistence, Security
   Domain administration, and full-cycle FIDO and PIV post-quantum coverage.
5. Keep ML-DSA, overlapping ECDSA, and RSA software operations in `pkcs11rs`
   routed through the neutral APIs, retaining PKCS-specific mechanism parsing.
6. Use the documented sibling checkout set and workspace path dependencies
   during coordinated development.

Applet status and the secure-channel direction are described in
[`applet-roadmap.md`](applet-roadmap.md).
The future persistence and PKCS #11 key-fingerprint model is specified in
[`future-storage-model.md`](future-storage-model.md).

## Acceptance criteria

- The gadget remains a small root supervisor plus unprivileged protocol worker.
- `pkcs11rs` and the gadget generate identical Management and CTAP values from
  shared types rather than copied constants.
- Capability advertisements are derived from installed emulator handlers.
- `cargo build --release --locked` works from the documented sibling checkout
  set on Linux.

An independently relocatable checkout requires versioned crate releases or Git
dependencies pinned to exact revisions. That packaging boundary is separate
from the coordinated sibling layout used by the current projects and CI.
