# Applet scope and qualification

## Current boundary

`virtual-yubikey-core` is the transport-neutral implementation of the logical
device. It owns the firmware profile, ISO 7816 routing, installed applets, and
persistent applet state. The USB worker exposes that core through FIDO HID and
CCID. The `pkcs11rs` `embedded-virtual-yubikey` feature calls the same core
through configurable in-process CCID readers. Management is implicit for
identity, while PIV, FIDO2, OpenPGP, OATH, YubiHSM Auth, and Issuer Security Domain
are independently enabled and published through the ordinary CCID slot path.

The core currently implements:

- Management identity, independent USB and NFC application settings, configuration
  locks and shared HID/CCID persistence; see [Management](management.md);
- U2F registration/authentication/version, wrapped handles, shared HID/CCID
  routing and durable global counters; see [U2F](u2f.md);
- FIDO2 registration, assertions, PIN and credential management, resident
  credentials, PPUAT, and `previewSign`;
- PIV discovery, authentication, objects, certificates, key lifecycle, signing,
  raw RSA operations, ECDH, Ed25519, and X25519;
- [YKOATH](oath.md) persistent HOTP/TOTP with SHA1/SHA256/SHA512, password
  authentication, touch policy, continuation and SCP integration;
- YubiHSM Auth symmetric and asymmetric credentials, retry policy, touch,
  SCP03 session derivation, and SCP11 key agreement;
- Issuer Security Domain discovery, factory SCP03 keys, a persistent
  certificate-backed SCP11b card identity, authenticated key/certificate/CA
  administration, and shared SCP03/SCP11a/b/c secure messaging around selectable
  CCID applets; and
- OpenPGP discovery, PIN lifecycle, persistent keys and certificates, RSA/ECC/
  Ed25519/X25519 operations, touch and factory reset.

Yubico OTP, biometric verification and NFC transport are outside the
implemented scope. [Management](management.md) exposes NFC configuration
over USB and can request re-enumeration with FIDO, CCID or both interfaces.

The active priorities are:

1. keep all implemented applets and secure messaging aligned across core, USB, and
   `pkcs11rs` tests;
2. qualify the implemented applets against real host tools over USB;
3. qualify Issuer Security Domain administration and SCP11a/c provisioning
   with public host tools, including failure and recovery workflows; and
4. qualify OpenPGP key lifecycle and authentication with public CCID tools.

HID support is added when an applet or real client requires it. CCID remains the
primary transport for PIV, OATH, YubiHSM Auth, Issuer SD, and OpenPGP.

## Future extension — Yubico OTP

[Issue #12](https://github.com/qpernil/virtual-yubikey/issues/12) requests
access to the two OTP slots through PC/SC. Keep the slots separate from the
[OATH credential store](oath.md). Share slot configuration, access codes,
counters and touch policy across transports in the logical device.

Start with the smart card commands used by YubiKit's `YubiOtpSession`.
Compare SELECT, status, serial number, slot programming, updates, swaps,
deletion and HMAC-SHA1 challenge-response with a test YubiKey. Check failed
access codes, cancellation, the [Management timeout](management.md) and
persistence across restart. Verify which commands work over USB CCID with
the OTP keyboard interface disabled before deciding how to advertise OTP
in Management and USB descriptors.

Qualify NDEF configuration separately from reading a record over NFC.
For USB HID, distinguish programming and challenge-response reports from
keyboard output. Test short and long touches, Yubico OTP, HOTP and static
passwords with a controlled input sink before enabling keyboard output.

## Future extension — virtual NFC reader over PC/SC

Offer a mode in which the host sees a contactless PC/SC reader with the
virtual YubiKey presented to it. Keep the existing direct USB device mode.
Reuse the same logical key, serial number, credentials, counters and applet
implementations. Model a tap and removal independently of attaching or
detaching the reader. This would let host software exercise its NFC path
without a radio.

Before deciding which behavior to share, compare the same operations over
USB and a physical NFC reader with matching YubiKey firmware.

- Check how clients identify the reader and card from PC/SC attributes and
  the ATR, and compare APDU length limits, chaining and CTAP keepalives.
- Apply the NFC application mask and restriction state to the contactless
  path. Check discovery and SELECT responses, permitted Management writes,
  PIV contactless access rules and secure messaging requirements.
- Determine when presenting the key satisfies user presence, which operations
  still require touch or a PIN, and what happens to authorization, touch
  caches and secure channels on removal and re-presentation.
- Distinguish reader power, the card entering the RF field and USB power to
  the key. Attaching a USB reader alone should not clear the key's NFC
  restriction.

Use a physical NFC reader and a test YubiKey for the reference runs. Record
the reader model, ATR, firmware and tool versions. List readers with
`ykman list --readers`. Use `ykman --reader "<reader>"` with `info`,
`config nfc --list`, `openpgp info`, `piv info` and `fido info`. Compare with explicit
USB selection by serial. Include Yubico Authenticator and YubiKit where
available, distinguishing client-side filtering from card responses.

In YubiKey Manager 5.9.2, the [PC/SC adapter](https://github.com/Yubico/yubikey-manager/blob/5.9.2/ykman/pcsc/__init__.py)
uses the reader name for device discovery and the ATR for the open connection.
Both need to indicate contactless operation. The [restriction check](https://github.com/Yubico/yubikey-manager/blob/5.9.2/ykman/util.py)
reads an NDEF record. Check what a restricted key exposes before modeling that
case as a missing card or an applet error.

### APDU limits to qualify

[YubiKit 5.9.2](https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/core/smartcard/__init__.py)
selects short APDUs for NFC. For firmware 5.8.0 its USB extended formatter
allows up to 3,062 bytes **including** APDU framing. An in-memory OpenPGP
PUT DATA and GET DATA check with the same core and both client transport
settings round-tripped 254, 255, 256 and 512 bytes. For the 512-byte write
USB sent one 519-byte command. NFC sent three commands with 255, 255 and 2
data bytes, setting the CLA chaining bit on the first two. Both clients
read two 256-byte chunks using status `6100` and GET RESPONSE.

Those measurements describe client framing. Measure the reader and card
limits separately before imposing a transport limit in the emulator.

- Record PC/SC maximum input and maximum APDU data properties, advertised
  card capabilities, and actual command and response lengths. Test short and
  extended encodings around the boundaries, including short `Le=00`, with
  and without secure messaging. Distinguish a local rejection, a reader
  error and a card status word.
- Check short command chaining, `61xx` continuation, applet-specific response
  commands and cancellation on removal. Compare the [YubiKit CTAP adapter](https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/core/fido.py)
  handling of `9100` keepalives and NFCCTAP_GETRESPONSE with the physical key.

Verify both modes with the same host workflows and keep transport-specific
differences explicit in tests. Advertising NFC settings alone does not
exercise the contactless path.

## Integration pattern

Applet behavior is developed as transport-neutral APDU or CTAP behavior in the
core. Each feature is then exercised at three boundaries:

1. direct protocol vectors against `virtual-yubikey-core`;
2. FIDO HID or CCID transport tests in the USB worker; and
3. full-cycle PKCS #11 tests through configured `pkcs11rs` embedded virtual YubiKeys,
   plus direct host-side protocol tests where applicable.

Capability advertisements derive from installed handlers so the Management
application and USB profile do not promise unavailable behavior. Shared
protocol code stays in the core; transport lifecycle and PKCS #11 policy remain
in their owning projects.

## Cryptographic boundary

`software-key-core` owns protocol-neutral cryptographic behavior shared by the
provider and emulators: key serialization, public projection, signing and
verification, RSA encodings, ML-DSA policy, symmetric operations, ECDH, and
ARKG-P256 derivation. It composes established upstream cryptographic crates.

Applet, USB, and PKCS #11 identifiers and policy remain in their protocol
layers. Direct RustCrypto dev-dependencies are appropriate in protocol tests
when they independently verify an encoded signature or public key; production
cryptography continues to flow through `software-key-core`.

Role-neutral secure-channel calculations belong in focused shared modules when
both sides require byte-identical behavior. These include:

- SCP03 derivation, cryptograms, padding, counters, and MAC chaining;
- SCP11 key agreement, receipts, transcripts, and variants;
- certificate-chain encoding, parsing, verification, and trust anchors; and
- common GlobalPlatform TLV and key/certificate formats.

Callers retain their own key stores, randomness, trust policy, session state,
persistence, transport, and error mapping.

The content-addressed token-generation and cross-token fingerprint model is
specified separately in [`future-storage-model.md`](future-storage-model.md).
FIDO, PIV, OpenPGP, OATH, YubiHSM Auth, Management, and Security Domain use
the same independent, atomically replaced versioned files in every device form, managed by the
[shared storage runtime](storage.md).

## Issuer SD and secure channels

`pkcs11rs` owns host-side SCP03 and SCP11, host trust policy, and Issuer SD
administration clients. `virtual-yubikey-core` owns the corresponding card-side
state and policy. The card-side secure-messaging layer handles SCP03
`INITIALIZE UPDATE`/`EXTERNAL AUTHENTICATE`, SCP11b `INTERNAL AUTHENTICATE`,
SCP11a/c certificate upload and `EXTERNAL AUTHENTICATE`,
command authentication and decryption, response encryption and authentication,
and long command/response reassembly. It is below applet dispatch, so the same
channel semantics apply to every selectable CCID applet.

The factory Security Domain exposes the published YubiKey SCP03 key set at KVN
`FF` and a generated, persistent P-256 SCP11b identity at KID `13`, KVN `1`.
Its certificate store uses the conventional issuer-to-leaf order expected by
`libykpiv`; the final certificate carries the card key. The virtual certificate
chain identifies this project and does not chain to a Yubico trust anchor.
Hosts must explicitly configure the virtual card's CA certificate. In pkcs11rs,
`scp11.sd_intermediate_bundle` supplies any missing card-side intermediates;
it cannot introduce additional roots and is separate from the OCE host chain.
Factory YubiKey validation uses the embedded Yubico root and published
intermediates through the portable certificate-policy validator. The worker uses
the published `certval` 0.2 release candidate through `software-key-core`; its
workspace requires no OCSP dependency override.

SCP11b authenticates the card to the host but does not authenticate the
off-card entity. It therefore provides protected applet traffic without
granting privileged Security Domain administration. SCP03 is OCE-authenticated.
SCP11a/c require an explicit card-side OCE trust store and certificate-chain
validation before they can authorize the same administrative operations.

## Applet priorities

### FIDO

- Preserve the qualified U2F registration/authentication and negative controls
  over HID and CCID, shared counters, and worker-restart persistence; see
  [U2F](u2f.md#qualification). Browser WebAuthn creation/authentication, physical
  touch, polling and indication expiry pass for U2F. Separate FIDO2 browser runs
  cover PIN entry, creation/authentication, touch timeout and cancellation. Use
  the [browser fixture](fido-browser-test.md) to repeat these checks.
- Extend live USB qualification to reset invalidation; the in-process
  independent-client fixture covers that behavior. These results do not
  constitute FIDO certification.

- Keep registration, credential management, resident credentials, PPUAT, and
  `previewSign` covered through core, USB HID, and PKCS #11 tests.
- Keep certificate-backed packed attestation for ordinary and nested previewSign
  registrations covered, including persistence and complete CTAPHID response
  limits for every credential algorithm. See [FIDO attestation](../README.md#fido-attestation).
- Keep CTAPHID cancellation and `UP_NEEDED`/`PROCESSING` keepalives covered
  for touch-gated and computationally expensive operations.
- Preserve explicit state versions and fail closed on unsupported or corrupt
  state.
- Extend real-client USB qualification as behavior changes.

### PIV

- Keep discovery and metadata, persistent objects and certificates, PIN/PUK and
  management authentication, retries and reset, RSA and EC key lifecycle,
  signing, raw RSA operations, ECDH, Ed25519, X25519, ML-DSA signing, ML-KEM
  decapsulation, seed/expanded/combined standalone PQC private-key import and
  persistence, PIN-protected object reads, and PIV attestation covered in the
  core. Keep malformed and inconsistent imports atomic and use shared key
  validation. Hybrid KEMs retain their inseparable seed format.
- Pass representative `yubico-piv-tool` workflows over USB CCID and preserve
  their transcripts as transport regression tests.
- Qualify [CCID cancellation](../README.md#usb-request-recovery) with physical
  host drivers and add biometric policy events.
- Keep the `pkcs11rs` adapter and its full-cycle tests running against the
  shared core.

### YubiHSM Auth

- Keep symmetric and P-256 credentials, management and credential retries,
  touch policy, SCP03 session derivation, and SCP11 agreement covered in the
  core.
- Preserve independent applet state and common ISO 7816 command/response
  chaining.
- Qualify the CCID path with `ykman`, the `pkcs11rs` YubiHSM Auth client, and
  a physical YubiHSM.
- Keep `pkcs11rs` mock-device tests running against the shared core.

### Issuer Security Domain

- Keep factory SCP03, persistent SCP11b provisioning, certificate discovery,
  protected command/response vectors, and all-applet dispatch covered in the
  core and provider.
- Keep authenticated SCP03 key rotation and SCP11 key, certificate, issuer,
  allowlist, and deletion operations covered through persisted state roundtrips.
- Keep SCP11a/c explicit OCE trust, certificate validation, and negative
  authorization tests aligned with the shared validator.
- Qualify public-tool provisioning and key-blocking factory reset. Preserve
  durable attempt counters, successful-authentication recovery, and applet isolation.
- Exercise both `yubico-piv-tool --enc` and `pkcs11rs` secure-channel workflows
  through real USB CCID.

### OpenPGP

- Preserve the implemented [OpenPGP card model](openpgp.md), persistent key and
  credential state, access conditions, algorithms, and touch behavior.
- Preserve successful live USB CCID qualification with GnuPG card discovery
  and `gpg-card list`; extend qualification to provisioning and private operations
  with GnuPG and yubikey-manager.
- Add optional KDF, AES PSO and Yubico attestation only with matching capability
  advertisements and independent interoperability tests.

### OATH

- Preserve the [YKOATH protocol and pkcs11rs mapping](oath.md), RFC vectors for
  all three hashes, password and touch policy, persistent counters, and protected
  continuation across SCP03 and SCP11a/b/c.
- Qualify live USB CCID with pkcs11rs and public OATH tools. Embedded protocol
  and PKCS #11 validation do not qualify physical USB or NFC interaction.
