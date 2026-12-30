# PIV standards and compatibility boundary

The PIV applet is a YubiKey-compatible test implementation. It follows the PIV
card interface where that interface is exercised by YubiKey host software, but
it is not an issued federal PIV credential and does not claim NPIVP conformance.

The normative baseline is the current final set of publications:

- [FIPS 201-3](https://csrc.nist.gov/pubs/fips/201/3/final) defines the PIV
  credential and lifecycle;
- [NIST SP 800-73-5 Part 1](https://csrc.nist.gov/pubs/sp/800/73/pt1/5/final)
  defines the PIV namespace, data model, objects, and access rules;
- [NIST SP 800-73-5 Part 2](https://csrc.nist.gov/pubs/sp/800/73/pt2/5/final)
  defines the card command interface and PIV secure messaging; and
- [NIST SP 800-78-5](https://csrc.nist.gov/pubs/sp/800/78/5/final) defines
  algorithms, key sizes, and identifiers.

AES-128, AES-192, and AES-256 are standard algorithms for the PIV Card
Application Administration Key. 3TDEA is also permitted for cards expiring
through December 31, 2030, but is deprecated; cards expiring later use AES.
Management authentication uses the standard `GENERAL AUTHENTICATE` external or
mutual challenge-response flows. Changing the management key, retrieving
metadata, importing and moving keys, resetting the applet, and attestation use
Yubico-defined commands.

## Current implementation

| Area | Current behavior |
| --- | --- |
| Base card interface | `SELECT`, `GET DATA`, `VERIFY`, `CHANGE REFERENCE DATA`, `RESET RETRY COUNTER`, `GENERAL AUTHENTICATE`, `PUT DATA`, and `GENERATE ASYMMETRIC KEY PAIR` are implemented for the supported contact-interface profile. |
| Administration key | 3TDEA and AES-128/192/256 external and mutual authentication are implemented. A pending management challenge is continued only by `GENERAL AUTHENTICATE` to reference `9B`; any other APDU, or a wrong continuation, consumes the challenge and clears management authentication before normal command processing. A caller may safely relinquish authorization by starting an exchange and discarding the card response, leaving no value with which it can construct a valid continuation. The reset profile uses the YubiKey 5.7-and-later AES-192 default. |
| Data objects | The Discovery Object and the factory PIV attestation certificate (`5FFF01`) are built in. Other objects are management-authorized, persistent byte strings addressed by their PIV tag. The applet does not validate each object's internal PIV encoding. |
| PIN-protected object reads | `GET DATA` requires a verified PIN for fingerprints (`5FC103`), facial image (`5FC108`), printed information (`5FC109`), and iris images (`5FC121`). The pairing-code reference data (`5FC123`) is not PIN-protected by the contact-interface access rule. On-card biometric comparison and its OCC access path are not implemented. |
| Issued-card contents | Reset produces an unprovisioned YubiKey-compatible applet. It does not synthesize the mandatory CCC, CHUID, PIV Authentication certificate, Card Authentication certificate, fingerprint, facial-image, or Security Object contents of an issued PIV Card. Provisioning software may store these objects. |
| Authentication profiles | The local PIV PIN, PUK, and Administration Key are implemented. Global PIN, pairing-code verification, and on-card biometric comparison are not implemented. |
| PIV secure messaging | The NIST PIV Secure Messaging key (`04`), cipher suites, SM-AUTH, and Virtual Contact Interface are not implemented. The separate YubiKey/GlobalPlatform boundary implements SCP03 and SCP11a/b/c secure messaging around the selected PIV applet and the other selectable CCID applets. |
| Algorithms | RSA-2048/3072 and P-256/P-384 cover the applicable current PIV asymmetric profiles. RSA-1024, RSA-4096, Ed25519, and X25519 are YubiKey compatibility algorithms; ML-DSA-44/65/87, ML-KEM-512/768/1024, the concrete hybrid PQ/T KEMs, and RFC 10073 composite signatures are described below. |
| YubiKey attestation | The persistent `F9` key and certificate object `5FFF01` implement the Yubico `ATTEST` command for generated RSA, EC, Ed25519, ML-DSA, ML-KEM, concrete hybrid KEM, and Composite ML-DSA keys. Generated certificates copy their issuer and validity from `5FFF01`, use the target key as SubjectPublicKeyInfo, and carry the firmware, serial, PIN/touch-policy, and form-factor extensions. F9 may use RSA, EC, Ed25519, or ML-DSA; changing it refreshes the matching self-signed `5FFF01` certificate. PIV reset preserves the key and certificate. |

Ordinary PIV keys and certificate data objects have independent lifecycles.
Generating or importing a key replaces the key without deleting its existing
certificate. Host provisioning software must explicitly delete that certificate
or replace it with one matching the new public key. The `F9` attestation slot is
the documented exception: replacing its signing key refreshes `5FFF01` to match.

SP 800-73-5 Part 2, Section 2.4.2, requires an aborted or failed
authentication protocol to clear its credential's security-status indicator;
Appendix A.2 defines the two-command administration-key protocol. A later APDU
that is not a valid `GENERAL AUTHENTICATE` continuation for reference `9B`
therefore abandons that protocol and must clear the Administration Key status.
The resulting next-APDU behavior is also verified against YubiKey firmware
5.2.4 and 5.7.4. The standard's separate rollback rule for interrupted
`GENERAL AUTHENTICATE` APDU command chaining concerns a different transport
mechanism.

## PIN and touch policies

A key defaults to PIN `Always` in 9C, `Never` in 9E and `Once` elsewhere.
Touch defaults to `Never`. Omit a policy TLV to use its default. An explicit
zero is invalid. Touch `Always` needs a fresh press and `Cached` shares a
15-second cache across PIV slots only. The management key accepts touch
`Never` (`FF`) or `Always` (`FE`) at authentication, and rejects `Cached` (`FD`).

Successful PIN verification grants session access for `Once` and arms one
`Always` use. The next successful private operation in any slot consumes
that use. Other APDUs leave it armed. `VERIFY FF/80` clears PIN authorization
without clearing management authentication. Reselecting PIV preserves both.
Selecting another applet or starting SCP03/SCP11 clears both. Establishing
a secure channel leaves the selected AID unchanged.

The [USB worker](../README.md#usb-request-recovery) can interrupt a PIV
touch wait through the CCID abort pair. This transport operation is
separate from abandoning a management challenge with another APDU.

## Post-quantum PIV operations

Standalone ML-DSA and ML-KEM use the wire encodings in
[Yubico's Rust PIV client](https://github.com/Yubico/yubikey-manager/blob/1efbdce82fd4753a184cd7163e783505bc7d5997/crates/yubikit/src/piv.rs).
The hybrid and composite algorithms are virtual-card extensions.

| P1 algorithm ID | Key type | Operation |
| --- | --- | --- |
| `E2`, `E3`, `E4` | ML-DSA-44, -65, -87 | Sign `7C { 82 empty, [87 context], 81 message }`; return the raw signature in `7C { 82 signature }`. |
| `E5`, `E6`, `E7` | ML-KEM-512, -768, -1024 | Decapsulate the exact-length ciphertext supplied in `7C { 82 empty, 86 ciphertext }`; return the 32-byte shared secret in `7C { 82 secret }`. |
| `E8`, `E9`, `EA` | MLKEM768-P256, MLKEM768-X25519, MLKEM1024-P384 | Decapsulate the exact-length combined ciphertext supplied in `7C { 82 empty, 81 ciphertext }`; return the construction's 32-byte combined secret in `7C { 82 secret }`. |
| `EB`, `EC`, `ED`, `EE` | RFC 10073 MLDSA44/P256, MLDSA65/P384, MLDSA87/P384, MLDSA44/Ed25519 | Sign suite-fixed PH(M) with both components through `GENERAL AUTHENTICATE`; return one composite signature. |

`GENERATE ASYMMETRIC KEY PAIR` wraps the public key in `7F49`. Slot metadata
uses `04` for the same contents. The inner tag is `88` for ML-KEM and `87`
for ML-DSA, hybrid KEMs and composite signatures.

For standalone ML-DSA (`E2`–`E4`), YubiKit's
[`sign_external_mu`](https://github.com/Yubico/yubikey-manager/blob/1efbdce82fd4753a184cd7163e783505bc7d5997/crates/yubikit/src/piv.rs#L2169-L2190)
sends `7C { 82 empty, 88 μ }`. The 64-byte FIPS 204 representative already
binds the public key, domain, context and message. The applet cannot check
those inputs independently. It signs μ directly with fresh randomness by
default and returns `7C { 82 signature }`. The slot's PIN and touch policies
apply. Wrong lengths, duplicate fields, a separate message or context with
μ, and unknown fields including `8A` return `6A80`. For composite algorithms
(`EB`–`EE`), tag `88` carries the signing context. Hybrid KEMs and composite
signatures are outside the Rust client's PIV key-type list at the linked revision.

For pure ML-DSA the optional context in `87` precedes the message in `81`.
Contexts range from 0 to 255 bytes. The virtual card accepts an optional
one-byte hedging policy in `89` for message, external μ and composite signing.
Values `01`, `02` and `03` select hedge preferred, hedge required and
deterministic required respectively. External μ uses the randomized signer
unless deterministic signing is requested. Standard YubiKit requests omit
this option.

The pkcs11rs provider uses external μ for both pure and prehashed standalone
ML-DSA. With the raw verification key and `H(x) = SHAKE256(x, 64 bytes)`,
the two FIPS 204 representatives are

```text
Pure       μ = H(H(pk) || 00 || len(ctx) || ctx || message)
HashML-DSA μ = H(H(pk) || 01 || len(ctx) || ctx || DER(hash OID) || digest)
```

The provider streams pure signing and verification with bounded memory.
The applet signs only μ for these requests, regardless of message length.
Direct message signing remains available to YubiKit and other clients.

A PKCS #11 caller can supply a digest with generic `CKM_HASH_ML_DSA` or
let the host module hash message parts with a hash-specific mechanism. Both
paths send the same external μ request. Use matching provider and applet
versions for HashML-DSA and composite signing. Stored keys are unaffected.
The shared-core [published KAT suite](https://github.com/qpernil/software-key-core/blob/main/docs/known-answer-tests.md)
checks FIPS 203/204 across all three parameter sets. pkcs11rs embedded PIV
tests cover direct/multipart hash-specific calls and context boundaries.

PIN and touch policies apply to both operations. Key generation and persistent
restore are supported. The private `IMPORT KEY` command (`FE`, P1 = algorithm
ID, P2 = slot) accepts a 32-byte ML-DSA seed in `09` or a 64-byte ML-KEM
seed in `0A`. Extension tag `0B` accepts the expanded FIPS 204/203 private
key alone or alongside the corresponding seed. Expanded lengths are 2,560/4,032/4,896 bytes for
ML-DSA-44/65/87 and 1,632/2,400/3,168 bytes for ML-KEM-512/768/1024.
The existing `AA` PIN-policy and `AB` touch-policy TLVs are optional.
Duplicate components, malformed keys, and inconsistent seed/expanded pairs
are rejected before replacing a slot, using software-key-core validation.
Hybrid KEMs accept only tag `09` with their inseparable 32-byte seed. PKCS #8
is not a native APDU encoding.

The [YubiKit interoperability test](../crates/virtual-yubikey-core/tests/yubikit_piv.rs)
runs in the workspace test suite on Linux and macOS. To run just this test
from the repository root, use

```sh
cargo test --locked -p virtual-yubikey-core --test yubikit_piv
```

The test uses [`yubikit` 1.0.0-beta.1](https://crates.io/crates/yubikit/1.0.0-beta.1)
with PC/SC and HID disabled. The client requires firmware 6.0.0 or newer
for PQC generation and import, so the in-memory `DeviceProfile` reports
`[6, 0, 0]`. The default 5.8.0 profile remains usable with pkcs11rs, which
identifies virtual PQC support independently of version.

For all six parameter sets the test exercises generation, seed import,
metadata retrieval and private operations. It compares decapsulated secrets
and verifies pure ML-DSA signatures using both direct and external μ
requests. It also verifies SHA-256 HashML-DSA through external μ. Both modes
cover empty and 255-byte contexts. It also checks rejection of changed
messages and contexts. A separate OpenSSL check verified the 12 external-μ
signatures for generated and imported ML-DSA-44/65/87 keys and rejected
changed messages. The workspace test requires neither OpenSSL nor hardware.
These checks do not qualify physical firmware or USB transport.

Persistent keys retain the seed when available and otherwise the expanded
private encoding, inside the existing protected state record. Both forms
restore through the shared key code; existing seed records remain readable.
Import requires management-key authentication; use encrypted SCP03 or SCP11
secure messaging when private material must be confidential in transit, since
management authentication alone does not encrypt the import APDU. Imported user keys are not eligible for the
device-generated-key attestation claim.

Attestation certificates use the standard X.509 ML-DSA and ML-KEM
SubjectPublicKeyInfo encodings, and an ML-DSA F9 key signs certificates with a
standard ML-DSA signature algorithm identifier. An imported ML-DSA F9 key
gets a matching self-signed certificate and may issue virtual attestations;
that certificate alone does not establish hardware provenance. An ML-KEM key
can be an attested subject, not an attestation issuer.

The hybrid extension is pinned to
`draft-irtf-cfrg-concrete-hybrid-kems-04`, using the CG framework from
`draft-irtf-cfrg-hybrid-kems-12`, FIPS 203 ML-KEM, FIPS 202 SHAKE256 and
SHA3-256, SEC 1 uncompressed P-256/P-384 points, and RFC 7748 X25519. The
MLKEM768-X25519 instance is the X-Wing construction from
`draft-connolly-cfrg-xwing-kem-10`. Public encodings are `ek_PQ || ek_T` and
have lengths 1249, 1216, and 1665 bytes for `E8`, `E9`, and `EA` respectively.
Ciphertexts are `ct_PQ || ct_T` with lengths 1153, 1120, and 1665 bytes. The
private value is the draft's inseparable 32-byte seed; component private keys
are never selectable through standalone PIV algorithms.

`GENERATE ASYMMETRIC KEY PAIR` returns `7F49 { 87 combined-public-key }`.
`IMPORT KEY` accepts only tag `09` with the 32-byte seed. Imported keys cannot
be attested; generated keys use the existing `ATTEST` command. Their explicitly
private SubjectPublicKeyInfo OIDs are `1.3.6.1.4.1.41482.11.1`, `.11.2`, and
`.11.3` in algorithm order, with absent parameters and the raw combined public
key as the BIT STRING. Wrong ciphertext lengths return `6700`; malformed
traditional public values, algorithm/key mismatches, and unsupported field
layouts return `6A80` or `6A86` as applicable.

The Composite ML-DSA algorithms `EB`, `EC`, `ED`, and `EE` implement
RFC 10073's `id-MLDSA44-ECDSA-P256-SHA256`, `id-MLDSA65-ECDSA-P384-SHA512`,
`id-MLDSA87-ECDSA-P384-SHA512`, and `id-MLDSA44-Ed25519-SHA512`. The public
value concatenates the ML-DSA public key and either the uncompressed EC point
or the 32-byte Ed25519 public key. Generation and metadata return
`7F49 { 87 composite-public }`; public lengths are 1377, 2049, 2689, and 1344 bytes.
Import tag `09` contains the 32-byte ML-DSA seed followed by DER ECPrivateKey
with named curve present and publicKey absent, or the 32-byte Ed25519 seed.
The respective private lengths are 83, 96, 96, and 64 bytes. Persistence uses
the same validated representation, retaining typed keys in zeroizing storage.

Composite signing takes `7C { 82 empty, 81 PH(M) }`, with optional context
`88` and hedging `89` fields. The suite fixes PH(M) to SHA-256 (32 bytes)
for `EB` and SHA-512 (64 bytes) for `EC`, `ED`, and `EE`. The applet rejects
incorrect digest lengths and separate hash identifiers. Contexts are limited to
255 bytes. The applet constructs the RFC representative and performs both
private signatures internally, returning `7C { 82 composite-signature }`.
The signature contains fixed-width ML-DSA followed by variable-length DER ECDSA
or the 64-byte Ed25519 signature. Maximum lengths are 2492, 3413, 4731, and
2484 bytes. Hedging controls apply to ML-DSA. Verification requires both
components.

Generated composite keys can be attested using the standard SPKI OIDs
`1.3.6.1.5.5.7.6.40`, `.46`, `.49`, and `.39`. Imported keys cannot claim generated-key
attestation. Composite keys cannot serve as F9 attestation issuers. Tests cover
generation, private import, context-bound signing, digest length checks,
persistence and generated-key attestation. Shared-core tests use the published
RFC signatures, encodings and certificates; PKCS11RS runs the matching provider
matrix through APDUs.

ML-DSA signatures and PQC certificates can exceed one 3,072-byte CCID message.
The applet uses the shared APDU response and CCID chaining paths; consumers
must reassemble the complete response. The self-signed F9 certificate is a
virtual trust anchor, not a Yubico or production hardware attestation chain.

## Deliberate YubiKey compatibility behavior

The strict PIV Card Application PIN syntax is six to eight decimal digits.
YubiKey software and devices also accept non-decimal PIN values in the
eight-byte command field, and the upstream `yubico-piv-tool` API tests rely on
that behavior. This applet accepts the same values for compatibility. The PUK
is not a deviation: SP 800-73-5 permits any eight-byte binary PUK value.

The YubiKey also exposes algorithms, slots, policies, and administrative
commands outside the NIST PIV namespaces. These are implemented only where they
belong to the selected YubiKey firmware profile. The virtual USB personality is
contact-only, so the contactless access restrictions and YubiKey NFC behavior
are outside its transport surface.

The built-in F9 key and `5FFF01` certificate form a self-signed, explicitly
virtual test identity. They provide protocol-compatible attestation evidence
inside this emulator and do not chain to, impersonate, or carry the hardware
assurance of Yubico's PIV attestation roots.
