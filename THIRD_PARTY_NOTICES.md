# Third-party notices

## Standards and compatibility names

This project implements public FIDO, WebAuthn, CCID, PIV, ISO 7816, OpenPGP,
and GlobalPlatform interfaces, including publicly documented Yubico Management,
YubiHSM Auth, Security Domain and secure-messaging extensions. Specification names,
command identifiers, AIDs, status values, and other protocol identifiers are
used for interoperability.

Yubico and YubiKey are registered trademarks of Yubico AB. Their names are
used descriptively to identify compatible protocols and products. This
independent project is not affiliated with, sponsored by, or endorsed by Yubico.

The local development profile uses Yubico's USB VID/PID for controlled, local
compatibility testing. Those identifiers are not assigned to this project.
Use of that identity for redistributed, manufactured, or commercial devices
requires permission from the VID and trademark owner; this repository grants
no such permission. Host-visible compatibility identity and inferred model
names do not establish product origin. See [USB identity](README.md#usb-identity)
for the descriptor rationale and host-tool naming behavior.

## Rust dependencies

The exact dependency graph is recorded in `Cargo.lock`. Dependencies are
obtained from crates.io and retain their own copyright and license notices.
The locked graph includes MIT, Apache-2.0, BSD, BlueOak-1.0.0, Unicode-3.0,
and compatible license combinations. The Linux worker also links the sibling
MIT OR Apache-2.0 `display-backends` crate. The PIV interoperability
test uses Yubico's Apache-2.0 [`yubikit`](https://crates.io/crates/yubikit)
crate as a development dependency. The worker and core library have no
runtime dependency on it. No Yubico source is vendored.

Redistributors should preserve applicable dependency notices and regenerate a
license inventory from the exact locked dependency graph used for their build.

## Product display image

The YubiKey product image and YubiKey marks in `assets/` belong to Yubico. They
were obtained from Yubico's public product-media CDN and are not licensed under
this repository's software licenses. See `assets/README.md` for the exact
source and derived-frame description.
