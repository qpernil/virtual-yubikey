# Device configuration over USB

Hostnames and device/account identifiers below are illustrative; replace them with your own configured values.

Management exposes independent USB and NFC application masks. Installed
applets determine the supported capabilities. Each transport starts with
all its supported applications enabled. Both masks are configurable over
USB. Only the USB mask controls live connections. The NFC fields model
configuration for host tools without providing a contactless transport.

CTAP2 GetInfo reports the same firmware as Management over HID and CCID.
The unsigned `firmwareVersion` field (`0x0E`) packs the major, minor and
patch bytes in that order. Firmware 5.8.0 gives `0x050800` (329728).

U2F (`0002`) and FIDO2/CTAP2 (`0200`) are independently configurable. The
transport-neutral profile also has separate `u2f` and `fido2` installation flags.
Either protocol keeps the shared FIDO AID selectable; disabling both rejects
FIDO SELECT. Disabled U2F commands and disabled CTAP2 APDUs return `6D00`.
An already-selected application whose entire capability is disabled rejects
commands with `6985`. HID rejects disabled MSG/CBOR commands with
`CTAPHID_ERROR/INVALID_CMD`. INIT advertises CBOR only when FIDO2 is enabled and
sets NMSG when U2F is disabled. CTAP2 GetInfo includes `U2F_V2` only while U2F
is enabled and Always UV is off. [Always UV](u2f.md#persistence-and-reset)
blocks U2F registration and authentication independently of the USB mask.
CTAP2 assertions of existing U2F handles remain available through the enabled
CTAP2 protocol subject to its verification policy.

The worker's HID and CCID transports share one Management state. A write through
either transport affects both. OpenPGP, PIV and YubiHSM Auth capability bits also
govern their CCID application availability. Management and the configured Issuer
Security Domain remain administrative access paths. The CCID capability (`0004`)
is a fixed protocol bit. The enabled applications determine whether the
worker publishes a CCID interface. Unsupported capability bits are masked out.

Disabling an application preserves its credentials, wrapping keys, certificates
and counters. Re-enabling restores access to that state. USB capability changes
invalidate connection authorization and secure messaging on the next card
command; the shared FIDO authenticator also invalidates its connection state
before its next enabled operation. Disabling U2F does not reset its global counter.

## Management protocol

| Operation | CCID Management applet | FIDO HID |
| --- | --- | --- |
| Read configuration | `00 1D <page> 00` | Vendor command `42` with one-byte page |
| Write configuration | `00 1C 00 00` | Vendor command `43` |

Both transports use the same one-byte total length followed by one-byte-tag,
one-byte-length TLVs. Page zero reports serial, firmware, form factor, supported
and enabled USB and NFC capabilities, timeouts, device flags, NFC restriction
and lock status. Other pages are rejected. The writable fields are listed below.

| Tag | Value | Behavior |
| --- | --- | --- |
| `03` | Two-byte big-endian mask | Replace enabled USB applications |
| `0A` | 16-byte code | Set the configuration lock; all-zero code removes it |
| `0B` | 16-byte code | Authorize this transaction with the existing lock code |
| `0C` | Empty | Invalidate authorization and request USB re-enumeration after the reply |
| `06` | Two-byte big-endian seconds | CCID auto-eject timeout, default 0 (disabled) |
| `07` | One byte, seconds | OTP challenge-response timeout, default 15 |
| `08` | One byte | USB remote wakeup (`40`) and touch-eject (`80`), default 0 |
| `0E` | Two-byte big-endian mask | Replace enabled NFC applications, including zero to disable all |
| `17` | `01` | Restrict NFC until the next USB insertion, firmware 5.7 or later |

Malformed, duplicate, unknown or unsupported settings fail atomically. A locked
configuration requires its correct unlock code in the same write transaction,
regardless of TLV order. Unlocking grants no authorization for a later command.
SCP03/SCP11 can protect CCID Management writes; those channels do not bypass the
configuration lock. The stored lock is a domain- and serial-bound SHA-256 verifier;
the supplied 16-byte code is not retained. Verifier-input copies use zeroizing
storage, Management Debug output omits it, and CCID configuration-write payloads
are omitted from trace logs.

Typical host commands are:

```sh
ykman config usb --disable U2F
ykman config usb --enable U2F
ykman config usb --disable FIDO2
ykman config usb --enable FIDO2
```

These U2F/FIDO2 commands are protocol-compatible client commands; their deployed
USB qualification remains separate from the in-process client tests below.
OATH enablement is qualified on the gadget-host USB worker with YubiKey Manager
5.9.2 and the explicit virtual serial:

```sh
ykman --device 12345678 config usb --disable oath --force
ykman --device 12345678 config usb --enable oath --force
```

Disabling OATH makes the application unavailable to the host; re-enabling it
restores access to the same six persistent smoke credentials. The enabled mask
also survives worker restart. See [OATH qualification](oath.md#verification-and-limits).

## NFC settings

The default profile identifies as a YubiKey 5 NFC in YubiKit 5.9.2.
Tag `0D` reports the installed application bits without the USB CCID bit.
Unsupported bits in tag `0E` are masked out. The restriction flag is
independent of the enabled mask and survives CCID power commands, applet
selection, suspend, resume and Management reboot. KEY3 reinsertion or
loading the device from storage clears the restriction.

```sh
ykman --device 12345678 config nfc --list
ykman --device 12345678 config nfc --disable PIV --force
ykman --device 12345678 config nfc --enable PIV --force
ykman --device 12345678 config nfc --restrict --force
```

These commands exercise configuration, including lock enforcement. See the
[virtual NFC reader proposal](applet-roadmap.md#future-extension--virtual-nfc-reader-over-pcsc)
for contactless qualification.

## CCID touch-eject

The worker applies touch-eject only when both USB FIDO protocols are disabled.
In this mode the card starts absent. Press the joystick center to insert it
or eject it again. A press consumed by an applet presence prompt does not
toggle the slot. KEY3 controls the entire USB device independently.

A nonzero auto-eject timeout starts at card insertion. Power-on and completed
CCID transfers restart the inactivity interval. Slot-status polls do not.
Ejection clears volatile card authorization and pending APDU state. Re-enabling
a USB FIDO protocol or disabling touch-eject restores normal card presence.
HID Management remains available while the slot is empty only if the
current USB layout still includes HID. With CCID alone, press the joystick
to insert the card before issuing Management commands.

The worker stores the OTP timeout and remote-wakeup flag for readback.
It has no OTP challenge-response application and does not signal USB remote
wakeup. Neither setting changes applet touch deadlines.

## Persistence and transport limits

`management-<serial>.cbor` schema version 2 stores both enabled masks, the
timeouts, device flags and configuration-lock verifier. Version 1 retains
its USB mask and lock and uses factory defaults for the other fields.
Missing files initialize with factory enablement
only after existing applet records validate. Whole-device snapshots include
Management from version 3 and OATH from version 4. Versions 1–2 load with
factory enablement and preserve existing applet images. USB and embedded hosts force configuration
writes to durable storage before returning success, including in batched mode.
Configuration writes do not rewrite credential files.

## USB re-enumeration

Settings apply immediately to subsequent commands. The worker derives its
USB descriptors from the current enabled mask at startup, on KEY3 reinsertion
and after an accepted Management reboot (`0C 00`) over CCID or FIDO HID.
A write without that tag keeps the live descriptors until the next attachment.
Embedded devices have no USB generation to replace.

| Enabled USB applications | PID | Interfaces |
| --- | --- | --- |
| At least one FIDO and one smart-card application | `0406` | FIDO HID 0, CCID 1 |
| U2F or FIDO2 only, or both | `0402` | FIDO HID 0 |
| OATH, PIV, OpenPGP or YubiHSM Auth with neither FIDO protocol | `0404` | CCID 0 |
| All applications disabled | `0404` | CCID 0 for Management recovery |

The worker persists changes and finishes the originating IN transfer before
requesting replacement, even when the new mask removes that interface.
A reboot with no settings change also requests a fresh generation. Rejected
writes and cancelled replies do not trigger a detach. If the reply is lost,
the committed settings can still take effect at the next insertion.

The supervisor unbinds, quiesces the old endpoints and supplies fresh ones
to the same worker. It waits for at least 250 ms of detachment before rebinding.
Clients must reopen the device using its Management serial. The replacement
clears connection state and preserves the temporary FIDO PIN block, original
authenticator-reset deadline and NFC restriction. KEY3 reinsertion starts a
new power cycle.

## Verification

The process harness exercises all three USB layouts, reboot-only writes,
rejected replacements, Management recovery, HID and CCID readback, NFC
restriction across software reboot and reinsertion, persistent settings
across restart, manual and automatic card ejection and applet touch priority. YubiKey Manager 5.9.2 with an in-memory
smart-card connection identified the model as YubiKey 5 NFC, accepted all
three USB settings, and listed, disabled and re-enabled PIV over NFC while
USB PIV stayed enabled. After `config nfc --restrict`, `info` reported NFC
as restricted.

Tests cover all four U2F/FIDO2 combinations, installation masks, live HID INIT
and command routing, identical HID/CCID reports, preservation of a registered
U2F handle and counter, malformed/unsupported transactions, configuration locks,
whole-device migration, and durable shared-storage restoration. SCP03 and
SCP11a/c tests cover protected configuration writes. Independent Yubikit
`ManagementSession` and `python-fido2` clients exercise writes over both
Management bindings, capability reports, protocol availability, lock enforcement,
persistence restoration, and successful authentication with the original U2F
handle after re-enabling it.

References:

- [Device flag activation conditions](https://docs.yubico.com/yesdk/yubikey-api/Yubico.YubiKey.DeviceFlags.html)
- [Yubico device configuration reference](https://developers.yubico.com/yubikey-manager/Config_Reference.html)
- [Yubico ManagementSession implementation](https://developers.yubico.com/yubikey-manager/API_Documentation/_modules/yubikit/management.html)
- [ykman config commands](https://docs.yubico.com/software/yubikey/tools/ykman/Config_Commands.html)
