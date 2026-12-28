# FIDO U2F / CTAP1

Hostnames and device/account identifiers below are illustrative; replace them with your own configured values.

The FIDO application implements U2F `REGISTER` (`01`), `AUTHENTICATE` (`02`),
and `VERSION` (`03`) alongside CTAP2. While enabled it reports `U2F_V2` in CTAP2 GetInfo and
publishes separate supported and enabled U2F/FIDO2 capability bits through
Management. The profile has independent `u2f` and `fido2` installation flags;
[Management configuration](management.md) controls persistent USB enablement.
Disabling either protocol preserves its credentials. NFC is not implemented.

## Transports and presence

USB HID carries U2F APDUs in `CTAPHID_MSG` on the existing FIDO interface.
INIT advertises CBOR support while FIDO2 is enabled and clears `CAPABILITY_NMSG`
while U2F is enabled. Both command and
response fragmentation use the ordinary 64-byte HID reports. CTAP2 continues
using `CTAPHID_CBOR`; no separate HID interface is needed.

CCID selects the same FIDO AID, `A0000006472F0001`, and carries U2F APDUs directly.
Short and extended APDUs, ISO command chaining and GET RESPONSE use the common
card router. The FIDO decoder also accepts the explicit zero-length extended
data field used by `python-fido2` for VERSION. SCP03/SCP11 can protect these commands through that router.
The USB CCID layout matches the read-only SELECT/VERSION/GetInfo probes of a
physical YubiKey 5.8.0. A physical 5.7.4 accepted U2F over HID but rejected the
FIDO AID over USB CCID. The emulator has no NFC transport.

REGISTER accepts P1 `00` and the P1 `03` form used by the tested Chrome/macOS
WebAuthn client; both require physical presence. Authentication with control byte
`03` also requires physical
presence. Each eligible USB request samples the joystick's current pressed state
once and returns `6985` promptly when released, allowing ordinary CTAP1 client
polling. A held button authorizes the operation; a press and release entirely
between polls supplies no authorization. U2F does not wait for a future touch,
cache touch events, or use the touch-event IPC intended for blocking applet waits.
It does not send CTAP2 keepalive messages.

The first untouched presence-required poll starts the 384 ms on / 384 ms off
indication. Further eligible polls extend its expiry without restarting the blink
phase. It ends when a presence-authorized operation succeeds, after 768 ms without
another eligible poll, or on USB suspend/disconnect or worker shutdown. A press
between polls does not stop it. Command-activity flashes are suppressed during
the indication; it does not hold an operation lock or retain authorization.

Check-only (`07`) validates the handle
and AppID and returns `6985` for a match, without signing, touching or advancing
the counter. An invalid handle returns `6A80` before a presence request.
Control byte `08` permits signing without presence and accurately reports the
presence bit in the signed response. U2F does not use the CTAP2 PIN or PIN tokens.

HID and CCID use one operation coordinator, presence service and persistent
FIDO state. A busy U2F runtime returns `6985`; CTAP2 uses its channel-busy status.
Blocking touch waits and instantaneous U2F samples share the physical-sensor lock.
The U2F indication does not reserve the sensor between calls.

The worker's debug-level `u2f poll` diagnostics report the APDU instruction and
control byte,
request-arrival offset from a process-local monotonic epoch, response latency
(in microseconds), and returned status word. They contain no request or response
payloads. Per-poll instrumentation is disabled at the default `info` level,
including timestamp collection; enable it explicitly with `--log-level debug`.
Indication lifecycle events remain at `info`. Arrival differences measure the client's observed polling interval;
subtracting the preceding response latency gives its delay between retries.
A browser WebAuthn test can force this path with a U2F-only USB configuration:
disable FIDO2 through Management for the test and restore the configuration
afterward. Credential creation must permit non-discoverable credentials and
must not require user verification.

## Wrapped credentials

U2F has no discoverable credentials or per-registration records. Each
registration generates a fresh random P-256 private key and returns a 64-byte
handle. The server supplies that handle on subsequent authentication requests.

The handle format is local to this emulator:

| Bytes | Content |
| --- | --- |
| 0–3 | `55 32 46 01`: format identifier and version |
| 4–15 | Fresh random 12-byte CCM nonce |
| 16–47 | Encrypted 32-byte P-256 private scalar |
| 48–63 | 16-byte CCM authentication tag |

AES-256-CCM authenticates a fixed protocol domain, format identifier and
32-byte AppID hash as associated data. The random 256-bit wrapping key is
created lazily, persisted with the FIDO applet, and independent of the serial
number. Modified handles, wrong AppIDs, and another device's handles fail
validation. Private scalars and the retained wrapping key use zeroizing storage;
Debug output excludes them. Handles are opaque credential identifiers; they
are not interchangeable with physical YubiKey handles.

Registration includes the uncompressed P-256 public key, the shared FIDO
attestation certificate and a DER ES256 signature over the U2F registration
message. Authentication returns presence, a big-endian global counter and a DER
ES256 signature over `AppID hash || presence || counter || challenge hash`.
The counter advances only for signing, is shared across U2F credentials and
transports, and fails closed at exhaustion. A global counter can reveal signing
activity across credentials, as allowed by U2F.

CTAP2 GetAssertion can use a U2F handle in an explicit allow list when the RP ID
hash matches its AppID hash. Normal CTAP2 PIN/token authorization remains in
force when requested. CTAP2 assertions with `up=false` clear the signed UP flag;
PIN verification controls the independent UV flag. U2F handles also participate in CTAP2 exclusion-list
checks. They cannot be discovered or listed by credential management. CTAP1
cannot exercise CTAP2-created credentials, and vendor-specific U2F commands,
including legacy FIPS PIN commands, are unsupported.

## Persistence and reset

FIDO CBOR schema version 8 retains the wrapping key and global counter alongside
PIN state, CTAP2 credentials, protection policies and attestation identities.
Versions 6 and 7 preserve existing U2F handles and counters during migration.
Versions 2–5 initialize U2F material lazily. Malformed or incomplete wrapping-key
or counter fields in versions 6–8 fail restoration.
There is no per-credential growth in the persistent image for U2F registration.

With [Always UV](../README.md#fido-credential-protection-and-configuration)
enabled, CTAP2 GetInfo omits `U2F_V2` and U2F REGISTER and AUTHENTICATE return
`6986` before waiting for touch. Disabling Always UV restores access to
existing handles without changing the Management capability mask.

The USB worker flushes wrapping-key and signature-counter changes before
acknowledging successful U2F operations in both immediate and batched persistence
modes, including CTAP2 assertions of U2F handles. Embedded hosts flush FIDO mutations using their existing persistence path.

CTAP2 authenticatorReset requires a fresh touch and acceptance within ten seconds
of the current power cycle. A successful reset clears CTAP2 credentials and PIN
state, invalidates every U2F handle by discarding the wrapping key, and resets the
U2F counter. The next U2F registration creates fresh random wrapping material.
The FIDO attestation identity remains stable. Management enablement and its
configuration lock are separate device state and survive FIDO reset. Connection resets and applet
selection do not extend the reset window or invalidate handles. An explicit
administrative replacement of the FIDO state file also discards its credentials.

## Qualification

Core tests independently verify registration attestation and authentication
signatures, all authentication controls, AppID isolation, modification of every
handle byte, device isolation, persistence migration, restart, reset,
non-discoverability, exclusion lists, and counter exhaustion. Worker tests cover
multi-report HID requests/responses, shared HID/CCID credentials and counters,
short-APDU response chaining, and fresh-presence enforcement. SCP03 and SCP11a/c
tests cover protected U2F VERSION alongside protected CTAP2 GetInfo.

An independent `python-fido2` client verifies registration attestation,
authentication signatures, a 64-byte handle, persistence restoration with a
monotonic counter, CTAP2 assertion of the same handle, AppID rejection, and reset
invalidation against an in-process authenticator fixture.

Live USB host qualification with `python-fido2` covers registration and verified
attestation, authentication signatures, fresh-touch rejection, check-only and
no-presence controls, wrong AppIDs, and modification of every handle byte. The
deployed gadget passes these checks over HID and CCID, shares credentials and
counters between the transports, supports CTAP2 assertions of U2F handles, and
preserves handles and counters across a worker restart. Other applet state is
unchanged by the qualification. USB U2F presence qualification uses the physical
joystick: its level must be pressed during an eligible poll. The touch-event IPC
applies to blocking applet waits and does not authorize U2F requests. No-touch
polling on the physical 5.8.0 returns `6985` on both transports throughout a 40-second host loop; median
response times are 5.4 ms over HID and 1.7 ms over CCID. These are individual
poll latencies, not a device-side deadline for the entire user interaction. A physical YubiKey 5.8.0 passes
the registration, authentication, and negative-control baseline over both HID
and CCID with physical touches. These checks do not constitute FIDO certification.

### Browser polling and indication

Use the checked-in [browser fixture and manual procedure](fido-browser-test.md)
to repeat these checks and separately qualify CTAP2.

Chrome 155.0.8059.40 on macOS 27.0.1 successfully creates and authenticates a
non-discoverable ES256 credential on the gadget-host USB gadget using WebAuthn at
`localhost`. FIDO2 is disabled during U2F qualification and both protocols are
restored afterward. Payload-free worker diagnostics identify REGISTER and
AUTHENTICATE with control byte `03` and measure the following medians:

| Request | Arrival interval | Untouched response latency |
| --- | --- | --- |
| REGISTER | 212 ms | 33–34 µs |
| AUTHENTICATE | 216 ms | 166 µs |

These intervals describe this browser/OS stack. The worker adds no touch wait to
the retry loop. During an untouched registration, 326 polls keep one continuous
384 ms on / 384 ms off indication. Cancelling the native browser dialog ends
polling; the indication expires 768 ms after the final response. The requested
WebAuthn timeout of 30 seconds does not end that native U2F interaction: polling
continues for approximately 69 seconds until the dialog is explicitly cancelled.

Physical joystick touches complete both registration and authentication and
clear the indication on success. The browser reports a 64-byte credential ID.
The user confirms a steady blink followed by a stop. These browser checks verify
interoperation and physical presence; independent signature verification is
covered by the client and core tests described above.

A non-discoverable WebAuthn request with user verification discouraged can also
use U2F while both protocols are enabled. To qualify CTAP2 separately, disable
U2F temporarily and confirm CBOR commands in the worker diagnostics; do not infer
the protocol from the page title or API name.

References:

- [U2F raw message formats](https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html)
- [U2F NFC APDU binding](https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-nfc-protocol-v1.2-ps-20170411.html)
- [Yubico's wrapped-key design](https://developers.yubico.com/U2F/Protocol_details/Key_generation.html)
