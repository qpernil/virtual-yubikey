//! Shared Management capability configuration for every transport of one device.
use crate::{
    Applet, CAPABILITY_CCID, CAPABILITY_FIDO2, CAPABILITY_HSMAUTH, CAPABILITY_OPENPGP,
    CAPABILITY_PIV, CAPABILITY_U2F, DeviceProfile, push_tlv,
};
use std::sync::{Arc, Mutex, MutexGuard};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const FLAG_REMOTE_WAKEUP: u8 = 0x40;
const FLAG_EJECT: u8 = 0x80;
const DEVICE_FLAGS: u8 = FLAG_REMOTE_WAKEUP | FLAG_EJECT;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Settings {
    auto_eject: u16,
    challenge_response: u8,
    flags: u8,
    nfc_enabled: u16,
}

impl Settings {
    fn factory(profile: &DeviceProfile) -> Self {
        Self {
            auto_eject: 0,
            challenge_response: 15,
            flags: 0,
            nfc_enabled: profile.nfc_supported_capabilities(),
        }
    }
}

#[derive(Clone)]
pub struct Management {
    profile: DeviceProfile,
    state: Arc<Mutex<State>>,
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct State {
    enabled: u16,
    settings: Settings,
    nfc_restricted: bool,
    lock_verifier: Option<[u8; 32]>,
    dirty: bool,
    revision: u64,
}
impl std::fmt::Debug for Management {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Management")
            .field("serial", &self.profile.serial)
            .finish_non_exhaustive()
    }
}
impl State {
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }
    pub(crate) fn u2f_enabled(&self) -> bool {
        self.enabled & CAPABILITY_U2F != 0
    }
    pub(crate) fn fido2_enabled(&self) -> bool {
        self.enabled & CAPABILITY_FIDO2 != 0
    }
}
impl Management {
    pub(crate) fn exchange_apdu(
        &self,
        command: &crate::CommandApdu<'_>,
        reboot: &mut bool,
    ) -> crate::ResponseApdu {
        use crate::ResponseApdu;
        let spec = match yubikey_apdu::find(yubikey_apdu::management::COMMANDS, command) {
            Ok(spec) => spec,
            Err(error) => return ResponseApdu::status(error.status()),
        };
        let result = if command.ins == yubikey_apdu::management::READ_INFO.ins {
            self.read_config(command.p1)
        } else {
            self.write_config_with_reboot(command.data)
                .map(|requested| {
                    *reboot |= requested;
                    Vec::new()
                })
        };
        match result {
            Ok(data) => ResponseApdu::success(data).checked(spec),
            Err(status) => ResponseApdu::status(status),
        }
    }
    pub fn new(profile: DeviceProfile) -> Self {
        let enabled = profile.usb_supported_capabilities();
        let settings = Settings::factory(&profile);
        Self {
            profile,
            state: Arc::new(Mutex::new(State {
                enabled,
                settings,
                nfc_restricted: false,
                lock_verifier: None,
                dirty: false,
                revision: 0,
            })),
        }
    }
    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, State>, u16> {
        self.state.lock().map_err(|_| 0x6f00)
    }
    pub(crate) fn revision(&self) -> Result<u64, u16> {
        Ok(self.lock()?.revision)
    }
    pub(super) fn firmware(&self) -> [u8; 3] {
        self.profile.firmware
    }
    pub fn usb_supported_capabilities(&self) -> u16 {
        self.profile.usb_supported_capabilities()
    }
    pub fn usb_enabled_capabilities(&self) -> Result<u16, u16> {
        Ok(self.lock()?.enabled)
    }
    /// USB interface groups for the next insertion, from a single mask snapshot.
    /// Management stays accessible over CCID even with every application disabled.
    pub fn usb_interface_groups(&self) -> Result<(bool, bool), u16> {
        let enabled = self.usb_enabled_capabilities()?;
        let fido = enabled & (CAPABILITY_U2F | CAPABILITY_FIDO2) != 0;
        let card = enabled
            & (CAPABILITY_OPENPGP | CAPABILITY_PIV | crate::CAPABILITY_OATH | CAPABILITY_HSMAUTH)
            != 0;
        Ok((fido, card || !fido))
    }

    /// The restriction lasts until the next USB insertion, independently of
    /// the persistent NFC application mask and ordinary card resets.
    pub fn usb_power_on(&self) {
        if let Ok(mut state) = self.lock() {
            state.nfc_restricted = false;
        }
    }

    /// Some(0) selects manual insertion/ejection without an automatic timeout.
    pub fn ccid_touch_eject(&self) -> Result<Option<u16>, u16> {
        let state = self.lock()?;
        Ok((state.settings.flags & FLAG_EJECT != 0
            && !state.u2f_enabled()
            && !state.fido2_enabled())
        .then_some(state.settings.auto_eject))
    }

    pub fn applet_enabled(&self, applet: Applet) -> bool {
        if !self.profile.applets.contains(applet) {
            return false;
        }
        let bit = match applet {
            Applet::Management | Applet::IssuerSecurityDomain => return true,
            Applet::Piv => CAPABILITY_PIV,
            Applet::OpenPgp => CAPABILITY_OPENPGP,
            Applet::HsmAuth => CAPABILITY_HSMAUTH,
            Applet::Oath => crate::CAPABILITY_OATH,
            Applet::Fido2 => CAPABILITY_U2F | CAPABILITY_FIDO2,
        };
        self.usb_enabled_capabilities()
            .is_ok_and(|mask| mask & bit != 0)
    }
    pub fn u2f_enabled(&self) -> bool {
        self.lock().is_ok_and(|state| state.u2f_enabled())
    }
    pub fn fido2_enabled(&self) -> bool {
        self.lock().is_ok_and(|state| state.fido2_enabled())
    }
    pub fn read_config(&self, page: u8) -> Result<Vec<u8>, u16> {
        if page != 0 {
            return Err(0x6a86);
        }
        let state = self.lock()?;
        let mut body = Vec::new();
        push_tlv(
            &mut body,
            1,
            &self.usb_supported_capabilities().to_be_bytes(),
        );
        push_tlv(&mut body, 2, &self.profile.serial.to_be_bytes());
        push_tlv(&mut body, 3, &state.enabled.to_be_bytes());
        push_tlv(&mut body, 4, &[self.profile.form_factor]);
        push_tlv(&mut body, 5, &self.profile.firmware);
        push_tlv(&mut body, 6, &state.settings.auto_eject.to_be_bytes());
        push_tlv(&mut body, 7, &[state.settings.challenge_response]);
        push_tlv(&mut body, 8, &[state.settings.flags]);
        push_tlv(&mut body, 10, &[u8::from(state.lock_verifier.is_some())]);
        push_tlv(
            &mut body,
            0x0d,
            &self.profile.nfc_supported_capabilities().to_be_bytes(),
        );
        push_tlv(&mut body, 0x0e, &state.settings.nfc_enabled.to_be_bytes());
        if self.profile.firmware >= [5, 7, 0] {
            push_tlv(&mut body, 0x17, &[u8::from(state.nfc_restricted)]);
        }
        let mut response = vec![body.len() as u8];
        response.extend_from_slice(&body);
        Ok(response)
    }
    fn verifier(&self, code: &[u8]) -> [u8; 32] {
        let mut input = Zeroizing::new(b"virtual-yubikey.management-lock.v1".to_vec());
        input.extend_from_slice(&self.profile.serial.to_be_bytes());
        input.extend_from_slice(code);
        software_key_core::digest::HashAlgorithm::Sha256
            .digest(&input)
            .try_into()
            .expect("SHA256 length")
    }
    /// Apply one complete Yubico length-prefixed TLV transaction. Unknown or
    /// unsupported settings fail atomically; configuration lock codes are never retained.
    pub fn write_config(&self, encoded: &[u8]) -> Result<(), u16> {
        self.write_config_with_reboot(encoded).map(|_| ())
    }

    /// Return the reboot request to the transport that must acknowledge this
    /// write. A shared "pending reboot" flag could be consumed by another link.
    pub fn write_config_with_reboot(&self, encoded: &[u8]) -> Result<bool, u16> {
        let Some((&length, body)) = encoded.split_first() else {
            return Err(0x6a80);
        };
        if usize::from(length) != body.len() {
            return Err(0x6a80);
        }
        let mut seen = [false; 256];
        let mut position = 0;
        let mut reboot = false;
        let mut state = self.lock()?;
        let mut updated = state.clone();
        let mut new_lock = None;
        let mut unlock = None;
        while position < body.len() {
            let header = body.get(position..position + 2).ok_or(0x6a80u16)?;
            let tag = header[0];
            let size = usize::from(header[1]);
            position += 2;
            let value = body.get(position..position + size).ok_or(0x6a80u16)?;
            position += size;
            if std::mem::replace(&mut seen[usize::from(tag)], true) {
                return Err(0x6a80);
            }
            match (tag, value) {
                (3, [hi, lo]) => {
                    let mask = u16::from_be_bytes([*hi, *lo]);
                    updated.enabled = (mask | CAPABILITY_CCID) & self.usb_supported_capabilities();
                }
                (6, [hi, lo]) => updated.settings.auto_eject = u16::from_be_bytes([*hi, *lo]),
                (7, [seconds]) => updated.settings.challenge_response = *seconds,
                (8, [flags]) if flags & !DEVICE_FLAGS == 0 => updated.settings.flags = *flags,
                (0x0e, [hi, lo]) => {
                    updated.settings.nfc_enabled =
                        u16::from_be_bytes([*hi, *lo]) & self.profile.nfc_supported_capabilities();
                }
                (0x17, [1]) if self.profile.firmware >= [5, 7, 0] => updated.nfc_restricted = true,
                (10, code) if code.len() == 16 => new_lock = Some(code),
                (11, code) if code.len() == 16 => unlock = Some(code),
                (12, []) => reboot = true,
                _ => return Err(0x6a80),
            }
        }
        if let Some(verifier) = state.lock_verifier {
            let code = unlock.ok_or(0x6982u16)?;
            if !bool::from(verifier.ct_eq(&self.verifier(code))) {
                return Err(0x6982);
            }
        }
        if let Some(code) = new_lock {
            updated.lock_verifier = if code == [0; 16] {
                None
            } else {
                Some(self.verifier(code))
            };
        }
        if updated.enabled != state.enabled || reboot {
            updated.revision = state.revision.checked_add(1).ok_or(0x6f00u16)?;
        }
        if updated.enabled != state.enabled
            || updated.lock_verifier != state.lock_verifier
            || updated.settings != state.settings
        {
            updated.dirty = true;
        }
        *state = updated;
        Ok(reboot)
    }
    pub fn take_persistent_change(&self) -> bool {
        self.lock()
            .is_ok_and(|mut state| std::mem::take(&mut state.dirty))
    }
    pub fn persistent_state(&self) -> Result<Vec<u8>, &'static str> {
        let state = self.lock().map_err(|_| "Management state lock poisoned")?;
        crate::cbor::encode_state(|encoder| {
            encoder
                .map(5)?
                .u8(1)?
                .u8(2)?
                .u8(2)?
                .u32(self.profile.serial)?
                .u8(3)?
                .u16(state.enabled)?
                .u8(4)?
                .bytes(state.lock_verifier.as_ref().map_or(&[], |v| v.as_slice()))?
                .u8(5)?
                .array(4)?
                .u16(state.settings.auto_eject)?
                .u8(state.settings.challenge_response)?
                .u8(state.settings.flags)?
                .u16(state.settings.nfc_enabled)?;
            Ok(())
        })
    }
    pub fn from_persistent_state(
        profile: DeviceProfile,
        encoded: &[u8],
    ) -> Result<Self, &'static str> {
        let mut decoder = minicbor::Decoder::new(encoded);
        let count = decoder
            .map()
            .map_err(|_| "invalid Management state")?
            .ok_or("indefinite Management state")?;
        let mut version = None;
        let mut serial = None;
        let mut enabled = None;
        let mut verifier = None;
        let mut settings = None;
        for _ in 0..count {
            match decoder.u8().map_err(|_| "invalid Management field")? {
                1 if version.is_none() => {
                    version = Some(decoder.u8().map_err(|_| "invalid Management version")?)
                }
                2 if serial.is_none() => {
                    serial = Some(decoder.u32().map_err(|_| "invalid Management serial")?)
                }
                3 if enabled.is_none() => {
                    enabled = Some(
                        decoder
                            .u16()
                            .map_err(|_| "invalid Management capabilities")?,
                    )
                }
                4 if verifier.is_none() => {
                    verifier = Some(
                        decoder
                            .bytes()
                            .map_err(|_| "invalid Management lock")?
                            .to_vec(),
                    )
                }
                5 if settings.is_none() => {
                    if decoder.array().ok() != Some(Some(4)) {
                        return Err("invalid Management settings");
                    }
                    let auto_eject = decoder.u16().map_err(|_| "invalid auto-eject timeout")?;
                    let challenge_response = decoder
                        .u8()
                        .map_err(|_| "invalid challenge-response timeout")?;
                    let flags = decoder.u8().map_err(|_| "invalid device flags")?;
                    if flags & !DEVICE_FLAGS != 0 {
                        return Err("unsupported device flags");
                    }
                    let nfc_enabled = decoder.u16().map_err(|_| "invalid NFC mask")?
                        & profile.nfc_supported_capabilities();
                    settings = Some(Settings {
                        auto_eject,
                        challenge_response,
                        flags,
                        nfc_enabled,
                    });
                }
                _ => return Err("unknown or duplicate Management field"),
            }
        }
        if decoder.position() != encoded.len() || serial != Some(profile.serial) {
            return Err("invalid Management identity or version");
        }
        let settings = match (version, settings) {
            (Some(1), None) => Settings::factory(&profile),
            (Some(2), Some(settings)) => settings,
            _ => return Err("invalid Management settings or version"),
        };
        let mask = enabled.ok_or("missing Management capabilities")?;
        let verifier = match verifier.ok_or("missing Management lock")?.as_slice() {
            [] => None,
            value if value.len() == 32 => Some(value.try_into().unwrap()),
            _ => return Err("invalid Management lock length"),
        };
        let supported = profile.usb_supported_capabilities();
        Ok(Self {
            profile,
            state: Arc::new(Mutex::new(State {
                enabled: (mask | CAPABILITY_CCID) & supported,
                settings,
                nfc_restricted: false,
                lock_verifier: verifier,
                dirty: false,
                revision: 0,
            })),
        })
    }
}

#[cfg(test)]
mod tests;
