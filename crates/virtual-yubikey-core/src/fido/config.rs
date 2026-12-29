//! CTAP 2.1 §6.11 authenticatorConfig. The command and credential management
//! share a CBOR envelope, but authenticate different messages and permissions.
use super::*;
use crate::fido_attestation::Identity;

const ENABLE_ENTERPRISE: u8 = 1;
const TOGGLE_ALWAYS_UV: u8 = 2;
const SET_MIN_PIN: u8 = 3;
pub(super) const MAX_RP_IDS: u8 = 1;
// Version 8 records can contain lists written with the original eight-RP limit.
const MAX_STORED_RP_IDS: u8 = 8;
const DEFAULT_MIN_PIN: u8 = 4;

#[derive(Clone)]
pub(super) struct Policy {
    pub always_uv: bool,
    pub min_pin: u8,
    pub force_change: bool,
    pub min_pin_rps: Vec<String>,
    pub enterprise: Option<Identity>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            always_uv: false,
            min_pin: DEFAULT_MIN_PIN,
            force_change: false,
            min_pin_rps: Vec::new(),
            enterprise: None,
        }
    }
}

impl Policy {
    pub(super) fn encode(
        &self,
        encoder: &mut Encoder<Vec<u8>>,
    ) -> Result<(), crate::cbor::StateError> {
        encoder
            .array(5)?
            .bool(self.always_uv)?
            .u8(self.min_pin)?
            .bool(self.force_change)?
            .encode(&self.min_pin_rps)?;
        encode_identity(encoder, self.enterprise.as_ref())
    }

    pub(super) fn decode(decoder: &mut minicbor::Decoder<'_>) -> Result<Self, &'static str> {
        let error = "invalid persistent FIDO policy";
        if decoder.array().map_err(|_| error)? != Some(5) {
            return Err(error);
        }
        let always_uv = decoder.bool().map_err(|_| error)?;
        let min_pin = decoder.u8().map_err(|_| error)?;
        if !(DEFAULT_MIN_PIN..=63).contains(&min_pin) {
            return Err(error);
        }
        let force_change = decoder.bool().map_err(|_| error)?;
        let min_pin_rps = read_rps(decoder, MAX_STORED_RP_IDS).map_err(|_| error)?;
        let enterprise = decode_identity(decoder)?;
        Ok(Self {
            always_uv,
            min_pin,
            force_change,
            min_pin_rps,
            enterprise,
        })
    }
}

fn read_rps(decoder: &mut minicbor::Decoder<'_>, limit: u8) -> Result<Vec<String>, u8> {
    let count = decoder
        .array()
        .ok()
        .flatten()
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    if count > u64::from(limit) {
        return Err(CTAP2_ERR_KEY_STORE_FULL);
    }
    (0..count)
        .map(|_| {
            let rp = decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
            if rp.is_empty() || rp.len() > 253 {
                return Err(CTAP1_ERR_INVALID_PARAMETER);
            }
            Ok(rp.to_owned())
        })
        .collect()
}

fn set_min_pin(state: &mut FidoState, params: &[u8]) -> Result<(), u8> {
    let mut decoder = minicbor::Decoder::new(params);
    let mut length = None;
    let mut rps = None;
    let mut force = None;
    for _ in 0..decoder.map().ok().flatten().ok_or(CTAP2_ERR_INVALID_CBOR)? {
        match decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            1 if length.is_none() => {
                length = Some(decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?)
            }
            2 if rps.is_none() => rps = Some(read_rps(&mut decoder, MAX_RP_IDS)?),
            3 if force.is_none() => {
                force = Some(decoder.bool().map_err(|_| CTAP2_ERR_INVALID_CBOR)?)
            }
            1..=3 => return Err(CTAP2_ERR_INVALID_CBOR),
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    let length = length.unwrap_or(state.policy.min_pin);
    if !(state.policy.min_pin..=63).contains(&length) {
        return Err(CTAP2_ERR_PIN_POLICY_VIOLATION);
    }
    let force = force.unwrap_or(false);
    if force && state.pin.is_none() {
        return Err(CTAP2_ERR_PIN_NOT_SET);
    }
    let too_short = state.pin.as_ref().is_some_and(|pin| {
        std::str::from_utf8(pin).map_or(true, |text| text.chars().count() < usize::from(length))
    });
    if force || too_short {
        state.invalidate_pin_tokens().map_err(|_| CTAP2_ERR_OTHER)?;
        state.policy.force_change = true;
    }
    state.policy.min_pin = length;
    if let Some(rps) = rps.filter(|list| !list.is_empty()) {
        state.policy.min_pin_rps = rps;
    }
    Ok(())
}

pub(super) fn configure(state: &mut FidoState, payload: &[u8]) -> Result<(), u8> {
    if !state.permissioned_pin_uv_auth_tokens {
        return Err(CTAP1_ERR_INVALID_COMMAND);
    }
    let request = decode_subcommand(payload)?;
    if !matches!(
        request.subcommand,
        ENABLE_ENTERPRISE | TOGGLE_ALWAYS_UV | SET_MIN_PIN
    ) {
        return Err(CTAP1_ERR_INVALID_PARAMETER);
    }
    // Before setting a PIN, a platform can undo Always UV even when it is on.
    if state.pin.is_some() || (state.policy.always_uv && request.subcommand != TOGGLE_ALWAYS_UV) {
        let auth = request.auth.as_deref().ok_or(CTAP2_ERR_PUAT_REQUIRED)?;
        let protocol = request.protocol.ok_or(CTAP2_ERR_MISSING_PARAMETER)?;
        if !state.pin_uv_auth_protocols.contains(&protocol) {
            return Err(CTAP1_ERR_INVALID_PARAMETER);
        }
        let mut message = vec![0xff; 32];
        message.extend_from_slice(&[AUTHENTICATOR_CONFIG, request.subcommand]);
        message.extend_from_slice(request.parameters.as_deref().unwrap_or_default());
        let token = state
            .operation_token
            .as_mut()
            .ok_or(CTAP2_ERR_PIN_AUTH_INVALID)?;
        if token.permissions & ACFG == 0 || !token.verify(protocol, &message, Some(auth)) {
            return Err(CTAP2_ERR_PIN_AUTH_INVALID);
        }
    }
    match request.subcommand {
        ENABLE_ENTERPRISE => {
            if state.policy.enterprise.is_none() {
                if !state.enterprise_attestation {
                    return Err(CTAP1_ERR_INVALID_PARAMETER);
                }
                state.policy.enterprise = Some(Identity::generate().map_err(|_| CTAP2_ERR_OTHER)?);
            }
        }
        TOGGLE_ALWAYS_UV => state.policy.always_uv = !state.policy.always_uv,
        SET_MIN_PIN => set_min_pin(
            state,
            request
                .parameters
                .as_deref()
                .ok_or(CTAP2_ERR_MISSING_PARAMETER)?,
        )?,
        _ => unreachable!(),
    }
    state.persistent_change = true;
    Ok(())
}
