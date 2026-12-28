//! CTAP 2.1 applet state and commands, including the previewSign extension.

use crate::{
    FidoConfiguration, FidoCredentialAlgorithm,
    crypto::{AES_BLOCK_SIZE, Direction, aes_cbc},
};
use minicbor::Encoder;
#[cfg(test)]
use software_key_core::{
    post_quantum,
    software_signing::{SignatureScheme, ecdsa_signature_from_der},
};
use software_key_core::{
    software_key_agreement::derive_with_signing_key,
    software_signing::{EcCurve, EdwardsCurve, KeyKind, SoftwarePublicKey, SoftwareSigningKey},
};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};
mod config;
mod token;
pub(crate) mod u2f;
use token::{ACFG, CM, GA, MC, PCMR, Token};

fn sha256(data: &[u8]) -> Vec<u8> {
    software_key_core::digest::HashAlgorithm::Sha256.digest(data)
}

const AUTHENTICATOR_MAKE_CREDENTIAL: u8 = 0x01;
const AUTHENTICATOR_GET_ASSERTION: u8 = 0x02;
const AUTHENTICATOR_GET_INFO: u8 = 0x04;
const AUTHENTICATOR_CLIENT_PIN: u8 = 0x06;
const AUTHENTICATOR_GET_NEXT_ASSERTION: u8 = 0x08;
const AUTHENTICATOR_CREDENTIAL_MANAGEMENT: u8 = 0x0a;
const AUTHENTICATOR_SELECTION: u8 = 0x0b;
const AUTHENTICATOR_CONFIG: u8 = 0x0d;
const CTAP2_OK: u8 = 0;
const CTAP1_ERR_INVALID_COMMAND: u8 = 0x01;
const CTAP1_ERR_INVALID_PARAMETER: u8 = 0x02;
const CTAP2_ERR_UNAUTHORIZED_PERMISSION: u8 = 0x40;
const CTAP2_ERR_INVALID_CBOR: u8 = 0x12;
const CTAP2_ERR_MISSING_PARAMETER: u8 = 0x14;
const CTAP2_ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
const CTAP2_ERR_UNSUPPORTED_ALGORITHM: u8 = 0x26;
const CTAP2_ERR_KEY_STORE_FULL: u8 = 0x28;
const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2e;
const CTAP2_ERR_PIN_INVALID: u8 = 0x31;
const CTAP2_ERR_PIN_BLOCKED: u8 = 0x32;
const CTAP2_ERR_PIN_AUTH_INVALID: u8 = 0x33;
const CTAP2_ERR_PIN_AUTH_BLOCKED: u8 = 0x34;
const CTAP2_ERR_PIN_NOT_SET: u8 = 0x35;
const CTAP2_ERR_PUAT_REQUIRED: u8 = 0x36;
const CTAP2_ERR_PIN_POLICY_VIOLATION: u8 = 0x37;
const CTAP2_ERR_OTHER: u8 = 0x7f;
const PIN_RETRIES: u8 = 8;
pub(crate) const MAX_RESIDENT_CREDENTIALS: usize = 100;
const MAX_CTAP_MESSAGE_SIZE: u16 = 7609;
const PERSISTENT_STATE_VERSION: u8 = 8;

const CKR_ARGUMENTS_BAD: u64 = 1;
const CKR_DEVICE_ERROR: u64 = 2;

#[derive(Clone, Copy, Debug)]
struct Error;

impl From<u64> for Error {
    fn from(_: u64) -> Self {
        Self
    }
}

impl From<()> for Error {
    fn from(_: ()) -> Self {
        Self
    }
}

#[derive(Clone)]
pub(crate) struct FidoState {
    device_identifier: [u8; 16],
    attestation: Option<crate::fido_attestation::Identity>,
    u2f_wrapping_key: Option<Zeroizing<Vec<u8>>>,
    u2f_counter: u32,
    pub(super) u2f_enabled: bool,
    reset_deadline: Option<std::time::Instant>,
    policy: config::Policy,
    pin: Option<Zeroizing<Vec<u8>>>,
    pin_retries: u8,
    consecutive_pin_failures: u8,
    key_agreement: Option<SoftwareSigningKey>,
    persistent_pin_uv_auth_token: Zeroizing<Vec<u8>>,
    operation_token: Option<Token>,
    persistent_token_granted: bool,
    pin_uv_auth_protocols: Vec<u8>,
    permissioned_pin_uv_auth_tokens: bool,
    credential_algorithms: Vec<FidoCredentialAlgorithm>,
    credentials: Vec<ResidentCredential>,
    rp_enumeration: Vec<String>,
    rp_enumeration_offset: usize,
    credential_enumeration: Vec<usize>,
    credential_enumeration_offset: usize,
    assertion_enumeration: Vec<usize>,
    assertion_enumeration_offset: usize,
    assertion_client_data_hash: Vec<u8>,
    assertion_user_verified: bool,
    assertion_user_present: bool,
    persistent_change: bool,
}

impl fmt::Debug for FidoState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FidoState")
            .field("pin_configured", &self.pin.is_some())
            .field("pin_retries", &self.pin_retries)
            .field("credential_count", &self.credentials.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CredProtect {
    #[default]
    Optional = 1,
    OptionalWithId = 2,
    Required = 3,
}

impl CredProtect {
    fn parse(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Optional),
            2 => Some(Self::OptionalWithId),
            3 => Some(Self::Required),
            _ => None,
        }
    }

    fn visible(self, verified: bool, listed: bool) -> bool {
        verified || self == Self::Optional || (listed && self == Self::OptionalWithId)
    }
}

#[derive(Clone, Debug)]
struct ResidentCredential {
    rp_id: String,
    rp_name: String,
    user_id: Vec<u8>,
    user_name: String,
    user_display_name: String,
    credential_id: Vec<u8>,
    private_key: CredentialPrivateKey,
    public_key_cose: Vec<u8>,
    counter: u32,
    discoverable: bool,
    protection: CredProtect,
    preview: Option<PreviewCredential>,
}

#[derive(Clone)]
struct CredentialPrivateKey {
    algorithm: FidoCredentialAlgorithm,
    key: SoftwareSigningKey,
}

impl fmt::Debug for CredentialPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialPrivateKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

enum SigningInput<'a> {
    Message(&'a [u8]),
    Prehash(&'a [u8]),
}

impl CredentialPrivateKey {
    fn generate(algorithm: FidoCredentialAlgorithm) -> Result<Self, Error> {
        let key = SoftwareSigningKey::generate_for_kind(algorithm.software_key_kind())
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        Ok(Self { algorithm, key })
    }

    fn from_serialized(
        algorithm: FidoCredentialAlgorithm,
        serialized: &[u8],
    ) -> Result<Self, &'static str> {
        let key =
            SoftwareSigningKey::from_serialized_for_kind(algorithm.software_key_kind(), serialized)
                .map_err(|_| "persistent credential private key is invalid")?;
        Ok(Self { algorithm, key })
    }

    fn algorithm(&self) -> FidoCredentialAlgorithm {
        self.algorithm
    }

    fn serialized(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.key
            .serialized()
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))
    }

    fn public_key_cose(&self) -> Result<Vec<u8>, Error> {
        match self.key.public_key() {
            SoftwarePublicKey::Ec {
                curve,
                uncompressed,
            } => {
                let cose_curve = match curve {
                    EcCurve::P256 => 1,
                    EcCurve::P384 => 2,
                    EcCurve::P521 => 3,
                    EcCurve::Secp256k1 => 8,
                    EcCurve::P224
                    | EcCurve::BrainpoolP256
                    | EcCurve::BrainpoolP384
                    | EcCurve::BrainpoolP512 => return Err(CKR_DEVICE_ERROR.into()),
                };
                encode_ec2(self.algorithm.cose_identifier(), cose_curve, &uncompressed)
            }
            SoftwarePublicKey::Edwards {
                curve: EdwardsCurve::Ed25519,
                public_key,
            } => encode_okp(self.algorithm.cose_identifier(), 6, &public_key),
            SoftwarePublicKey::Edwards {
                curve: EdwardsCurve::Ed448,
                ..
            } => Err(CKR_DEVICE_ERROR.into()),
            SoftwarePublicKey::MlDsa { public_key, .. } => {
                encode_akp(self.algorithm.cose_identifier(), &public_key)
            }
            SoftwarePublicKey::Rsa { modulus, exponent } => {
                encode_rsa(self.algorithm.cose_identifier(), &modulus, &exponent)
            }
        }
    }

    fn sign(&self, input: SigningInput<'_>) -> Result<Vec<u8>, Error> {
        let algorithm = self.algorithm.software_signing_algorithm();
        let signature = match input {
            SigningInput::Message(message) => self.key.sign_message(algorithm, message),
            SigningInput::Prehash(digest) => self.key.sign_prehash(algorithm, digest),
        }
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        if let Some(curve) = algorithm.ec_curve() {
            signature
                .to_ecdsa_der(curve)
                .map_err(|_| Error::from(CKR_DEVICE_ERROR))
        } else {
            Ok(signature.into_bytes())
        }
    }
}

#[derive(Clone, Debug)]
struct PreviewCredential {
    signing_key_handle: Vec<u8>,
}

impl FidoState {
    pub(crate) fn new(device_identifier: [u8; 16], configuration: FidoConfiguration) -> Self {
        let mut persistent_token = Zeroizing::new(vec![0; 32]);
        getrandom::fill(&mut persistent_token).expect("FIDO requires operating-system randomness");
        Self {
            device_identifier,
            attestation: None,
            u2f_wrapping_key: None,
            u2f_counter: 0,
            u2f_enabled: true,
            reset_deadline: Some(std::time::Instant::now() + std::time::Duration::from_secs(10)),
            policy: config::Policy::default(),
            pin: configuration.initial_pin.map(Zeroizing::new),
            pin_retries: PIN_RETRIES,
            consecutive_pin_failures: 0,
            key_agreement: None,
            persistent_pin_uv_auth_token: persistent_token,
            operation_token: None,
            persistent_token_granted: false,
            pin_uv_auth_protocols: configuration.pin_uv_auth_protocols,
            permissioned_pin_uv_auth_tokens: configuration.permissioned_pin_uv_auth_tokens,
            credential_algorithms: configuration.credential_algorithms,
            credentials: Vec::new(),
            rp_enumeration: Vec::new(),
            rp_enumeration_offset: 0,
            credential_enumeration: Vec::new(),
            credential_enumeration_offset: 0,
            assertion_enumeration: Vec::new(),
            assertion_enumeration_offset: 0,
            assertion_client_data_hash: Vec::new(),
            assertion_user_verified: false,
            assertion_user_present: true,
            persistent_change: false,
        }
    }

    pub(crate) fn reset_connection(&mut self) {
        self.operation_token = None;
        self.key_agreement = None;
        self.rp_enumeration.clear();
        self.credential_enumeration.clear();
        self.assertion_enumeration.clear();
        self.assertion_client_data_hash.clear();
    }

    pub(crate) fn power_cycle(&mut self) {
        self.reset_connection();
        self.consecutive_pin_failures = 0;
        self.reset_deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(10));
    }

    fn pin_block_status(&self) -> Option<u8> {
        if self.pin_retries == 0 {
            Some(CTAP2_ERR_PIN_BLOCKED)
        } else if self.consecutive_pin_failures >= 3 {
            Some(CTAP2_ERR_PIN_AUTH_BLOCKED)
        } else {
            None
        }
    }

    fn authorize_operation(
        &mut self,
        protocol: u8,
        permission: u8,
        rp_id: &str,
        message: &[u8],
        auth: &[u8],
    ) -> Result<(), u8> {
        let token = self
            .operation_token
            .as_mut()
            .ok_or(CTAP2_ERR_PIN_AUTH_INVALID)?;
        if !token.verify(protocol, message, Some(auth)) {
            return Err(CTAP2_ERR_PIN_AUTH_INVALID);
        }
        if token.permissions & permission == 0
            || token.rp_id.as_deref().is_some_and(|rp| rp != rp_id)
        {
            return Err(CTAP2_ERR_PIN_AUTH_INVALID);
        }
        // Legacy tokens acquire their RP binding on the first MC/GA use.
        token.rp_id = Some(rp_id.to_owned());
        Ok(())
    }

    fn invalidate_pin_tokens(&mut self) -> Result<(), Error> {
        self.reset_connection();
        self.persistent_token_granted = false;
        getrandom::fill(&mut self.persistent_pin_uv_auth_token).map_err(|_| Error)?;
        self.persistent_change = true;
        Ok(())
    }

    // CTAP ClientPIN decrements the durable counter before checking pinHashEnc.
    // Even malformed ciphertext counts as a failed attempt, but a bad request
    // MAC (changePIN) must be rejected before reaching this check.
    fn verify_pin_hash(&mut self, protocol: u8, shared: &[u8], encrypted: &[u8]) -> Result<(), u8> {
        if let Some(status) = self.pin_block_status() {
            return Err(status);
        }
        let pin = self.pin.as_ref().ok_or(CTAP2_ERR_PIN_NOT_SET)?;
        self.pin_retries -= 1;
        self.persistent_change = true;
        if !pin_hash_matches(protocol, shared, encrypted, pin) {
            self.consecutive_pin_failures += 1;
            // Require a fresh key agreement after an incorrect PIN.
            self.key_agreement = None;
            return Err(self.pin_block_status().unwrap_or(CTAP2_ERR_PIN_INVALID));
        }
        self.pin_retries = PIN_RETRIES;
        self.consecutive_pin_failures = 0;
        Ok(())
    }

    pub(crate) fn take_persistent_change(&mut self) -> bool {
        std::mem::take(&mut self.persistent_change)
    }

    pub(crate) fn encode_persistent(&self) -> Result<Vec<u8>, &'static str> {
        let mut output = Vec::new();
        let mut encoder = Encoder::new(&mut output);
        encoder
            .map(11)
            .map_err(|_| "cannot encode persistent FIDO state")?
            .u8(1)
            .map_err(|_| "cannot encode persistent FIDO state")?
            .u8(PERSISTENT_STATE_VERSION)
            .map_err(|_| "cannot encode persistent FIDO state")?
            .u8(2)
            .map_err(|_| "cannot encode persistent FIDO state")?
            .bytes(&self.device_identifier)
            .map_err(|_| "cannot encode persistent FIDO state")?
            .u8(3)
            .map_err(|_| "cannot encode persistent FIDO state")?
            .bytes(
                self.pin
                    .as_ref()
                    .map(|pin| pin.as_slice())
                    .unwrap_or_default(),
            )
            .map_err(|_| "cannot encode persistent FIDO state")?
            .u8(4)
            .map_err(|_| "cannot encode persistent FIDO state")?
            .array(
                u64::try_from(self.credentials.len())
                    .map_err(|_| "too many credentials to persist")?,
            )
            .map_err(|_| "cannot encode persistent FIDO state")?;
        for credential in &self.credentials {
            let private_key = credential
                .private_key
                .serialized()
                .map_err(|_| "cannot serialize persistent credential key")?;
            encoder
                .map(12)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(1)
                .map_err(|_| "cannot encode persistent credential")?
                .str(&credential.rp_id)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(2)
                .map_err(|_| "cannot encode persistent credential")?
                .str(&credential.rp_name)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(3)
                .map_err(|_| "cannot encode persistent credential")?
                .bytes(&credential.user_id)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(4)
                .map_err(|_| "cannot encode persistent credential")?
                .str(&credential.user_name)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(5)
                .map_err(|_| "cannot encode persistent credential")?
                .str(&credential.user_display_name)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(6)
                .map_err(|_| "cannot encode persistent credential")?
                .bytes(&credential.credential_id)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(7)
                .map_err(|_| "cannot encode persistent credential")?
                .bytes(private_key.as_slice())
                .map_err(|_| "cannot encode persistent credential")?
                .u8(8)
                .map_err(|_| "cannot encode persistent credential")?
                .u32(credential.counter)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(9)
                .map_err(|_| "cannot encode persistent credential")?
                .bool(credential.discoverable)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(10)
                .map_err(|_| "cannot encode persistent credential")?
                .bytes(
                    credential
                        .preview
                        .as_ref()
                        .map(|preview| preview.signing_key_handle.as_slice())
                        .unwrap_or_default(),
                )
                .map_err(|_| "cannot encode persistent credential")?
                .u8(11)
                .map_err(|_| "cannot encode persistent credential")?
                .i64(credential.private_key.algorithm().cose_identifier())
                .map_err(|_| "cannot encode persistent credential")?
                .u8(12)
                .map_err(|_| "cannot encode persistent credential")?
                .u8(credential.protection as u8)
                .map_err(|_| "cannot encode persistent credential")?;
        }
        encoder
            .u8(5)
            .map_err(|_| "cannot encode persistent PIN retries")?
            .u8(self.pin_retries)
            .map_err(|_| "cannot encode persistent PIN retries")?
            .u8(6)
            .map_err(|_| "cannot encode persistent PIN token")?
            .bytes(&self.persistent_pin_uv_auth_token)
            .map_err(|_| "cannot encode persistent PIN token")?
            .u8(7)
            .map_err(|_| "cannot encode persistent PIN permission")?
            .bool(self.persistent_token_granted)
            .map_err(|_| "cannot encode persistent PIN retries")?;
        encoder
            .u8(8)
            .map_err(|_| "cannot encode FIDO attestation")?;
        encode_identity(&mut encoder, self.attestation.as_ref())?;
        encoder
            .u8(9)
            .map_err(|_| "cannot encode U2F wrapping key")?
            .bytes(self.u2f_wrapping_key.as_deref().map_or(&[], Vec::as_slice))
            .map_err(|_| "cannot encode U2F wrapping key")?
            .u8(10)
            .map_err(|_| "cannot encode U2F counter")?
            .u32(self.u2f_counter)
            .map_err(|_| "cannot encode U2F counter")?;
        encoder.u8(11).map_err(|_| "cannot encode FIDO policy")?;
        self.policy.encode(&mut encoder)?;
        Ok(output)
    }

    pub(crate) fn decode_persistent(
        encoded: &[u8],
        expected_identifier: [u8; 16],
        configuration: FidoConfiguration,
    ) -> Result<Self, &'static str> {
        let mut decoder = minicbor::Decoder::new(encoded);
        let fields = decoder
            .map()
            .map_err(|_| "persistent FIDO state is not a CBOR map")?
            .ok_or("indefinite persistent FIDO state is unsupported")?;
        let mut version = None;
        let mut identifier = None;
        let mut pin = None;
        let mut credentials = None;
        let mut pin_retries = None;
        let mut persistent_token = None;
        let mut persistent_token_granted = None;
        let mut attestation = None;
        let mut wrapping_key = None;
        let mut u2f_counter = None;
        let mut policy = None;
        for _ in 0..fields {
            match decoder
                .u8()
                .map_err(|_| "persistent FIDO state has an invalid field")?
            {
                1 if version.is_none() => {
                    version = Some(
                        decoder
                            .u8()
                            .map_err(|_| "persistent FIDO state has an invalid version")?,
                    )
                }
                2 if identifier.is_none() => {
                    identifier = Some(
                        decoder
                            .bytes()
                            .map_err(|_| "persistent FIDO state has an invalid identifier")?
                            .to_vec(),
                    )
                }
                3 if pin.is_none() => {
                    pin = Some(
                        decoder
                            .bytes()
                            .map_err(|_| "persistent FIDO state has an invalid PIN")?
                            .to_vec(),
                    )
                }
                4 if credentials.is_none() => {
                    let count = decoder
                        .array()
                        .map_err(|_| "persistent credentials are not an array")?
                        .ok_or("indefinite persistent credentials are unsupported")?;
                    let mut decoded = Vec::new();
                    for _ in 0..count {
                        decoded.push(decode_persistent_credential(
                            &mut decoder,
                            matches!(version, Some(2..=6)),
                        )?);
                    }
                    credentials = Some(decoded);
                }
                5 if pin_retries.is_none() => {
                    pin_retries = Some(decoder.u8().map_err(|_| "invalid persistent PIN retries")?);
                }
                6 if persistent_token.is_none() => {
                    persistent_token = Some(Zeroizing::new(
                        decoder
                            .bytes()
                            .map_err(|_| "invalid persistent PIN token")?
                            .to_vec(),
                    ));
                }
                7 if persistent_token_granted.is_none() => {
                    persistent_token_granted = Some(
                        decoder
                            .bool()
                            .map_err(|_| "invalid persistent PIN permission")?,
                    );
                }
                8 if attestation.is_none() => {
                    attestation = Some(decode_identity(&mut decoder)?);
                }
                9 if wrapping_key.is_none() => {
                    wrapping_key = Some(Zeroizing::new(
                        decoder
                            .bytes()
                            .map_err(|_| "invalid U2F wrapping key")?
                            .to_vec(),
                    ));
                }
                10 if u2f_counter.is_none() => {
                    u2f_counter = Some(decoder.u32().map_err(|_| "invalid U2F counter")?);
                }
                9 | 10 => return Err("duplicate persistent U2F field"),
                11 if policy.is_none() => policy = Some(config::Policy::decode(&mut decoder)?),
                11 => return Err("duplicate FIDO policy"),
                _ => decoder
                    .skip()
                    .map_err(|_| "persistent FIDO state contains invalid data")?,
            }
        }
        if decoder.position() != encoded.len() {
            return Err("persistent FIDO state has trailing data");
        }
        let Some(version @ 2..=PERSISTENT_STATE_VERSION) = version else {
            return Err("unsupported persistent FIDO state version");
        };
        if identifier.as_deref() != Some(expected_identifier.as_slice()) {
            return Err("persistent FIDO state belongs to another device serial");
        }
        let credentials = credentials.ok_or("persistent FIDO state has no credential array")?;
        if credentials
            .iter()
            .filter(|credential| credential.discoverable)
            .count()
            > MAX_RESIDENT_CREDENTIALS
        {
            return Err("persistent FIDO state exceeds resident credential capacity");
        }
        for (index, credential) in credentials.iter().enumerate() {
            if credentials[..index]
                .iter()
                .any(|other| other.credential_id == credential.credential_id)
            {
                return Err("persistent FIDO state contains duplicate credential IDs");
            }
        }
        let mut state = Self::new(expected_identifier, configuration);
        let pin = pin.ok_or("persistent FIDO state has no PIN field")?;
        state.pin = (!pin.is_empty()).then(|| Zeroizing::new(pin));
        state.pin_retries = if version == 2 {
            PIN_RETRIES
        } else {
            pin_retries.ok_or("persistent FIDO state has no PIN retries")?
        };
        if state.pin_retries > PIN_RETRIES {
            return Err("persistent FIDO state has invalid PIN retries");
        }
        if version >= 4 {
            let token = persistent_token.ok_or("missing persistent PIN token")?;
            if token.len() != 32 {
                return Err("invalid persistent PIN token length");
            }
            state.persistent_pin_uv_auth_token = token;
            state.persistent_token_granted =
                persistent_token_granted.ok_or("missing persistent PIN permission")?;
        }
        if version >= 5 {
            state.attestation = attestation.ok_or("missing FIDO attestation identity")?;
        }
        if version >= 6 {
            let key = wrapping_key.ok_or("missing U2F wrapping key")?;
            state.u2f_wrapping_key = match key.len() {
                0 => None,
                32 => Some(key),
                _ => return Err("invalid U2F wrapping key length"),
            };
            state.u2f_counter = u2f_counter.ok_or("missing U2F counter")?;
            if state.u2f_counter != 0 && state.u2f_wrapping_key.is_none() {
                return Err("U2F counter has no wrapping key");
            }
        }
        if version >= 8 {
            state.policy = policy.ok_or("missing FIDO policy")?;
            if state.policy.force_change && state.pin.is_none() {
                return Err("forced PIN change without a PIN");
            }
        }
        state.credentials = credentials;
        Ok(state)
    }
}

fn encode_identity(
    encoder: &mut Encoder<&mut Vec<u8>>,
    identity: Option<&crate::fido_attestation::Identity>,
) -> Result<(), &'static str> {
    if let Some(identity) = identity {
        let key = identity
            .serialized_key()
            .map_err(|_| "cannot serialize FIDO attestation key")?;
        encoder
            .array(2)
            .map_err(|_| "cannot encode FIDO attestation")?
            .bytes(&key)
            .map_err(|_| "cannot encode FIDO attestation")?
            .bytes(identity.certificate())
            .map_err(|_| "cannot encode FIDO attestation")?;
    } else {
        encoder
            .array(0)
            .map_err(|_| "cannot encode FIDO attestation")?;
    }
    Ok(())
}

fn decode_identity(
    decoder: &mut minicbor::Decoder<'_>,
) -> Result<Option<crate::fido_attestation::Identity>, &'static str> {
    Ok(
        match decoder.array().map_err(|_| "invalid FIDO attestation")? {
            Some(0) => None,
            Some(2) => {
                let key = Zeroizing::new(
                    decoder
                        .bytes()
                        .map_err(|_| "invalid FIDO attestation key")?
                        .to_vec(),
                );
                let cert = decoder
                    .bytes()
                    .map_err(|_| "invalid FIDO attestation certificate")?;
                Some(crate::fido_attestation::Identity::restore(&key, cert)?)
            }
            _ => return Err("invalid FIDO attestation identity"),
        },
    )
}

fn decode_persistent_credential(
    decoder: &mut minicbor::Decoder<'_>,
    legacy: bool,
) -> Result<ResidentCredential, &'static str> {
    let fields = decoder
        .map()
        .map_err(|_| "persistent credential is not a CBOR map")?
        .ok_or("indefinite persistent credential is unsupported")?;
    let mut rp_id = None;
    let mut rp_name = None;
    let mut user_id = None;
    let mut user_name = None;
    let mut user_display_name = None;
    let mut credential_id = None;
    let mut private_key = None;
    let mut counter = None;
    let mut discoverable = None;
    let mut preview_handle = None;
    let mut algorithm = None;
    let mut protection = None;
    for _ in 0..fields {
        match decoder
            .u8()
            .map_err(|_| "persistent credential has an invalid field")?
        {
            1 if rp_id.is_none() => {
                rp_id = Some(
                    decoder
                        .str()
                        .map_err(|_| "persistent credential has an invalid RP ID")?
                        .to_owned(),
                )
            }
            2 if rp_name.is_none() => {
                rp_name = Some(
                    decoder
                        .str()
                        .map_err(|_| "persistent credential has an invalid RP name")?
                        .to_owned(),
                )
            }
            3 if user_id.is_none() => {
                user_id = Some(
                    decoder
                        .bytes()
                        .map_err(|_| "persistent credential has an invalid user ID")?
                        .to_vec(),
                )
            }
            4 if user_name.is_none() => {
                user_name = Some(
                    decoder
                        .str()
                        .map_err(|_| "persistent credential has an invalid user name")?
                        .to_owned(),
                )
            }
            5 if user_display_name.is_none() => {
                user_display_name = Some(
                    decoder
                        .str()
                        .map_err(|_| "persistent credential has an invalid display name")?
                        .to_owned(),
                )
            }
            6 if credential_id.is_none() => {
                credential_id = Some(
                    decoder
                        .bytes()
                        .map_err(|_| "persistent credential has an invalid credential ID")?
                        .to_vec(),
                )
            }
            7 if private_key.is_none() => {
                private_key = Some(
                    decoder
                        .bytes()
                        .map_err(|_| "persistent credential has an invalid private key")?
                        .to_vec(),
                )
            }
            8 if counter.is_none() => {
                counter = Some(
                    decoder
                        .u32()
                        .map_err(|_| "persistent credential has an invalid counter")?,
                )
            }
            9 if discoverable.is_none() => {
                discoverable = Some(
                    decoder
                        .bool()
                        .map_err(|_| "persistent credential has an invalid discoverable flag")?,
                )
            }
            10 if preview_handle.is_none() => {
                preview_handle = Some(
                    decoder
                        .bytes()
                        .map_err(|_| "persistent credential has an invalid preview handle")?
                        .to_vec(),
                )
            }
            11 if algorithm.is_none() => {
                algorithm = Some(
                    decoder
                        .i64()
                        .map_err(|_| "persistent credential has an invalid algorithm")?,
                )
            }
            12 if protection.is_none() => {
                protection = Some(
                    decoder
                        .u8()
                        .ok()
                        .and_then(CredProtect::parse)
                        .ok_or("invalid persistent credential protection")?,
                );
            }
            12 => return Err("duplicate credential protection"),
            _ => decoder
                .skip()
                .map_err(|_| "persistent credential contains invalid data")?,
        }
    }
    let algorithm = FidoCredentialAlgorithm::from_cose_identifier(
        algorithm.ok_or("persistent credential has no algorithm")?,
    )
    .ok_or("persistent credential algorithm is unsupported")?;
    let private_key = CredentialPrivateKey::from_serialized(
        algorithm,
        &private_key.ok_or("persistent credential has no private key")?,
    )?;
    let public_key_cose = private_key
        .public_key_cose()
        .map_err(|_| "persistent credential public key cannot be encoded")?;
    let preview_handle = preview_handle.ok_or("persistent credential has no preview field")?;
    Ok(ResidentCredential {
        rp_id: rp_id.ok_or("persistent credential has no RP ID")?,
        rp_name: rp_name.ok_or("persistent credential has no RP name")?,
        user_id: user_id.ok_or("persistent credential has no user ID")?,
        user_name: user_name.ok_or("persistent credential has no user name")?,
        user_display_name: user_display_name.ok_or("persistent credential has no display name")?,
        credential_id: credential_id.ok_or("persistent credential has no credential ID")?,
        private_key,
        public_key_cose,
        counter: counter.ok_or("persistent credential has no counter")?,
        discoverable: discoverable.ok_or("persistent credential has no discoverable flag")?,
        protection: match protection {
            Some(policy) => policy,
            None if legacy => CredProtect::default(),
            None => return Err("missing credential protection"),
        },
        preview: (!preview_handle.is_empty()).then_some(PreviewCredential {
            signing_key_handle: preview_handle,
        }),
    })
}

pub(crate) fn exchange(state: &mut FidoState, request: &[u8]) -> Vec<u8> {
    exchange_inner(state, request).unwrap_or_else(|_| vec![CTAP2_ERR_OTHER])
}

fn exchange_inner(state: &mut FidoState, request: &[u8]) -> Result<Vec<u8>, Error> {
    if state.operation_token.as_ref().is_some_and(Token::expired) {
        state.reset_connection();
    }
    let (&command, payload) = request.split_first().ok_or(CKR_ARGUMENTS_BAD)?;
    // A continuation is valid only for the immediately preceding assertion
    // sequence, including its original verification and protection checks.
    if command != AUTHENTICATOR_GET_NEXT_ASSERTION || !payload.is_empty() {
        state.assertion_enumeration.clear();
        state.assertion_client_data_hash.clear();
    }
    if command != AUTHENTICATOR_CREDENTIAL_MANAGEMENT {
        state.rp_enumeration.clear();
        state.credential_enumeration.clear();
    }
    match command {
        AUTHENTICATOR_GET_INFO if payload.is_empty() => authenticator_get_info(state),
        AUTHENTICATOR_CLIENT_PIN => authenticator_client_pin(state, payload),
        0x07 if payload.is_empty() => authenticator_reset(state),
        AUTHENTICATOR_MAKE_CREDENTIAL => authenticator_make_credential(state, payload),
        AUTHENTICATOR_GET_ASSERTION => authenticator_get_assertion(state, payload),
        AUTHENTICATOR_GET_NEXT_ASSERTION if payload.is_empty() => {
            authenticator_get_next_assertion(state)
        }
        AUTHENTICATOR_CREDENTIAL_MANAGEMENT => authenticator_credential_management(state, payload),
        AUTHENTICATOR_CONFIG => Ok(vec![
            config::configure(state, payload).err().unwrap_or(CTAP2_OK),
        ]),
        AUTHENTICATOR_SELECTION if payload.is_empty() => Ok(vec![CTAP2_OK]),
        _ => Ok(vec![CTAP1_ERR_INVALID_COMMAND]),
    }
}

fn authenticator_reset(state: &mut FidoState) -> Result<Vec<u8>, Error> {
    if !state
        .reset_deadline
        .is_some_and(|deadline| std::time::Instant::now() <= deadline)
    {
        return Ok(vec![0x30]); // CTAP2_ERR_NOT_ALLOWED
    }
    // Prepare fresh material before invalidating any existing credential.
    let mut token = Zeroizing::new(vec![0; 32]);
    getrandom::fill(&mut token).map_err(|_| Error)?;
    state.reset_connection();
    state.policy = config::Policy::default();
    state.pin = None;
    state.pin_retries = PIN_RETRIES;
    state.consecutive_pin_failures = 0;
    state.persistent_pin_uv_auth_token = token;
    state.persistent_token_granted = false;
    state.credentials.clear();
    state.u2f_wrapping_key = None;
    state.u2f_counter = 0;
    state.reset_deadline = None;
    state.persistent_change = true;
    Ok(vec![CTAP2_OK])
}

#[derive(Default)]
struct PreviewRequest {
    rp_id: Option<String>,
    rp_name: Option<String>,
    user_id: Option<Vec<u8>>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    client_data_hash: Option<Vec<u8>>,
    credential_ids: Vec<Vec<u8>>,
    algorithms: Vec<i64>,
    resident_key: bool,
    protection: Option<CredProtect>,
    min_pin_requested: bool,
    enterprise: Option<u8>,
    user_presence: Option<bool>,
    preview_requested: bool,
    signing_key_handle: Option<Vec<u8>>,
    to_be_signed: Option<Vec<u8>>,
    additional_args: Option<Vec<u8>>,
    pin_uv_auth: Option<Vec<u8>>,
    protocol: Option<u8>,
}

fn decode_rp(decoder: &mut minicbor::Decoder<'_>, request: &mut PreviewRequest) -> Result<(), u8> {
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    for _ in 0..count {
        match decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            "id" if request.rp_id.is_none() => {
                request.rp_id = Some(
                    decoder
                        .str()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_owned(),
                )
            }
            "name" if request.rp_name.is_none() => {
                request.rp_name = Some(
                    decoder
                        .str()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_owned(),
                )
            }
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    request.rp_id.as_ref().ok_or(CTAP2_ERR_MISSING_PARAMETER)?;
    Ok(())
}

fn decode_user(
    decoder: &mut minicbor::Decoder<'_>,
    request: &mut PreviewRequest,
) -> Result<(), u8> {
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    for _ in 0..count {
        match decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            "id" if request.user_id.is_none() => {
                request.user_id = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            "name" if request.user_name.is_none() => {
                request.user_name = Some(
                    decoder
                        .str()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_owned(),
                )
            }
            "displayName" if request.user_display_name.is_none() => {
                request.user_display_name = Some(
                    decoder
                        .str()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_owned(),
                )
            }
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    request
        .user_id
        .as_ref()
        .ok_or(CTAP2_ERR_MISSING_PARAMETER)?;
    Ok(())
}

fn decode_allow_list(decoder: &mut minicbor::Decoder<'_>) -> Result<Vec<Vec<u8>>, u8> {
    let count = decoder
        .array()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(decode_credential_descriptor(decoder)?);
    }
    Ok(ids)
}

fn decode_credential_descriptor(decoder: &mut minicbor::Decoder<'_>) -> Result<Vec<u8>, u8> {
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    let mut id = None;
    for _ in 0..count {
        match decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            "id" if id.is_none() => {
                id = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    id.ok_or(CTAP2_ERR_MISSING_PARAMETER)
}

fn decode_algorithms(
    decoder: &mut minicbor::Decoder<'_>,
    request: &mut PreviewRequest,
) -> Result<(), u8> {
    let count = decoder
        .array()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    for _ in 0..count {
        let fields = decoder
            .map()
            .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
            .ok_or(CTAP2_ERR_INVALID_CBOR)?;
        let mut algorithm = None;
        let mut public_key = false;
        for _ in 0..fields {
            match decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
                "alg" => algorithm = Some(decoder.i64().map_err(|_| CTAP2_ERR_INVALID_CBOR)?),
                "type" => {
                    public_key = decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)? == "public-key"
                }
                _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
            }
        }
        if public_key && let Some(algorithm) = algorithm {
            request.algorithms.push(algorithm);
        }
    }
    Ok(())
}

pub(crate) fn requires_user_presence(request: &[u8]) -> bool {
    match request.split_first() {
        Some((0x01 | 0x07 | 0x0b, _)) => true,
        Some((&AUTHENTICATOR_GET_ASSERTION, payload)) => decode_preview_request(payload, true)
            .map(|request| request.user_presence.unwrap_or(true))
            .unwrap_or(true),
        _ => false,
    }
}

pub(crate) fn make_credential_algorithms(request: &[u8]) -> Option<Vec<i64>> {
    let (&command, payload) = request.split_first()?;
    if command != AUTHENTICATOR_MAKE_CREDENTIAL {
        return None;
    }
    decode_preview_request(payload, false)
        .ok()
        .map(|request| request.algorithms)
}

impl FidoState {
    fn select_credential_algorithm(&self, offered: &[i64]) -> Option<FidoCredentialAlgorithm> {
        offered
            .iter()
            .filter_map(|identifier| FidoCredentialAlgorithm::from_cose_identifier(*identifier))
            .find(|algorithm| self.credential_algorithms.contains(algorithm))
    }

    pub(crate) fn selected_make_credential_algorithm(
        &self,
        request: &[u8],
    ) -> Option<FidoCredentialAlgorithm> {
        let (&command, payload) = request.split_first()?;
        if command != AUTHENTICATOR_MAKE_CREDENTIAL {
            return None;
        }
        let request = decode_preview_request(payload, false).ok()?;
        self.select_credential_algorithm(&request.algorithms)
    }
}

fn decode_options(
    decoder: &mut minicbor::Decoder<'_>,
    request: &mut PreviewRequest,
) -> Result<(), u8> {
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    for _ in 0..count {
        let name = decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
        if name == "rk" {
            request.resident_key = decoder.bool().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
        } else if name == "up" {
            request.user_presence = Some(decoder.bool().map_err(|_| CTAP2_ERR_INVALID_CBOR)?);
        } else {
            decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
        }
    }
    Ok(())
}

fn decode_extensions(
    decoder: &mut minicbor::Decoder<'_>,
    request: &mut PreviewRequest,
    registration: bool,
) -> Result<(), u8> {
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    for _ in 0..count {
        let name = decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
        if registration && name == "minPinLength" {
            request.min_pin_requested = decoder.bool().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
            continue;
        }
        if registration && name == "credProtect" {
            if request.protection.is_some() {
                return Err(CTAP2_ERR_INVALID_CBOR);
            }
            let value = decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
            request.protection =
                Some(CredProtect::parse(value).ok_or(CTAP1_ERR_INVALID_PARAMETER)?);
            continue;
        }
        if name != "previewSign" {
            decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
            continue;
        }
        request.preview_requested = true;
        let count = decoder
            .map()
            .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
            .ok_or(CTAP2_ERR_INVALID_CBOR)?;
        for _ in 0..count {
            match decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
                2 if request.signing_key_handle.is_none() => {
                    request.signing_key_handle = Some(
                        decoder
                            .bytes()
                            .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                            .to_vec(),
                    )
                }
                6 if request.to_be_signed.is_none() => {
                    request.to_be_signed = Some(
                        decoder
                            .bytes()
                            .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                            .to_vec(),
                    )
                }
                7 if request.additional_args.is_none() => {
                    request.additional_args = Some(
                        decoder
                            .bytes()
                            .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                            .to_vec(),
                    )
                }
                _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
            }
        }
    }
    Ok(())
}

fn decode_preview_request(payload: &[u8], assertion: bool) -> Result<PreviewRequest, u8> {
    let mut decoder = minicbor::Decoder::new(payload);
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    let mut request = PreviewRequest::default();
    for _ in 0..count {
        match decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            1 if assertion && request.rp_id.is_none() => {
                request.rp_id = Some(
                    decoder
                        .str()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_owned(),
                )
            }
            1 if !assertion && request.client_data_hash.is_none() => {
                request.client_data_hash = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            2 if assertion && request.client_data_hash.is_none() => {
                request.client_data_hash = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            2 if !assertion && request.rp_id.is_none() => decode_rp(&mut decoder, &mut request)?,
            3 if !assertion && request.user_id.is_none() => {
                decode_user(&mut decoder, &mut request)?
            }
            3 if assertion && request.credential_ids.is_empty() => {
                request.credential_ids = decode_allow_list(&mut decoder)?
            }
            4 if !assertion => decode_algorithms(&mut decoder, &mut request)?,
            5 if !assertion => request.credential_ids = decode_allow_list(&mut decoder)?,
            4 if assertion => decode_extensions(&mut decoder, &mut request, false)?,
            6 if !assertion => decode_extensions(&mut decoder, &mut request, true)?,
            5 if assertion => decode_options(&mut decoder, &mut request)?,
            7 if !assertion => decode_options(&mut decoder, &mut request)?,
            6 if assertion && request.pin_uv_auth.is_none() => {
                request.pin_uv_auth = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            7 if assertion && request.protocol.is_none() => {
                request.protocol = Some(decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?)
            }
            8 if !assertion && request.pin_uv_auth.is_none() => {
                request.pin_uv_auth = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            10 if !assertion => {
                if request.enterprise.is_some() {
                    return Err(CTAP2_ERR_INVALID_CBOR);
                }
                request.enterprise = Some(decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?);
            }
            9 if !assertion && request.protocol.is_none() => {
                request.protocol = Some(decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?)
            }
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    if decoder.position() != payload.len() {
        return Err(CTAP2_ERR_INVALID_CBOR);
    }
    Ok(request)
}

struct SubcommandRequest {
    subcommand: u8,
    parameters: Option<Vec<u8>>,
    protocol: Option<u8>,
    auth: Option<Vec<u8>>,
}

fn decode_subcommand(payload: &[u8]) -> Result<SubcommandRequest, u8> {
    let mut decoder = minicbor::Decoder::new(payload);
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    let mut subcommand = None;
    let mut parameters = None;
    let mut protocol = None;
    let mut auth = None;
    for _ in 0..count {
        match decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            1 if subcommand.is_none() => {
                subcommand = Some(decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?)
            }
            2 if parameters.is_none() => {
                let start = decoder.position();
                decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                parameters = Some(payload[start..decoder.position()].to_vec());
            }
            3 if protocol.is_none() => {
                protocol = Some(decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?)
            }
            4 if auth.is_none() => {
                auth = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            1..=4 => return Err(CTAP2_ERR_INVALID_CBOR),
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    if decoder.position() != payload.len() {
        return Err(CTAP2_ERR_INVALID_CBOR);
    }
    Ok(SubcommandRequest {
        subcommand: subcommand.ok_or(CTAP2_ERR_MISSING_PARAMETER)?,
        parameters,
        protocol,
        auth,
    })
}

fn decode_management_rp_id_hash(parameters: &[u8]) -> Result<[u8; 32], u8> {
    let mut decoder = minicbor::Decoder::new(parameters);
    if decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?
        != 1
        || decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)? != 1
    {
        return Err(CTAP2_ERR_INVALID_CBOR);
    }
    let value = decoder
        .bytes()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .try_into()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
    if decoder.position() != parameters.len() {
        return Err(CTAP2_ERR_INVALID_CBOR);
    }
    Ok(value)
}

fn decode_management_credential_id(parameters: &[u8]) -> Result<Vec<u8>, u8> {
    let mut decoder = minicbor::Decoder::new(parameters);
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    let mut credential_id = None;
    for _ in 0..count {
        match decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            2 if credential_id.is_none() => {
                let fields = decoder
                    .map()
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                    .ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let mut id = None;
                let mut type_is_public_key = false;
                for _ in 0..fields {
                    match decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
                        "id" if id.is_none() => {
                            id = Some(
                                decoder
                                    .bytes()
                                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                                    .to_vec(),
                            );
                        }
                        "type" => {
                            type_is_public_key =
                                decoder.str().map_err(|_| CTAP2_ERR_INVALID_CBOR)? == "public-key";
                        }
                        _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
                    }
                }
                if !type_is_public_key {
                    return Err(CTAP2_ERR_INVALID_CBOR);
                }
                credential_id = id;
            }
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    if decoder.position() != parameters.len() {
        return Err(CTAP2_ERR_INVALID_CBOR);
    }
    credential_id.ok_or(CTAP2_ERR_MISSING_PARAMETER)
}

fn credential_management_rp_response(
    credential: &ResidentCredential,
    total: Option<usize>,
) -> Result<Vec<u8>, Error> {
    let mut response = vec![CTAP2_OK];
    Encoder::new(&mut response)
        .map(if total.is_some() { 3 } else { 2 })
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .map(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("id")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str(&credential.rp_id)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("name")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str(&credential.rp_name)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(4)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&sha256(credential.rp_id.as_bytes()))
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    if let Some(total) = total {
        Encoder::new(&mut response)
            .u8(5)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u64(u64::try_from(total).map_err(|_| Error::from(CKR_DEVICE_ERROR))?)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    }
    Ok(response)
}

fn credential_management_metadata_response(state: &FidoState) -> Result<Vec<u8>, Error> {
    let used = state
        .credentials
        .iter()
        .filter(|credential| credential.discoverable)
        .count();
    let mut response = vec![CTAP2_OK];
    Encoder::new(&mut response)
        .map(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u64(u64::try_from(used).map_err(|_| Error::from(CKR_DEVICE_ERROR))?)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u64(
            u64::try_from(MAX_RESIDENT_CREDENTIALS.saturating_sub(used))
                .map_err(|_| Error::from(CKR_DEVICE_ERROR))?,
        )
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(response)
}

fn credential_management_credential_response(
    credential: &ResidentCredential,
    total: Option<usize>,
) -> Result<Vec<u8>, Error> {
    let mut response = vec![CTAP2_OK];
    let mut encoder = Encoder::new(&mut response);
    encoder
        .map(if total.is_some() { 6 } else { 5 })
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(6)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .map(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("id")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&credential.user_id)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("name")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str(&credential.user_name)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("displayName")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str(&credential.user_display_name)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(7)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .map(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("id")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&credential.credential_id)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("type")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("public-key")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(8)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    encoder
        .writer_mut()
        .extend_from_slice(&credential.public_key_cose);
    if let Some(total) = total {
        encoder
            .u8(9)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u64(u64::try_from(total).map_err(|_| Error::from(CKR_DEVICE_ERROR))?)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    }
    encoder
        .u8(10)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(credential.protection as u8)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(12)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bool(false)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(response)
}

fn decode_management_update_user(
    parameters: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, String, String), u8> {
    let mut decoder = minicbor::Decoder::new(parameters);
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    let mut credential_id = None;
    let mut request = PreviewRequest::default();
    for _ in 0..count {
        match decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            2 if credential_id.is_none() => {
                credential_id = Some(decode_credential_descriptor(&mut decoder)?)
            }
            3 if request.user_id.is_none() => decode_user(&mut decoder, &mut request)?,
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    if decoder.position() != parameters.len() {
        return Err(CTAP2_ERR_INVALID_CBOR);
    }
    Ok((
        credential_id.ok_or(CTAP2_ERR_MISSING_PARAMETER)?,
        request.user_id.ok_or(CTAP2_ERR_MISSING_PARAMETER)?,
        request.user_name.unwrap_or_default(),
        request.user_display_name.unwrap_or_default(),
    ))
}

fn authenticator_credential_management(
    state: &mut FidoState,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let request = match decode_subcommand(payload) {
        Ok(request) => request,
        Err(status) => return Ok(vec![status]),
    };
    match request.subcommand {
        1 | 2 | 4 | 6 | 7 => {
            state.rp_enumeration.clear();
            state.credential_enumeration.clear();
            let Some(protocol) = request.protocol else {
                return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]);
            };
            if !state.pin_uv_auth_protocols.contains(&protocol) {
                return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]);
            }
            let mut authenticated = vec![request.subcommand];
            if let Some(parameters) = request.parameters.as_deref() {
                authenticated.extend_from_slice(parameters);
            }
            let persistent = protocol == 2
                && state.persistent_token_granted
                && matches!(request.subcommand, 1 | 2 | 4)
                && authenticate(
                    protocol,
                    &state.persistent_pin_uv_auth_token,
                    &authenticated,
                    request.auth.as_deref(),
                );
            if !persistent {
                let Some(token) = state.operation_token.as_mut() else {
                    return Ok(vec![CTAP2_ERR_PIN_AUTH_INVALID]);
                };
                if !token.verify(protocol, &authenticated, request.auth.as_deref())
                    || token.permissions & CM == 0
                {
                    return Ok(vec![CTAP2_ERR_PIN_AUTH_INVALID]);
                }
                if let Some(rp) = token.rp_id.as_deref() {
                    let permitted = match (request.subcommand, request.parameters.as_deref()) {
                        (4, Some(parameters)) => decode_management_rp_id_hash(parameters)
                            .is_ok_and(|hash| sha256(rp.as_bytes()) == hash),
                        (6 | 7, Some(parameters)) => decode_management_credential_id(parameters)
                            .is_ok_and(|id| {
                                state
                                    .credentials
                                    .iter()
                                    .any(|c| c.credential_id == id && c.rp_id == rp)
                            }),
                        _ => false,
                    };
                    if !permitted {
                        return Ok(vec![CTAP2_ERR_PIN_AUTH_INVALID]);
                    }
                }
            }
        }
        _ => {}
    }
    match request.subcommand {
        1 => credential_management_metadata_response(state),
        2 => {
            let mut rps = Vec::new();
            for credential in state
                .credentials
                .iter()
                .filter(|credential| credential.discoverable)
            {
                if !rps.contains(&credential.rp_id) {
                    rps.push(credential.rp_id.clone());
                }
            }
            let Some(first_rp) = rps.first() else {
                return Ok(vec![CTAP2_ERR_NO_CREDENTIALS]);
            };
            let credential = state
                .credentials
                .iter()
                .find(|credential| credential.discoverable && credential.rp_id == *first_rp)
                .cloned()
                .ok_or(CKR_DEVICE_ERROR)?;
            let total = rps.len();
            state.rp_enumeration = rps;
            state.rp_enumeration_offset = 1;
            credential_management_rp_response(&credential, Some(total))
        }
        3 => {
            let Some(rp_id) = state
                .rp_enumeration
                .get(state.rp_enumeration_offset)
                .cloned()
            else {
                return Ok(vec![CTAP2_ERR_NO_CREDENTIALS]);
            };
            state.rp_enumeration_offset += 1;
            let credential = state
                .credentials
                .iter()
                .find(|credential| credential.discoverable && credential.rp_id == rp_id)
                .ok_or(CKR_DEVICE_ERROR)?;
            credential_management_rp_response(credential, None)
        }
        4 => {
            let Some(parameters) = request.parameters.as_deref() else {
                return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]);
            };
            let rp_id_hash = match decode_management_rp_id_hash(parameters) {
                Ok(value) => value,
                Err(status) => return Ok(vec![status]),
            };
            let indices: Vec<usize> = state
                .credentials
                .iter()
                .enumerate()
                .filter(|(_, credential)| {
                    credential.discoverable
                        && rp_id_hash == sha256(credential.rp_id.as_bytes()).as_slice()
                })
                .map(|(index, _)| index)
                .collect();
            let Some(&first) = indices.first() else {
                return Ok(vec![CTAP2_ERR_NO_CREDENTIALS]);
            };
            let total = indices.len();
            state.credential_enumeration = indices;
            state.credential_enumeration_offset = 1;
            credential_management_credential_response(&state.credentials[first], Some(total))
        }
        5 => {
            let Some(&index) = state
                .credential_enumeration
                .get(state.credential_enumeration_offset)
            else {
                return Ok(vec![CTAP2_ERR_NO_CREDENTIALS]);
            };
            state.credential_enumeration_offset += 1;
            credential_management_credential_response(&state.credentials[index], None)
        }
        6 => {
            let Some(parameters) = request.parameters.as_deref() else {
                return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]);
            };
            let credential_id = match decode_management_credential_id(parameters) {
                Ok(value) => value,
                Err(status) => return Ok(vec![status]),
            };
            if let Some(index) = state
                .credentials
                .iter()
                .position(|credential| credential.credential_id == credential_id)
            {
                state.credentials.remove(index);
                state.persistent_change = true;
                Ok(vec![CTAP2_OK])
            } else {
                Ok(vec![CTAP2_ERR_NO_CREDENTIALS])
            }
        }
        7 => {
            let Some(parameters) = request.parameters.as_deref() else {
                return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]);
            };
            let (credential_id, user_id, user_name, user_display_name) =
                match decode_management_update_user(parameters) {
                    Ok(value) => value,
                    Err(status) => return Ok(vec![status]),
                };
            let Some(credential) = state
                .credentials
                .iter_mut()
                .find(|credential| credential.credential_id == credential_id)
            else {
                return Ok(vec![CTAP2_ERR_NO_CREDENTIALS]);
            };
            credential.user_id = user_id;
            credential.user_name = user_name;
            credential.user_display_name = user_display_name;
            state.persistent_change = true;
            Ok(vec![CTAP2_OK])
        }
        _ => Ok(vec![CTAP1_ERR_INVALID_COMMAND]),
    }
}

fn encode_ec2(algorithm: i64, curve: u8, public: &[u8]) -> Result<Vec<u8>, Error> {
    if public.len() < 3 || public[0] != 4 || !(public.len() - 1).is_multiple_of(2) {
        return Err(CKR_DEVICE_ERROR.into());
    }
    let coordinate_length = (public.len() - 1) / 2;
    let mut encoded = Vec::new();
    Encoder::new(&mut encoded)
        .map(5)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i64(algorithm)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(curve)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&public[1..1 + coordinate_length])
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&public[1 + coordinate_length..])
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(encoded)
}

fn encode_akp(algorithm: i64, public: &[u8]) -> Result<Vec<u8>, Error> {
    let mut encoded = Vec::new();
    Encoder::new(&mut encoded)
        .map(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(7)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i64(algorithm)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(public)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(encoded)
}

fn encode_okp(algorithm: i64, curve: u8, public: &[u8]) -> Result<Vec<u8>, Error> {
    let mut encoded = Vec::new();
    Encoder::new(&mut encoded)
        .map(4)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i64(algorithm)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(curve)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(public)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(encoded)
}

fn encode_rsa(algorithm: i64, modulus: &[u8], exponent: &[u8]) -> Result<Vec<u8>, Error> {
    let mut encoded = Vec::new();
    Encoder::new(&mut encoded)
        .map(4)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i64(algorithm)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(modulus)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(exponent)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(encoded)
}

#[derive(Default)]
struct RegistrationExtensions<'a> {
    protection: Option<CredProtect>,
    preview: Option<&'a [u8]>,
    min_pin: Option<u8>,
}

fn authenticator_data(
    rp_id: &str,
    credential_id: &[u8],
    public_key_cose: &[u8],
    extensions: RegistrationExtensions<'_>,
    counter: u32,
    user_verified: bool,
) -> Result<Vec<u8>, Error> {
    let mut data = sha256(rp_id.as_bytes());
    let mut flags = 0x41;
    if user_verified {
        flags |= 0x04;
    }
    let count = u64::from(extensions.protection.is_some())
        + u64::from(extensions.preview.is_some())
        + u64::from(extensions.min_pin.is_some());
    if count > 0 {
        flags |= 0x80;
    }
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    data.extend_from_slice(&[0x50; 16]);
    data.extend_from_slice(
        &u16::try_from(credential_id.len())
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .to_be_bytes(),
    );
    data.extend_from_slice(credential_id);
    data.extend_from_slice(public_key_cose);
    if count > 0 {
        let mut encoder = Encoder::new(&mut data);
        encoder.map(count).map_err(|_| Error)?;
        if let Some(policy) = extensions.protection {
            encoder
                .str("credProtect")
                .map_err(|_| Error)?
                .u8(policy as u8)
                .map_err(|_| Error)?;
        }
        if let Some(preview) = extensions.preview {
            encoder.str("previewSign").map_err(|_| Error)?;
            encoder.writer_mut().extend_from_slice(preview);
        }
        if let Some(length) = extensions.min_pin {
            encoder
                .str("minPinLength")
                .map_err(|_| Error)?
                .u8(length)
                .map_err(|_| Error)?;
        }
    }
    Ok(data)
}

fn authenticator_make_credential(state: &mut FidoState, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let request = match decode_preview_request(payload, false) {
        Ok(request) => request,
        Err(status) => return Ok(vec![status]),
    };
    let client_data_hash = request
        .client_data_hash
        .as_deref()
        .ok_or(CKR_DEVICE_ERROR)?;
    if client_data_hash.len() != 32 {
        return Ok(vec![CTAP2_ERR_INVALID_CBOR]);
    }
    let user_verified = match (request.protocol, request.pin_uv_auth.as_deref()) {
        (Some(protocol), Some(auth)) => {
            if let Err(status) = state.authorize_operation(
                protocol,
                MC,
                request.rp_id.as_deref().ok_or(CKR_DEVICE_ERROR)?,
                client_data_hash,
                auth,
            ) {
                return Ok(vec![status]);
            }
            true
        }
        (None, None) if state.policy.always_uv => return Ok(vec![CTAP2_ERR_PUAT_REQUIRED]),
        (None, None) => false,
        _ => return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]),
    };
    // Only platform-managed enterprise attestation is available. A vendor
    // request has no preconfigured RP list and uses ordinary attestation.
    let enterprise = match request.enterprise {
        None => false,
        Some(_) if state.policy.enterprise.is_none() => {
            return Ok(vec![CTAP1_ERR_INVALID_PARAMETER]);
        }
        Some(1) => false,
        Some(2) => true,
        Some(_) => return Ok(vec![0x2c]), // CTAP2_ERR_INVALID_OPTION
    };
    let Some(algorithm) = state.select_credential_algorithm(&request.algorithms) else {
        return Ok(vec![CTAP2_ERR_UNSUPPORTED_ALGORITHM]);
    };
    let rp_id = request.rp_id.ok_or(CKR_DEVICE_ERROR)?;
    if request.credential_ids.iter().any(|credential_id| {
        state.credentials.iter().any(|credential| {
            credential.credential_id == *credential_id
                && credential.rp_id == rp_id
                && credential.protection.visible(user_verified, true)
        }) || u2f::unwrap(state, credential_id, &sha256(rp_id.as_bytes())).is_some()
    }) {
        return Ok(vec![CTAP2_ERR_CREDENTIAL_EXCLUDED]);
    }
    let discoverable = request.resident_key || request.preview_requested;
    if discoverable
        && state
            .credentials
            .iter()
            .filter(|credential| credential.discoverable)
            .count()
            >= MAX_RESIDENT_CREDENTIALS
    {
        return Ok(vec![CTAP2_ERR_KEY_STORE_FULL]);
    }
    let credential_id = loop {
        let mut candidate = vec![0_u8; 32];
        getrandom::fill(&mut candidate).map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        if !state
            .credentials
            .iter()
            .any(|credential| credential.credential_id == candidate)
        {
            break candidate;
        }
    };
    let parent_secret = CredentialPrivateKey::generate(algorithm)?;
    let parent_cose = parent_secret.public_key_cose()?;
    if !enterprise && state.attestation.is_none() {
        state.attestation = Some(crate::fido_attestation::Identity::generate()?);
        state.persistent_change = true;
    }
    let identity = if enterprise {
        &state.policy.enterprise
    } else {
        &state.attestation
    }
    .as_ref()
    .ok_or(Error)?;
    let (extension_output, unsigned_extension, preview) = if request.preview_requested {
        let mut algorithm_output = Vec::new();
        Encoder::new(&mut algorithm_output)
            .map(1)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(3)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .i64(-65_539)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        let mut signing_key_handle = vec![0_u8; 48];
        getrandom::fill(&mut signing_key_handle).map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        let seed = crate::preview_sign::seed_cose().map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        let mut policy_output = Vec::new();
        Encoder::new(&mut policy_output)
            .map(1)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(4)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(1)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        let inner_auth_data = authenticator_data(
            &rp_id,
            &signing_key_handle,
            &seed,
            RegistrationExtensions {
                preview: Some(&policy_output),
                ..Default::default()
            },
            0,
            user_verified,
        )?;
        let mut attestation = Vec::new();
        Encoder::new(&mut attestation)
            .map(3)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(1)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("packed")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(2)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .bytes(&inner_auth_data)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(3)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .writer_mut()
            .extend_from_slice(&identity.statement(&inner_auth_data, client_data_hash)?);
        (
            Some(algorithm_output),
            Some(attestation),
            Some(PreviewCredential { signing_key_handle }),
        )
    } else {
        (None, None, None)
    };
    let outer_auth_data = authenticator_data(
        &rp_id,
        &credential_id,
        &parent_cose,
        RegistrationExtensions {
            preview: extension_output.as_deref(),
            protection: request.protection,
            min_pin: (request.min_pin_requested && state.policy.min_pin_rps.contains(&rp_id))
                .then_some(state.policy.min_pin),
        },
        0,
        user_verified,
    )?;
    let mut response = vec![CTAP2_OK];
    let mut encoder = Encoder::new(&mut response);
    encoder
        .map(3 + u64::from(enterprise) + u64::from(unsigned_extension.is_some()))
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("packed")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&outer_auth_data)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .writer_mut()
        .extend_from_slice(&identity.statement(&outer_auth_data, client_data_hash)?);
    if enterprise {
        encoder
            .u8(4)
            .map_err(|_| Error)?
            .bool(true)
            .map_err(|_| Error)?;
    }
    if let Some(attestation) = unsigned_extension {
        encoder
            .u8(6)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .map(1)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("previewSign")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .map(1)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(7)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .bytes(&attestation)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    }
    state.credentials.push(ResidentCredential {
        rp_id,
        rp_name: request.rp_name.unwrap_or_default(),
        user_id: request.user_id.unwrap_or_default(),
        user_name: request.user_name.unwrap_or_default(),
        user_display_name: request.user_display_name.unwrap_or_default(),
        credential_id,
        private_key: parent_secret,
        public_key_cose: parent_cose,
        counter: 0,
        discoverable,
        protection: request.protection.unwrap_or_default(),
        preview,
    });
    state.persistent_change = true;
    state.reset_connection();
    Ok(response)
}

fn authenticator_get_assertion(state: &mut FidoState, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let request = match decode_preview_request(payload, true) {
        Ok(request) => request,
        Err(status) => return Ok(vec![status]),
    };
    let client_data_hash = request
        .client_data_hash
        .as_deref()
        .ok_or(CKR_DEVICE_ERROR)?;
    if client_data_hash.len() != 32 {
        return Ok(vec![CTAP2_ERR_INVALID_CBOR]);
    }
    let user_verified = match (request.protocol, request.pin_uv_auth.as_deref()) {
        (Some(protocol), Some(auth)) => {
            if let Err(status) = state.authorize_operation(
                protocol,
                GA,
                request.rp_id.as_deref().ok_or(CKR_DEVICE_ERROR)?,
                client_data_hash,
                auth,
            ) {
                return Ok(vec![status]);
            }
            true
        }
        (None, None) if state.policy.always_uv => return Ok(vec![CTAP2_ERR_PUAT_REQUIRED]),
        (None, None) => false,
        _ => return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]),
    };
    let rp_id = request.rp_id.as_deref().ok_or(CKR_DEVICE_ERROR)?;
    let candidates: Vec<usize> = state
        .credentials
        .iter()
        .enumerate()
        .filter(|(_, credential)| {
            credential.rp_id == rp_id
                && credential
                    .protection
                    .visible(user_verified, !request.credential_ids.is_empty())
                && if request.credential_ids.is_empty() {
                    credential.discoverable
                } else {
                    request.credential_ids.contains(&credential.credential_id)
                }
        })
        .map(|(index, _)| index)
        .collect();
    let Some(&index) = candidates.first() else {
        if !request.preview_requested && request.signing_key_handle.is_none() {
            for handle in &request.credential_ids {
                if let Some(response) = u2f::assertion(
                    state,
                    handle,
                    rp_id,
                    client_data_hash,
                    request.user_presence.unwrap_or(true),
                    user_verified,
                )? {
                    return Ok(response);
                }
            }
        }
        return Ok(vec![CTAP2_ERR_NO_CREDENTIALS]);
    };
    state.reset_connection();
    if request.preview_requested || request.signing_key_handle.is_some() {
        let credential = &state.credentials[index];
        let Some(preview) = credential.preview.as_ref() else {
            return Ok(vec![CTAP2_ERR_NO_CREDENTIALS]);
        };
        if request.signing_key_handle.as_deref() != Some(preview.signing_key_handle.as_slice()) {
            return Ok(vec![CTAP2_ERR_NO_CREDENTIALS]);
        }
        let signing_key = CredentialPrivateKey {
            algorithm: FidoCredentialAlgorithm::Esp256,
            key: crate::preview_sign::derive_signing_key(
                request.additional_args.as_deref().ok_or(CKR_DEVICE_ERROR)?,
            )
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?,
        };
        let signature = signing_key.sign(SigningInput::Prehash(
            request.to_be_signed.as_deref().ok_or(CKR_DEVICE_ERROR)?,
        ))?;
        let mut extensions = Vec::new();
        Encoder::new(&mut extensions)
            .map(1)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("previewSign")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .map(1)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(6)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .bytes(&signature)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        let mut auth_data = sha256(credential.rp_id.as_bytes());
        auth_data.push(0x84 | u8::from(request.user_presence.unwrap_or(true)));
        auth_data.extend_from_slice(&1_u32.to_be_bytes());
        auth_data.extend_from_slice(&extensions);
        let mut response = vec![CTAP2_OK];
        Encoder::new(&mut response)
            .map(3)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(1)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .map(2)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("id")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .bytes(&credential.credential_id)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("type")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("public-key")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(2)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .bytes(&auth_data)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u8(3)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .bytes(&[0; 64])
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        return Ok(response);
    }

    let total = if request.credential_ids.is_empty() && candidates.len() > 1 {
        Some(candidates.len())
    } else {
        None
    };
    if total.is_some() {
        state.assertion_enumeration = candidates;
        state.assertion_enumeration_offset = 1;
        state.assertion_client_data_hash = client_data_hash.to_vec();
    }
    state.assertion_user_verified = user_verified;
    state.assertion_user_present = request.user_presence.unwrap_or(true);
    standard_assertion_response(state, index, client_data_hash, total)
}

fn authenticator_get_next_assertion(state: &mut FidoState) -> Result<Vec<u8>, Error> {
    let Some(&index) = state
        .assertion_enumeration
        .get(state.assertion_enumeration_offset)
    else {
        return Ok(vec![CTAP2_ERR_NO_CREDENTIALS]);
    };
    state.assertion_enumeration_offset += 1;
    let client_data_hash = state.assertion_client_data_hash.clone();
    standard_assertion_response(state, index, &client_data_hash, None)
}

fn standard_assertion_response(
    state: &mut FidoState,
    index: usize,
    client_data_hash: &[u8],
    total: Option<usize>,
) -> Result<Vec<u8>, Error> {
    let credential = state.credentials.get_mut(index).ok_or(CKR_DEVICE_ERROR)?;
    let include_user = credential.discoverable;
    let user_fields = if state.assertion_user_verified { 3 } else { 1 };
    credential.counter = credential.counter.saturating_add(1);
    let mut auth_data = sha256(credential.rp_id.as_bytes());
    auth_data.push(
        u8::from(state.assertion_user_present) | (u8::from(state.assertion_user_verified) << 2),
    );
    auth_data.extend_from_slice(&credential.counter.to_be_bytes());
    let mut signed = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(client_data_hash);
    let signature = credential
        .private_key
        .sign(SigningInput::Message(&signed))?;
    let mut response = vec![CTAP2_OK];
    let mut encoder = Encoder::new(&mut response);
    encoder
        .map(3 + u64::from(include_user) + u64::from(total.is_some()))
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .map(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("id")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&credential.credential_id)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("type")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("public-key")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&auth_data)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&signature)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    if include_user {
        encoder
            .u8(4)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .map(user_fields)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("id")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .bytes(&credential.user_id)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        if state.assertion_user_verified {
            encoder
                .str("name")
                .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
                .str(&credential.user_name)
                .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
                .str("displayName")
                .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
                .str(&credential.user_display_name)
                .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        }
    }
    if let Some(total) = total {
        encoder
            .u8(5)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .u64(u64::try_from(total).map_err(|_| Error::from(CKR_DEVICE_ERROR))?)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    }
    state.persistent_change = true;
    Ok(response)
}

fn authenticator_get_info(state: &FidoState) -> Result<Vec<u8>, Error> {
    let encrypted_identifier = encrypted_device_identifier(state)?;
    let mut response = vec![CTAP2_OK];
    let mut encoder = Encoder::new(&mut response);
    let configurable = state.permissioned_pin_uv_auth_tokens;
    let u2f = state.u2f_enabled && !state.policy.always_uv;
    encoder
        .map(if configurable { 12 } else { 10 })
        .map_err(|_| Error)?
        .u8(1)
        .map_err(|_| Error)?
        .array(if u2f { 3 } else { 2 })
        .map_err(|_| Error)?;
    if u2f {
        encoder.str("U2F_V2").map_err(|_| Error)?;
    }
    encoder
        .str("FIDO_2_0")
        .map_err(|_| Error)?
        .str("FIDO_2_1")
        .map_err(|_| Error)?
        .u8(2)
        .map_err(|_| Error)?
        .array(if configurable { 3 } else { 2 })
        .map_err(|_| Error)?
        .str("credProtect")
        .map_err(|_| Error)?
        .str("previewSign")
        .map_err(|_| Error)?;
    if configurable {
        encoder.str("minPinLength").map_err(|_| Error)?;
    }
    encoder
        .u8(3)
        .map_err(|_| Error)?
        .bytes(&[0x50; 16])
        .map_err(|_| Error)?
        .u8(4)
        .map_err(|_| Error)?;
    // Keep CTAP canonical CBOR order (encoded length, then lexical order).
    let options = [
        (
            "ep",
            configurable.then_some(state.policy.enterprise.is_some()),
        ),
        ("rk", Some(true)),
        ("plat", Some(false)),
        ("alwaysUv", configurable.then_some(state.policy.always_uv)),
        ("credMgmt", Some(true)),
        ("authnrCfg", configurable.then_some(true)),
        ("clientPin", Some(state.pin.is_some())),
        (
            "perCredMgmtRO",
            Some(configurable && state.pin_uv_auth_protocols.contains(&2)),
        ),
        ("pinUvAuthToken", Some(configurable)),
        ("setMinPINLength", configurable.then_some(true)),
    ];
    encoder
        .map(options.iter().filter(|(_, v)| v.is_some()).count() as u64)
        .map_err(|_| Error)?;
    for (name, value) in options {
        if let Some(value) = value {
            encoder
                .str(name)
                .map_err(|_| Error)?
                .bool(value)
                .map_err(|_| Error)?;
        }
    }
    encoder
        .u8(5)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u16(MAX_CTAP_MESSAGE_SIZE)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(6)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .array(
            u64::try_from(state.pin_uv_auth_protocols.len())
                .map_err(|_| Error::from(CKR_DEVICE_ERROR))?,
        )
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    for protocol in &state.pin_uv_auth_protocols {
        encoder
            .u8(*protocol)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    }
    encoder
        .u8(9)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .array(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .str("usb")
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(10)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .array(
            u64::try_from(state.credential_algorithms.len())
                .map_err(|_| Error::from(CKR_DEVICE_ERROR))?,
        )
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    for algorithm in &state.credential_algorithms {
        encoder
            .map(2)
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("alg")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .i64(algorithm.cose_identifier())
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("type")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .str("public-key")
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    }
    if configurable {
        encoder
            .u8(12)
            .map_err(|_| Error)?
            .bool(state.policy.force_change)
            .map_err(|_| Error)?;
    }
    encoder
        .u8(13)
        .map_err(|_| Error)?
        .u8(state.policy.min_pin)
        .map_err(|_| Error)?;
    if configurable {
        encoder
            .u8(16)
            .map_err(|_| Error)?
            .u8(config::MAX_RP_IDS)
            .map_err(|_| Error)?;
    }
    encoder
        .u8(25)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&encrypted_identifier)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(response)
}

fn encrypted_device_identifier(state: &FidoState) -> Result<Vec<u8>, Error> {
    let mut key = Zeroizing::new([0u8; 16]);
    let derived = software_key_core::digest::hkdf(
        software_key_core::digest::HashAlgorithm::Sha256,
        true,
        true,
        state.persistent_pin_uv_auth_token.as_ref(),
        Some(&[0u8; 32]),
        b"encIdentifier",
        key.len(),
    )
    .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    key.copy_from_slice(&derived);
    let mut iv = [0u8; AES_BLOCK_SIZE];
    getrandom::fill(&mut iv).map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    let ciphertext = aes_cbc(
        key.as_ref(),
        &iv,
        &state.device_identifier,
        Direction::Encrypt,
    )?;
    let mut encrypted = iv.to_vec();
    encrypted.extend_from_slice(&ciphertext);
    Ok(encrypted)
}

#[derive(Default)]
struct ClientPinRequest {
    protocol: Option<u8>,
    subcommand: Option<u8>,
    peer: Option<Vec<u8>>,
    auth: Option<Vec<u8>>,
    new_pin: Option<Vec<u8>>,
    pin_hash: Option<Vec<u8>>,
    permissions: Option<u8>,
    rp_id: Option<String>,
}

fn authenticator_client_pin(state: &mut FidoState, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let request = match decode_client_pin(payload) {
        Ok(request) => request,
        Err(status) => return Ok(vec![status]),
    };
    if request.subcommand == Some(1) {
        return pin_retries_response(state);
    }
    let Some(protocol) = request.protocol else {
        return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]);
    };
    if !state.pin_uv_auth_protocols.contains(&protocol) {
        return Ok(vec![CTAP1_ERR_INVALID_PARAMETER]);
    }
    match request.subcommand {
        Some(2) => key_agreement_response(state),
        Some(3) => set_pin(state, request),
        Some(4) => change_pin(state, request),
        Some(5 | 9) => pin_token(state, request),
        _ => Ok(vec![CTAP1_ERR_INVALID_COMMAND]),
    }
}

fn pin_retries_response(state: &FidoState) -> Result<Vec<u8>, Error> {
    let mut response = vec![CTAP2_OK];
    Encoder::new(&mut response)
        .map(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(state.pin_retries)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(4)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bool(state.consecutive_pin_failures >= 3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(response)
}

fn decode_client_pin(payload: &[u8]) -> Result<ClientPinRequest, u8> {
    let mut decoder = minicbor::Decoder::new(payload);
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    let mut request = ClientPinRequest::default();
    for _ in 0..count {
        match decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            1 if request.protocol.is_none() => {
                request.protocol = Some(decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?)
            }
            2 if request.subcommand.is_none() => {
                request.subcommand = Some(decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?)
            }
            3 if request.peer.is_none() => request.peer = Some(decode_cose_key(&mut decoder)?),
            4 if request.auth.is_none() => {
                request.auth = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            5 if request.new_pin.is_none() => {
                request.new_pin = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            6 if request.pin_hash.is_none() => {
                request.pin_hash = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            9 if request.permissions.is_none() => {
                request.permissions = Some(decoder.u8().map_err(|_| CTAP2_ERR_INVALID_CBOR)?)
            }
            10 if request.rp_id.is_none() => {
                request.rp_id = Some(
                    decoder
                        .str()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_owned(),
                )
            }
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    if decoder.position() != payload.len() {
        return Err(CTAP2_ERR_INVALID_CBOR);
    }
    Ok(request)
}

fn decode_cose_key(decoder: &mut minicbor::Decoder<'_>) -> Result<Vec<u8>, u8> {
    let count = decoder
        .map()
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
        .ok_or(CTAP2_ERR_INVALID_CBOR)?;
    let mut x = None;
    let mut y = None;
    for _ in 0..count {
        match decoder.i64().map_err(|_| CTAP2_ERR_INVALID_CBOR)? {
            -2 if x.is_none() => {
                x = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            -3 if y.is_none() => {
                y = Some(
                    decoder
                        .bytes()
                        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
                        .to_vec(),
                )
            }
            _ => decoder.skip().map_err(|_| CTAP2_ERR_INVALID_CBOR)?,
        }
    }
    let (x, y) = (
        x.ok_or(CTAP2_ERR_MISSING_PARAMETER)?,
        y.ok_or(CTAP2_ERR_MISSING_PARAMETER)?,
    );
    if x.len() != 32 || y.len() != 32 {
        return Err(CTAP2_ERR_INVALID_CBOR);
    }
    let mut point = Vec::with_capacity(65);
    point.push(4);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    SoftwarePublicKey::Ec {
        curve: EcCurve::P256,
        uncompressed: point.clone(),
    }
    .validate()
    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
    Ok(point)
}

fn key_agreement_response(state: &mut FidoState) -> Result<Vec<u8>, Error> {
    let secret = SoftwareSigningKey::generate_for_kind(KeyKind::Ec(EcCurve::P256))
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    let SoftwarePublicKey::Ec {
        uncompressed: public,
        ..
    } = secret.public_key()
    else {
        return Err(Error::from(CKR_DEVICE_ERROR));
    };
    let mut response = vec![CTAP2_OK];
    let mut encoder = Encoder::new(&mut response);
    encoder
        .map(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    encode_cose_key(&mut encoder, &public[1..33], &public[33..])?;
    state.key_agreement = Some(secret);
    Ok(response)
}

fn set_pin(state: &mut FidoState, request: ClientPinRequest) -> Result<Vec<u8>, Error> {
    if state.pin.is_some() {
        return Ok(vec![CTAP2_ERR_PIN_POLICY_VIOLATION]);
    }
    let protocol = request.protocol.ok_or(CKR_DEVICE_ERROR)?;
    let shared = match shared_secret(state, request.peer.as_ref(), protocol) {
        Ok(shared) => shared,
        Err(status) => return Ok(vec![status]),
    };
    let encrypted = match request.new_pin {
        Some(value) => value,
        None => return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]),
    };
    if !authenticate(protocol, &shared[..32], &encrypted, request.auth.as_deref()) {
        return Ok(vec![CTAP2_ERR_PIN_AUTH_INVALID]);
    }
    let plaintext = match decrypt(protocol, &shared, &encrypted) {
        Ok(value) => value,
        Err(status) => return Ok(vec![status]),
    };
    let Some(pin) = padded_pin(&plaintext, state.policy.min_pin) else {
        return Ok(vec![CTAP2_ERR_PIN_POLICY_VIOLATION]);
    };
    state.pin = Some(Zeroizing::new(pin));
    state.invalidate_pin_tokens()?;
    state.key_agreement = None;
    state.persistent_change = true;
    Ok(vec![CTAP2_OK])
}

fn change_pin(state: &mut FidoState, request: ClientPinRequest) -> Result<Vec<u8>, Error> {
    if state.pin.is_none() {
        return Ok(vec![CTAP2_ERR_PIN_NOT_SET]);
    }
    if let Some(status) = state.pin_block_status() {
        return Ok(vec![status]);
    }
    let protocol = request.protocol.ok_or(CKR_DEVICE_ERROR)?;
    let shared = match shared_secret(state, request.peer.as_ref(), protocol) {
        Ok(shared) => shared,
        Err(status) => return Ok(vec![status]),
    };
    let (new_pin, old_hash) = match (request.new_pin, request.pin_hash) {
        (Some(new_pin), Some(old_hash)) => (new_pin, old_hash),
        _ => return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]),
    };
    let mut authenticated = new_pin.clone();
    authenticated.extend_from_slice(&old_hash);
    if !authenticate(
        protocol,
        &shared[..32],
        &authenticated,
        request.auth.as_deref(),
    ) {
        return Ok(vec![CTAP2_ERR_PIN_AUTH_INVALID]);
    }
    if let Err(status) = state.verify_pin_hash(protocol, &shared, &old_hash) {
        return Ok(vec![status]);
    }
    let plaintext = match decrypt(protocol, &shared, &new_pin) {
        Ok(value) => value,
        Err(status) => return Ok(vec![status]),
    };
    let Some(pin) = padded_pin(&plaintext, state.policy.min_pin) else {
        return Ok(vec![CTAP2_ERR_PIN_POLICY_VIOLATION]);
    };
    if state.policy.force_change
        && state
            .pin
            .as_ref()
            .is_some_and(|old| bool::from(old.as_slice().ct_eq(&pin)))
    {
        return Ok(vec![CTAP2_ERR_PIN_POLICY_VIOLATION]);
    }
    state.policy.force_change = false;
    state.pin = Some(Zeroizing::new(pin));
    state.invalidate_pin_tokens()?;
    state.key_agreement = None;
    state.persistent_change = true;
    Ok(vec![CTAP2_OK])
}

fn pin_token(state: &mut FidoState, request: ClientPinRequest) -> Result<Vec<u8>, Error> {
    let permissions = if request.subcommand == Some(5) {
        if request.permissions.is_some() || request.rp_id.is_some() {
            return Ok(vec![CTAP1_ERR_INVALID_PARAMETER]);
        }
        MC | GA
    } else {
        if !state.permissioned_pin_uv_auth_tokens {
            return Ok(vec![CTAP1_ERR_INVALID_COMMAND]);
        }
        let Some(permissions) = request.permissions else {
            return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]);
        };
        if permissions == 0 {
            return Ok(vec![CTAP1_ERR_INVALID_PARAMETER]);
        }
        if permissions & !(MC | GA | CM | ACFG | PCMR) != 0
            || (permissions & PCMR != 0 && (permissions & 0x3f != 0 || request.protocol != Some(2)))
        {
            return Ok(vec![CTAP2_ERR_UNAUTHORIZED_PERMISSION]);
        }
        if permissions & (MC | GA) != 0 && request.rp_id.is_none() {
            return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]);
        }
        permissions
    };
    if state.pin.is_none() {
        return Ok(vec![CTAP2_ERR_PIN_NOT_SET]);
    }
    if let Some(status) = state.pin_block_status() {
        return Ok(vec![status]);
    }
    let protocol = request.protocol.ok_or(CKR_DEVICE_ERROR)?;
    let shared = match shared_secret(state, request.peer.as_ref(), protocol) {
        Ok(shared) => shared,
        Err(status) => return Ok(vec![status]),
    };
    let Some(hash) = request.pin_hash else {
        return Ok(vec![CTAP2_ERR_MISSING_PARAMETER]);
    };
    if let Err(status) = state.verify_pin_hash(protocol, &shared, &hash) {
        return Ok(vec![status]);
    }
    if state.policy.force_change {
        return Ok(vec![if request.subcommand == Some(5) {
            CTAP2_ERR_PIN_INVALID
        } else {
            CTAP2_ERR_PIN_POLICY_VIOLATION
        }]);
    }
    let encrypted = if permissions == PCMR {
        state.persistent_token_granted = true;
        encrypt(protocol, &shared, &state.persistent_pin_uv_auth_token)?
    } else {
        state.reset_connection();
        let token = Token::new(protocol, permissions, request.rp_id)?;
        let encrypted = encrypt(protocol, &shared, &token.secret)?;
        state.operation_token = Some(token);
        encrypted
    };
    let mut response = vec![CTAP2_OK];
    Encoder::new(&mut response)
        .map(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(&encrypted)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    state.key_agreement = None;
    Ok(response)
}

fn shared_secret(
    state: &FidoState,
    peer: Option<&Vec<u8>>,
    protocol: u8,
) -> Result<Zeroizing<Vec<u8>>, u8> {
    let secret = state
        .key_agreement
        .as_ref()
        .ok_or(CTAP2_ERR_MISSING_PARAMETER)?;
    let peer = peer.ok_or(CTAP2_ERR_MISSING_PARAMETER)?;
    let z = derive_with_signing_key(secret, peer).map_err(|_| CTAP2_ERR_PIN_INVALID)?;
    match protocol {
        1 => Ok(Zeroizing::new(sha256(&z))),
        2 => {
            let mut output = Zeroizing::new(vec![0u8; 64]);
            let hmac_key = software_key_core::digest::hkdf(
                software_key_core::digest::HashAlgorithm::Sha256,
                true,
                true,
                &z,
                Some(&[0u8; 32]),
                b"CTAP2 HMAC key",
                32,
            )
            .map_err(|_| CTAP2_ERR_PIN_INVALID)?;
            let aes_key = software_key_core::digest::hkdf(
                software_key_core::digest::HashAlgorithm::Sha256,
                true,
                true,
                &z,
                Some(&[0u8; 32]),
                b"CTAP2 AES key",
                32,
            )
            .map_err(|_| CTAP2_ERR_PIN_INVALID)?;
            output[..32].copy_from_slice(&hmac_key);
            output[32..].copy_from_slice(&aes_key);
            Ok(output)
        }
        _ => Err(CTAP2_ERR_MISSING_PARAMETER),
    }
}

fn encode_cose_key(encoder: &mut Encoder<&mut Vec<u8>>, x: &[u8], y: &[u8]) -> Result<(), Error> {
    encoder
        .map(5)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-25)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .u8(1)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-2)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(x)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .i8(-3)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
        .bytes(y)
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(())
}

fn decrypt(protocol: u8, key: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, u8> {
    let result = match protocol {
        1 if key.len() == 32
            && !ciphertext.is_empty()
            && ciphertext.len().is_multiple_of(AES_BLOCK_SIZE) =>
        {
            aes_cbc(key, &[0u8; AES_BLOCK_SIZE], ciphertext, Direction::Decrypt)
        }
        2 if key.len() == 64
            && ciphertext.len() >= AES_BLOCK_SIZE * 2
            && ciphertext.len().is_multiple_of(AES_BLOCK_SIZE) =>
        {
            aes_cbc(
                &key[32..],
                &ciphertext[..AES_BLOCK_SIZE],
                &ciphertext[AES_BLOCK_SIZE..],
                Direction::Decrypt,
            )
        }
        _ => return Err(CTAP2_ERR_INVALID_CBOR),
    };
    result
        .map(Zeroizing::new)
        .map_err(|_| CTAP2_ERR_PIN_INVALID)
}

fn encrypt(protocol: u8, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    if !plaintext.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(CKR_DEVICE_ERROR.into());
    }
    match protocol {
        1 if key.len() == 32 => Ok(aes_cbc(
            key,
            &[0u8; AES_BLOCK_SIZE],
            plaintext,
            Direction::Encrypt,
        )?),
        2 if key.len() == 64 => {
            let mut iv = [0u8; AES_BLOCK_SIZE];
            getrandom::fill(&mut iv).map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
            let ciphertext = aes_cbc(&key[32..], &iv, plaintext, Direction::Encrypt)?;
            let mut output = iv.to_vec();
            output.extend_from_slice(&ciphertext);
            Ok(output)
        }
        _ => Err(CKR_DEVICE_ERROR.into()),
    }
}

fn authenticate(protocol: u8, key: &[u8], message: &[u8], supplied: Option<&[u8]>) -> bool {
    let Some(supplied) = supplied else {
        return false;
    };
    let Ok(output) = software_key_core::digest::hmac(
        software_key_core::digest::HashAlgorithm::Sha256,
        key,
        message,
    ) else {
        return false;
    };
    let expected = match protocol {
        1 => &output[..16],
        2 => output.as_slice(),
        _ => return false,
    };
    bool::from(expected.ct_eq(supplied))
}

fn padded_pin(plaintext: &[u8], minimum: u8) -> Option<Vec<u8>> {
    let end = plaintext
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(plaintext.len());
    let pin = plaintext.get(..end)?;
    let text = std::str::from_utf8(pin).ok()?;
    if pin.len() > 63 || text.chars().count() < usize::from(minimum) {
        return None;
    }
    Some(pin.to_vec())
}

fn pin_hash_matches(protocol: u8, shared: &[u8], encrypted: &[u8], pin: &[u8]) -> bool {
    let Ok(mut supplied) = decrypt(protocol, shared, encrypted) else {
        return false;
    };
    let expected = sha256(pin);
    let matches = supplied.len() == 16 && bool::from(supplied.as_slice().ct_eq(&expected[..16]));
    supplied.zeroize();
    matches
}

#[cfg(test)]
mod tests {
    mod policy;

    #[test]
    fn request_decoders_handle_each_cbor_leading_byte_and_truncation() {
        for head in 0..=255 {
            let input = [head, 1, 0x41, 0x01, 2, 0xa0, 3, 0x80];
            for end in 0..=input.len() {
                let _ = super::decode_preview_request(&input[..end], true);
                let _ = super::decode_preview_request(&input[..end], false);
                let _ = super::decode_subcommand(&input[..end]);
            }
        }
    }

    use super::*;

    // Credential/algorithm vectors below use a deterministic authorization
    // fixture. Authorization-policy tests call super::exchange directly.
    fn exchange_with_vector_authorization(state: &mut FidoState, request: &[u8]) -> Vec<u8> {
        if matches!(request.first(), Some(0x01 | 0x02 | 0x0a)) {
            let mut token = Token::new(2, MC | GA | CM, None).unwrap();
            token.secret.fill(0x5a);
            state.operation_token = Some(token);
        }
        super::exchange(state, request)
    }

    fn issue_authorization(
        state: &mut FidoState,
        protocol: u8,
        permissions: u8,
        rp: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, u8> {
        let mut request = pin_request(state, protocol, 9, b"123456", false);
        let decoded = decode_client_pin(&request[1..]).unwrap();
        let shared = shared_secret(state, decoded.peer.as_ref(), protocol).unwrap();
        request.truncate(request.len() - 2);
        request[1] = if rp.is_some() { 0xa6 } else { 0xa5 };
        let mut encoder = Encoder::new(&mut request);
        encoder.u8(9).unwrap().u8(permissions).unwrap();
        if let Some(rp) = rp {
            encoder.u8(10).unwrap().str(rp).unwrap();
        }
        let response = super::exchange(state, &request);
        if response[0] != 0 {
            return Err(response[0]);
        }
        let mut decoder = minicbor::Decoder::new(&response[1..]);
        assert_eq!(decoder.map().unwrap(), Some(1));
        assert_eq!(decoder.u8().unwrap(), 2);
        decrypt(protocol, &shared, decoder.bytes().unwrap())
    }

    fn sign_fixture_request(mut request: Vec<u8>, token: &[u8], message: &[u8]) -> Vec<u8> {
        let position = request
            .windows(32)
            .position(|window| window == pin_auth(message))
            .unwrap();
        let mac = software_key_core::digest::hmac(
            software_key_core::digest::HashAlgorithm::Sha256,
            token,
            message,
        )
        .unwrap();
        request[position..position + 32].copy_from_slice(&mac);
        request
    }

    #[test]
    fn permissioned_tokens_enforce_operation_rp_and_single_touch_use() {
        let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
        let request = make_credential_request("example.com", 0x61, &[-7]);
        assert_eq!(
            super::exchange(&mut state, &request),
            [CTAP2_ERR_PIN_AUTH_INVALID]
        );
        for (permission, rp) in [(GA, "example.com"), (MC, "other.example")] {
            let token = issue_authorization(&mut state, 2, permission, Some(rp)).unwrap();
            let request = sign_fixture_request(request.clone(), &token, &[0x61; 32]);
            assert_eq!(
                super::exchange(&mut state, &request),
                [CTAP2_ERR_PIN_AUTH_INVALID]
            );
            assert!(state.credentials.is_empty());
        }
        let old = issue_authorization(&mut state, 2, MC, Some("example.com")).unwrap();
        let token = issue_authorization(&mut state, 2, MC, Some("example.com")).unwrap();
        assert_ne!(old, token);
        assert_eq!(
            super::exchange(
                &mut state,
                &sign_fixture_request(request.clone(), &old, &[0x61; 32])
            ),
            [CTAP2_ERR_PIN_AUTH_INVALID]
        );
        let request = sign_fixture_request(request, &token, &[0x61; 32]);
        assert_eq!(super::exchange(&mut state, &request)[0], CTAP2_OK);
        assert_eq!(
            super::exchange(&mut state, &request),
            [CTAP2_ERR_PIN_AUTH_INVALID]
        );
        assert_eq!(state.credentials.len(), 1);
    }

    #[test]
    fn persistent_read_only_token_survives_restart_but_not_pin_change() {
        let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
        state
            .credentials
            .push(test_credential(vec![0x22; 32], "example.com", None));
        let token = issue_authorization(&mut state, 2, PCMR, None).unwrap();
        let read = sign_fixture_request(management_request(1, None), &token, &[1]);
        assert_eq!(super::exchange(&mut state, &read)[0], CTAP2_OK);
        let delete = sign_fixture_request(management_request(6, None), &token, &[6]);
        assert_eq!(
            super::exchange(&mut state, &delete),
            [CTAP2_ERR_PIN_AUTH_INVALID]
        );
        let make = sign_fixture_request(
            make_credential_request("example.com", 0x61, &[-7]),
            &token,
            &[0x61; 32],
        );
        assert_eq!(
            super::exchange(&mut state, &make),
            [CTAP2_ERR_PIN_AUTH_INVALID]
        );
        state = FidoState::decode_persistent(
            &state.encode_persistent().unwrap(),
            [0x11; 16],
            FidoConfiguration::default(),
        )
        .unwrap();
        assert_eq!(super::exchange(&mut state, &read)[0], CTAP2_OK);
        let operation = issue_authorization(&mut state, 2, CM, None).unwrap();
        assert_ne!(operation, token);
        assert_eq!(super::exchange(&mut state, &read)[0], CTAP2_OK);
        let change = pin_request(&mut state, 2, 4, b"123456", false);
        assert_eq!(super::exchange(&mut state, &change), [CTAP2_OK]);
        assert_eq!(
            super::exchange(&mut state, &read),
            [CTAP2_ERR_PIN_AUTH_INVALID]
        );
        assert!(state.operation_token.is_none());
        assert!(!state.persistent_token_granted);
        assert_ne!(state.persistent_pin_uv_auth_token, token);
    }

    #[test]
    fn invalid_permission_requests_do_not_consume_pin_retries() {
        let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
        for permissions in [8, 16, 128, PCMR | ACFG, PCMR | CM, PCMR | MC] {
            assert_eq!(
                issue_authorization(&mut state, 2, permissions, None),
                Err(CTAP2_ERR_UNAUTHORIZED_PERMISSION)
            );
        }
        assert_eq!(
            issue_authorization(&mut state, 2, 0, None),
            Err(CTAP1_ERR_INVALID_PARAMETER)
        );
        assert_eq!(
            issue_authorization(&mut state, 2, MC, None),
            Err(CTAP2_ERR_MISSING_PARAMETER)
        );
        assert_eq!(state.pin_retries, PIN_RETRIES);
        assert_eq!(
            issue_authorization(&mut state, 1, PCMR, None),
            Err(CTAP2_ERR_UNAUTHORIZED_PERMISSION)
        );
    }

    #[test]
    fn scoped_management_cannot_read_global_metadata_or_other_rps() {
        let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
        let token = issue_authorization(&mut state, 2, CM, Some("example.com")).unwrap();
        let read = sign_fixture_request(management_request(1, None), &token, &[1]);
        assert_eq!(
            super::exchange(&mut state, &read),
            [CTAP2_ERR_PIN_AUTH_INVALID]
        );
        for rp in ["example.com", "other.example"] {
            let mut parameters = Vec::new();
            Encoder::new(&mut parameters)
                .map(1)
                .unwrap()
                .u8(1)
                .unwrap()
                .bytes(&sha256(rp.as_bytes()))
                .unwrap();
            let mut message = vec![4];
            message.extend_from_slice(&parameters);
            let read =
                sign_fixture_request(management_request(4, Some(&parameters)), &token, &message);
            let status = if rp == "example.com" {
                CTAP2_ERR_NO_CREDENTIALS
            } else {
                CTAP2_ERR_PIN_AUTH_INVALID
            };
            assert_eq!(super::exchange(&mut state, &read), [status]);
        }
        state.power_cycle();
        assert_eq!(
            super::exchange(&mut state, &read),
            [CTAP2_ERR_PIN_AUTH_INVALID]
        );
    }

    fn pin_request(
        state: &mut FidoState,
        protocol: u8,
        subcommand: u8,
        pin: &[u8],
        bad_mac: bool,
    ) -> Vec<u8> {
        key_agreement_response(state).unwrap();
        let peer = SoftwareSigningKey::generate_for_kind(KeyKind::Ec(EcCurve::P256)).unwrap();
        let SoftwarePublicKey::Ec {
            uncompressed: point,
            ..
        } = peer.public_key()
        else {
            panic!()
        };
        let shared = shared_secret(state, Some(&point), protocol).unwrap();
        let hash = encrypt(protocol, &shared, &sha256(pin)[..16]).unwrap();
        let mut output = vec![AUTHENTICATOR_CLIENT_PIN];
        let mut encoder = Encoder::new(&mut output);
        encoder
            .map(if subcommand == 4 {
                6
            } else if subcommand == 9 {
                5
            } else {
                4
            })
            .unwrap()
            .u8(1)
            .unwrap()
            .u8(protocol)
            .unwrap()
            .u8(2)
            .unwrap()
            .u8(subcommand)
            .unwrap()
            .u8(3)
            .unwrap();
        encode_cose_key(&mut encoder, &point[1..33], &point[33..]).unwrap();
        if subcommand == 4 {
            let mut padded = [0u8; 64];
            padded[..6].copy_from_slice(b"654321");
            let encrypted = encrypt(protocol, &shared, &padded).unwrap();
            let mut authenticated = encrypted.clone();
            authenticated.extend_from_slice(&hash);
            let mut auth = software_key_core::digest::hmac(
                software_key_core::digest::HashAlgorithm::Sha256,
                &shared[..32],
                &authenticated,
            )
            .unwrap();
            if protocol == 1 {
                auth.truncate(16);
            }
            if bad_mac {
                auth[0] ^= 1;
            }
            encoder
                .u8(4)
                .unwrap()
                .bytes(&auth)
                .unwrap()
                .u8(5)
                .unwrap()
                .bytes(&encrypted)
                .unwrap();
        }
        encoder.u8(6).unwrap().bytes(&hash).unwrap();
        if subcommand == 9 {
            encoder.u8(9).unwrap().u8(CM).unwrap();
        }
        output
    }

    #[test]
    fn pin_retries_block_persist_and_require_power_cycle_for_both_protocols() {
        for protocol in [1, 2] {
            let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
            for remaining in (0..PIN_RETRIES).rev() {
                let request = pin_request(&mut state, protocol, 5, b"wrong", false);
                let expected = if remaining == 0 {
                    CTAP2_ERR_PIN_BLOCKED
                } else if state.consecutive_pin_failures == 2 {
                    CTAP2_ERR_PIN_AUTH_BLOCKED
                } else {
                    CTAP2_ERR_PIN_INVALID
                };
                assert_eq!(
                    exchange_with_vector_authorization(&mut state, &request),
                    [expected]
                );
                assert_eq!(state.pin_retries, remaining);
                assert!(state.key_agreement.is_none());
                assert!(state.take_persistent_change());
                if expected == CTAP2_ERR_PIN_AUTH_BLOCKED {
                    state.reset_connection();
                    let correct = pin_request(&mut state, protocol, 5, b"123456", false);
                    assert_eq!(
                        exchange_with_vector_authorization(&mut state, &correct),
                        [CTAP2_ERR_PIN_AUTH_BLOCKED]
                    );
                    assert_eq!(
                        pin_retries_response(&state).unwrap(),
                        [0, 0xa2, 3, remaining, 4, 0xf5]
                    );
                    state.power_cycle();
                }
                let restored = FidoState::decode_persistent(
                    &state.encode_persistent().unwrap(),
                    [0x11; 16],
                    FidoConfiguration::default(),
                )
                .unwrap();
                assert_eq!(restored.pin_retries, remaining);
            }
            state = FidoState::decode_persistent(
                &state.encode_persistent().unwrap(),
                [0x11; 16],
                FidoConfiguration::default(),
            )
            .unwrap();
            state.power_cycle();
            for subcommand in [4, 5, 9] {
                let request = pin_request(&mut state, protocol, subcommand, b"123456", false);
                assert_eq!(
                    exchange_with_vector_authorization(&mut state, &request),
                    [CTAP2_ERR_PIN_BLOCKED]
                );
            }
        }
    }

    #[test]
    fn change_pin_mac_failure_does_not_consume_pin_retries() {
        for protocol in [1, 2] {
            let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
            let request = pin_request(&mut state, protocol, 4, b"wrong", true);
            assert_eq!(
                exchange_with_vector_authorization(&mut state, &request),
                [CTAP2_ERR_PIN_AUTH_INVALID]
            );
            assert_eq!(state.pin_retries, PIN_RETRIES);
            assert!(!state.take_persistent_change());
            let request = pin_request(&mut state, protocol, 4, b"wrong", false);
            assert_eq!(
                exchange_with_vector_authorization(&mut state, &request),
                [CTAP2_ERR_PIN_INVALID]
            );
            assert_eq!(state.pin_retries, PIN_RETRIES - 1);
            let request = pin_request(&mut state, protocol, 4, b"123456", false);
            assert_eq!(
                exchange_with_vector_authorization(&mut state, &request),
                [CTAP2_OK]
            );
            assert_eq!(state.pin_retries, PIN_RETRIES);
            assert_eq!(state.consecutive_pin_failures, 0);
            assert_eq!(
                state.pin.as_deref().map(|p| p.as_slice()),
                Some(b"654321".as_slice())
            );
        }
    }

    #[test]
    fn correct_pin_token_resets_retries_and_malformed_hash_consumes_one() {
        for protocol in [1, 2] {
            let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
            for subcommand in [5, 9] {
                let request = pin_request(&mut state, protocol, subcommand, b"wrong", false);
                assert_eq!(
                    exchange_with_vector_authorization(&mut state, &request),
                    [CTAP2_ERR_PIN_INVALID]
                );
                let request = pin_request(&mut state, protocol, subcommand, b"123456", false);
                assert_eq!(
                    exchange_with_vector_authorization(&mut state, &request)[0],
                    CTAP2_OK
                );
                assert_eq!(state.pin_retries, PIN_RETRIES);
                assert_eq!(state.consecutive_pin_failures, 0);
            }
            assert_eq!(
                state.verify_pin_hash(protocol, &[0; 64], &[1]),
                Err(CTAP2_ERR_PIN_INVALID)
            );
            assert_eq!(state.pin_retries, PIN_RETRIES - 1);
        }
    }

    #[test]
    fn persistent_retry_field_is_required_and_validated() {
        let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
        state.pin_retries = PIN_RETRIES + 1;
        assert!(
            FidoState::decode_persistent(
                &state.encode_persistent().unwrap(),
                [0x11; 16],
                FidoConfiguration::default()
            )
            .is_err()
        );
        state.pin_retries = PIN_RETRIES;
        let mut encoded = state.encode_persistent().unwrap();
        encoded[0] = 0xa4;
        let mut decoder = minicbor::Decoder::new(&encoded);
        decoder.map().unwrap();
        for _ in 0..4 {
            decoder.skip().unwrap();
            decoder.skip().unwrap();
        }
        let length = decoder.position();
        encoded.truncate(length);
        assert!(
            FidoState::decode_persistent(&encoded, [0x11; 16], FidoConfiguration::default())
                .is_err()
        );
        encoded[2] = 2;
        let restored =
            FidoState::decode_persistent(&encoded, [0x11; 16], FidoConfiguration::default())
                .unwrap();
        assert_eq!(restored.pin_retries, PIN_RETRIES);
        assert_eq!(restored.pin, state.pin);
    }

    #[test]
    fn selection_accepts_an_empty_request_for_transport_gated_touch() {
        let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &[AUTHENTICATOR_SELECTION]),
            [CTAP2_OK]
        );
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &[AUTHENTICATOR_SELECTION, 0xa0]),
            [CTAP1_ERR_INVALID_COMMAND]
        );
    }

    #[test]
    fn presence_policy_defaults_to_touch_and_validates_silent_requests() {
        for presence in [None, Some(true), Some(false)] {
            let mut request = vec![AUTHENTICATOR_GET_ASSERTION];
            let mut encoder = Encoder::new(&mut request);
            encoder
                .map(2 + u64::from(presence.is_some()))
                .unwrap()
                .u8(1)
                .unwrap()
                .str("presence.example")
                .unwrap()
                .u8(2)
                .unwrap()
                .bytes(&[0x44; 32])
                .unwrap();
            if let Some(presence) = presence {
                encoder
                    .u8(5)
                    .unwrap()
                    .map(1)
                    .unwrap()
                    .str("up")
                    .unwrap()
                    .bool(presence)
                    .unwrap();
            }
            assert_eq!(requires_user_presence(&request), presence.unwrap_or(true));
            if presence == Some(false) {
                request.pop();
                assert!(requires_user_presence(&request));
                Encoder::new(&mut request).str("false").unwrap();
                assert!(requires_user_presence(&request));
            }
        }
        for command in [0x01, 0x02, 0x07, 0x0b] {
            assert!(requires_user_presence(&[command]));
        }
        for command in [0x04, 0x06, 0x08, 0x0a] {
            assert!(!requires_user_presence(&[command]));
        }
    }

    #[test]
    fn assertions_sign_requested_presence_and_keep_it_for_next_assertion() {
        for presence in [None, Some(true), Some(false)] {
            for verified in [false, true] {
                let mut state = FidoState::new(*b"virtual-test-id!", FidoConfiguration::default());
                for marker in [0x22, 0x33] {
                    state.credentials.push(test_credential(
                        vec![marker; 32],
                        "presence.example",
                        None,
                    ));
                }
                let public = state.credentials[0].private_key.key.public_key();
                let challenge = [0x44; 32];
                let mut request = vec![AUTHENTICATOR_GET_ASSERTION];
                let mut encoder = Encoder::new(&mut request);
                encoder
                    .map(2 + u64::from(presence.is_some()) + if verified { 2 } else { 0 })
                    .unwrap()
                    .u8(1)
                    .unwrap()
                    .str("presence.example")
                    .unwrap()
                    .u8(2)
                    .unwrap()
                    .bytes(&challenge)
                    .unwrap();
                if let Some(presence) = presence {
                    encoder
                        .u8(5)
                        .unwrap()
                        .map(1)
                        .unwrap()
                        .str("up")
                        .unwrap()
                        .bool(presence)
                        .unwrap();
                }
                if verified {
                    encoder
                        .u8(6)
                        .unwrap()
                        .bytes(&pin_auth(&challenge))
                        .unwrap()
                        .u8(7)
                        .unwrap()
                        .u8(2)
                        .unwrap();
                }
                let first = exchange_with_vector_authorization(&mut state, &request);
                let next = exchange_with_vector_authorization(
                    &mut state,
                    &[AUTHENTICATOR_GET_NEXT_ASSERTION],
                );
                for response in [first, next] {
                    assert_eq!(response[0], CTAP2_OK);
                    let mut signed = assertion_authenticator_data(&response[1..]);
                    assert_eq!(
                        signed[32],
                        u8::from(presence.unwrap_or(true)) | (u8::from(verified) << 2)
                    );
                    signed.extend_from_slice(&challenge);
                    let signature =
                        ecdsa_signature_from_der(&assertion_signature_bytes(&response[1..]), 32)
                            .unwrap();
                    public
                        .verify_message(SignatureScheme::EcdsaP256Sha256, &signed, &signature)
                        .unwrap();
                }
            }
        }
    }

    #[test]
    fn assertion_user_entity_respects_discoverability_and_verification() {
        let mut state = FidoState::new(*b"virtual-test-id!", FidoConfiguration::default());
        state
            .credentials
            .push(test_credential(vec![0x22; 32], "privacy.example", None));

        let response = standard_assertion_response(&mut state, 0, &[0x33; 32], None).unwrap();
        assert_eq!(assertion_user_field_count(&response[1..]), Some(1));

        state.assertion_user_verified = true;
        let response = standard_assertion_response(&mut state, 0, &[0x44; 32], None).unwrap();
        assert_eq!(assertion_user_field_count(&response[1..]), Some(3));

        state.credentials[0].discoverable = false;
        let response = standard_assertion_response(&mut state, 0, &[0x55; 32], None).unwrap();
        assert_eq!(assertion_user_field_count(&response[1..]), None);
    }
    use p256::ecdsa::{Signature, VerifyingKey};
    use signature::hazmat::PrehashVerifier;

    const CONTEXT: &[u8] = b"ARKG-P256.test vectors";
    const EXPECTED_PUBLIC_KEY: &str = "04572a111ce5cfd2a67d56a0f7c684184b16ccd212490dc9c5b579df749647d107dac2a1b197cc10d2376559ad6df6bc107318d5cfb90def9f4a1f5347e086c2cd";
    const EXPECTED_TICKET: &str = "27987995f184a44cfa548d104b0a461d0487fc739dbcdabc293ac5469221da91b220e04c681074ec4692a76ffacb9043dec2847ea9060fd42da267f66852e63589f0c00dc88f290d660c65a65a50c86361";

    #[test]
    fn ppuat_decrypts_a_stable_device_identifier() {
        let identifier = *b"virtual-test-id!";
        let state = FidoState::new(identifier, FidoConfiguration::default());
        let encrypted = encrypted_device_identifier(&state).unwrap();
        assert_eq!(encrypted.len(), AES_BLOCK_SIZE * 2);

        let mut key = [0u8; 16];
        key.copy_from_slice(
            &software_key_core::digest::hkdf(
                software_key_core::digest::HashAlgorithm::Sha256,
                true,
                true,
                state.persistent_pin_uv_auth_token.as_ref(),
                Some(&[0u8; 32]),
                b"encIdentifier",
                16,
            )
            .unwrap(),
        );
        let decrypted = aes_cbc(
            &key,
            &encrypted[..AES_BLOCK_SIZE],
            &encrypted[AES_BLOCK_SIZE..],
            Direction::Decrypt,
        )
        .unwrap();
        assert_eq!(decrypted, identifier);
    }

    #[test]
    fn client_pin_reports_retries_for_management_clients() {
        let mut state = FidoState::new(*b"virtual-test-id!", FidoConfiguration::default());
        let mut request = vec![AUTHENTICATOR_CLIENT_PIN];
        Encoder::new(&mut request)
            .map(2)
            .unwrap()
            .u8(1)
            .unwrap()
            .u8(2)
            .unwrap()
            .u8(2)
            .unwrap()
            .u8(1)
            .unwrap();

        let response = exchange_with_vector_authorization(&mut state, &request);
        assert_eq!(response[0], CTAP2_OK);
        let mut decoder = minicbor::Decoder::new(&response[1..]);
        assert_eq!(decoder.map().unwrap(), Some(2));
        assert_eq!(decoder.u8().unwrap(), 3);
        assert_eq!(decoder.u8().unwrap(), PIN_RETRIES);
        assert_eq!(decoder.u8().unwrap(), 4);
        assert!(!decoder.bool().unwrap());
    }

    #[test]
    fn get_info_uses_canonical_option_key_order() {
        let mut state = FidoState::new(*b"virtual-test-id!", FidoConfiguration::default());
        let response = exchange_with_vector_authorization(&mut state, &[AUTHENTICATOR_GET_INFO]);
        assert_eq!(response[0], CTAP2_OK);

        let mut decoder = minicbor::Decoder::new(&response[1..]);
        let fields = decoder.map().unwrap().unwrap();
        let mut versions = Vec::new();
        let mut options = Vec::new();
        let mut encrypted_identifier = None;
        for _ in 0..fields {
            match decoder.u8().unwrap() {
                1 => {
                    let count = decoder.array().unwrap().unwrap();
                    for _ in 0..count {
                        versions.push(decoder.str().unwrap().to_owned());
                    }
                }
                4 => {
                    let count = decoder.map().unwrap().unwrap();
                    for _ in 0..count {
                        options.push((decoder.str().unwrap().to_owned(), decoder.bool().unwrap()));
                    }
                }
                25 => encrypted_identifier = Some(decoder.bytes().unwrap().to_vec()),
                _ => decoder.skip().unwrap(),
            }
        }

        assert_eq!(versions, ["U2F_V2", "FIDO_2_0", "FIDO_2_1"]);
        assert_eq!(
            options,
            [
                ("ep".to_owned(), false),
                ("rk".to_owned(), true),
                ("plat".to_owned(), false),
                ("alwaysUv".to_owned(), false),
                ("credMgmt".to_owned(), true),
                ("authnrCfg".to_owned(), true),
                ("clientPin".to_owned(), true),
                ("perCredMgmtRO".to_owned(), true),
                ("pinUvAuthToken".to_owned(), true),
                ("setMinPINLength".to_owned(), true),
            ]
        );
        assert_eq!(encrypted_identifier.unwrap().len(), AES_BLOCK_SIZE * 2);
    }

    #[test]
    fn credential_management_reports_resident_credential_metadata() {
        let mut state = FidoState::new(*b"virtual-test-id!", FidoConfiguration::default());
        let mut request = vec![AUTHENTICATOR_CREDENTIAL_MANAGEMENT];
        Encoder::new(&mut request)
            .map(3)
            .unwrap()
            .u8(1)
            .unwrap()
            .u8(1)
            .unwrap()
            .u8(3)
            .unwrap()
            .u8(2)
            .unwrap()
            .u8(4)
            .unwrap()
            .bytes(&pin_auth(&[1]))
            .unwrap();

        let response = exchange_with_vector_authorization(&mut state, &request);
        assert_eq!(response[0], CTAP2_OK);
        let mut decoder = minicbor::Decoder::new(&response[1..]);
        assert_eq!(decoder.map().unwrap(), Some(2));
        assert_eq!(decoder.u8().unwrap(), 1);
        assert_eq!(decoder.u8().unwrap(), 0);
        assert_eq!(decoder.u8().unwrap(), 2);
        assert_eq!(decoder.u8().unwrap(), 100);
    }

    #[test]
    fn credential_management_deletes_the_preview_sign_parent_credential() {
        let mut state = FidoState::new(*b"virtual-test-id!", FidoConfiguration::default());
        let credential_id = vec![0xa5; 32];
        state.credentials.push(test_credential(
            credential_id.clone(),
            "preview-sign.pkcs11rs.invalid",
            Some(vec![0x5a; 48]),
        ));

        let mut parameters = Vec::new();
        Encoder::new(&mut parameters)
            .map(1)
            .unwrap()
            .u8(2)
            .unwrap()
            .map(2)
            .unwrap()
            .str("id")
            .unwrap()
            .bytes(&credential_id)
            .unwrap()
            .str("type")
            .unwrap()
            .str("public-key")
            .unwrap();
        let mut authenticated = vec![6];
        authenticated.extend_from_slice(&parameters);

        let mut request = vec![AUTHENTICATOR_CREDENTIAL_MANAGEMENT];
        let mut encoder = Encoder::new(&mut request);
        encoder
            .map(4)
            .unwrap()
            .u8(1)
            .unwrap()
            .u8(6)
            .unwrap()
            .u8(2)
            .unwrap();
        encoder.writer_mut().extend_from_slice(&parameters);
        encoder
            .u8(3)
            .unwrap()
            .u8(2)
            .unwrap()
            .u8(4)
            .unwrap()
            .bytes(&pin_auth(&authenticated))
            .unwrap();

        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request),
            [CTAP2_OK]
        );
        assert!(state.credentials.is_empty());
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request),
            [CTAP2_ERR_NO_CREDENTIALS]
        );
    }

    #[test]
    fn standard_credentials_start_empty_persist_and_use_the_100_slot_capacity() {
        let identifier = *b"virtual-test-id!";
        let mut state = FidoState::new(identifier, FidoConfiguration::default());
        assert!(state.credentials.is_empty());

        assert_eq!(
            create_standard_credential(&mut state, "one.example", 1)[0],
            CTAP2_OK
        );
        assert_eq!(
            create_standard_credential(&mut state, "two.example", 2)[0],
            CTAP2_OK
        );
        assert_eq!(state.credentials.len(), 2);
        assert_ne!(
            state.credentials[0].credential_id,
            state.credentials[1].credential_id
        );

        let encoded = state.encode_persistent().unwrap();
        let mut restored =
            FidoState::decode_persistent(&encoded, identifier, FidoConfiguration::default())
                .unwrap();
        assert_eq!(restored.credentials.len(), 2);
        assert_eq!(restored.credentials[0].rp_id, "one.example");
        assert_eq!(restored.credentials[1].user_id, [2; 16]);
        assert_eq!(
            restored.credentials[0]
                .private_key
                .serialized()
                .unwrap()
                .as_slice(),
            state.credentials[0]
                .private_key
                .serialized()
                .unwrap()
                .as_slice()
        );

        let client_data_hash = [0x44; 32];
        let credential_id = restored.credentials[0].credential_id.clone();
        let private_key = &restored.credentials[0].private_key.key;
        assert_eq!(private_key.key_kind(), KeyKind::Ec(EcCurve::P256));
        let public_key = private_key.public_key();
        let mut assertion = vec![AUTHENTICATOR_GET_ASSERTION];
        Encoder::new(&mut assertion)
            .map(5)
            .unwrap()
            .u8(1)
            .unwrap()
            .str("one.example")
            .unwrap()
            .u8(2)
            .unwrap()
            .bytes(&client_data_hash)
            .unwrap()
            .u8(3)
            .unwrap()
            .array(1)
            .unwrap()
            .map(2)
            .unwrap()
            .str("id")
            .unwrap()
            .bytes(&credential_id)
            .unwrap()
            .str("type")
            .unwrap()
            .str("public-key")
            .unwrap()
            .u8(6)
            .unwrap()
            .bytes(&pin_auth(&client_data_hash))
            .unwrap()
            .u8(7)
            .unwrap()
            .u8(2)
            .unwrap();
        let assertion = exchange_with_vector_authorization(&mut restored, &assertion);
        assert_eq!(assertion[0], CTAP2_OK);
        let auth_data = assertion_authenticator_data(&assertion[1..]);
        let signature =
            ecdsa_signature_from_der(&assertion_signature_bytes(&assertion[1..]), 32).unwrap();
        let mut signed = auth_data;
        signed.extend_from_slice(&client_data_hash);
        public_key
            .verify_message(SignatureScheme::EcdsaP256Sha256, &signed, &signature)
            .unwrap();

        let mut full = FidoState::new(identifier, FidoConfiguration::default());
        for index in 0..MAX_RESIDENT_CREDENTIALS {
            full.credentials.push(test_credential(
                vec![u8::try_from(index).unwrap(); 32],
                "capacity.example",
                None,
            ));
        }
        assert_eq!(
            create_standard_credential(&mut full, "full.example", 0)[0],
            CTAP2_ERR_KEY_STORE_FULL
        );
    }

    #[test]
    fn credential_management_enumerates_multiple_relying_parties_and_credentials() {
        let mut state = FidoState::new(*b"virtual-test-id!", FidoConfiguration::default());
        assert_eq!(
            create_standard_credential(&mut state, "one.example", 1)[0],
            CTAP2_OK
        );
        assert_eq!(
            create_standard_credential(&mut state, "one.example", 2)[0],
            CTAP2_OK
        );
        assert_eq!(
            create_standard_credential(&mut state, "two.example", 3)[0],
            CTAP2_OK
        );

        assert_eq!(
            exchange_with_vector_authorization(&mut state, &management_request(2, None))[0],
            CTAP2_OK
        );
        let next_rp = management_request(3, None);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &next_rp)[0],
            CTAP2_OK
        );
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &next_rp),
            [CTAP2_ERR_NO_CREDENTIALS]
        );

        let mut parameters = Vec::new();
        Encoder::new(&mut parameters)
            .map(1)
            .unwrap()
            .u8(1)
            .unwrap()
            .bytes(&sha256(b"one.example"))
            .unwrap();
        assert_eq!(
            exchange_with_vector_authorization(
                &mut state,
                &management_request(4, Some(&parameters))
            )[0],
            CTAP2_OK
        );
        let next_credential = management_request(5, None);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &next_credential)[0],
            CTAP2_OK
        );
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &next_credential),
            [CTAP2_ERR_NO_CREDENTIALS]
        );
    }

    #[test]
    fn preview_sign_registration_and_assertion_complete_a_verified_cycle() {
        let mut state = FidoState::new(*b"virtual-test-id!", FidoConfiguration::default());
        let client_data_hash = [0x33; 32];
        let pin_auth = pin_auth(&client_data_hash);

        let mut registration = vec![AUTHENTICATOR_MAKE_CREDENTIAL];
        Encoder::new(&mut registration)
            .map(8)
            .unwrap()
            .u8(1)
            .unwrap()
            .bytes(&client_data_hash)
            .unwrap()
            .u8(2)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .str("example.com")
            .unwrap()
            .u8(3)
            .unwrap()
            .map(3)
            .unwrap()
            .str("id")
            .unwrap()
            .bytes(b"preview-user")
            .unwrap()
            .str("name")
            .unwrap()
            .str("preview")
            .unwrap()
            .str("displayName")
            .unwrap()
            .str("Preview User")
            .unwrap()
            .u8(4)
            .unwrap()
            .array(1)
            .unwrap()
            .map(2)
            .unwrap()
            .str("alg")
            .unwrap()
            .i8(-7)
            .unwrap()
            .str("type")
            .unwrap()
            .str("public-key")
            .unwrap()
            .u8(6)
            .unwrap()
            .map(1)
            .unwrap()
            .str("previewSign")
            .unwrap()
            .map(0)
            .unwrap()
            .u8(7)
            .unwrap()
            .map(1)
            .unwrap()
            .str("rk")
            .unwrap()
            .bool(true)
            .unwrap()
            .u8(8)
            .unwrap()
            .bytes(&pin_auth)
            .unwrap()
            .u8(9)
            .unwrap()
            .u8(2)
            .unwrap();
        let registration_response = exchange_with_vector_authorization(&mut state, &registration);
        assert_eq!(registration_response[0], CTAP2_OK);
        verify_packed(&registration_response, &client_data_hash);
        let mut decoder = minicbor::Decoder::new(&registration_response[1..]);
        for _ in 0..decoder.map().unwrap().unwrap() {
            if decoder.u8().unwrap() == 6 {
                assert_eq!(decoder.map().unwrap(), Some(1));
                assert_eq!(decoder.str().unwrap(), "previewSign");
                assert_eq!(decoder.map().unwrap(), Some(1));
                assert_eq!(decoder.u8().unwrap(), 7);
                let mut nested = vec![CTAP2_OK];
                nested.extend_from_slice(decoder.bytes().unwrap());
                verify_packed(&nested, &client_data_hash);
            } else {
                decoder.skip().unwrap();
            }
        }
        assert!(registration_response.len() <= usize::from(MAX_CTAP_MESSAGE_SIZE));
        let seed = crate::preview_sign::seed_cose().unwrap();
        assert!(
            registration_response
                .windows(seed.len())
                .any(|window| window == seed)
        );
        let credential_id = state.credentials[0].credential_id.clone();
        let signing_key_handle = state.credentials[0]
            .preview
            .as_ref()
            .unwrap()
            .signing_key_handle
            .clone();

        let ticket = decode_hex(EXPECTED_TICKET);
        assert_eq!(ticket.len(), 81);
        let mut signing_arguments = Vec::new();
        Encoder::new(&mut signing_arguments)
            .map(3)
            .unwrap()
            .u8(3)
            .unwrap()
            .i64(crate::preview_sign::ARKG_P256_ESP256_ALGORITHM)
            .unwrap()
            .i8(-1)
            .unwrap()
            .bytes(&ticket)
            .unwrap()
            .i8(-2)
            .unwrap()
            .bytes(CONTEXT)
            .unwrap();

        let digest: [u8; 32] = sha256(b"virtual-yubikey previewSign").try_into().unwrap();
        let mut assertion = vec![AUTHENTICATOR_GET_ASSERTION];
        Encoder::new(&mut assertion)
            .map(6)
            .unwrap()
            .u8(1)
            .unwrap()
            .str("example.com")
            .unwrap()
            .u8(2)
            .unwrap()
            .bytes(&client_data_hash)
            .unwrap()
            .u8(3)
            .unwrap()
            .array(1)
            .unwrap()
            .map(2)
            .unwrap()
            .str("type")
            .unwrap()
            .str("public-key")
            .unwrap()
            .str("id")
            .unwrap()
            .bytes(&credential_id)
            .unwrap()
            .u8(4)
            .unwrap()
            .map(1)
            .unwrap()
            .str("previewSign")
            .unwrap()
            .map(3)
            .unwrap()
            .u8(2)
            .unwrap()
            .bytes(&signing_key_handle)
            .unwrap()
            .u8(6)
            .unwrap()
            .bytes(&digest)
            .unwrap()
            .u8(7)
            .unwrap()
            .bytes(&signing_arguments)
            .unwrap()
            .u8(6)
            .unwrap()
            .bytes(&pin_auth)
            .unwrap()
            .u8(7)
            .unwrap()
            .u8(2)
            .unwrap();

        let assertion_response = exchange_with_vector_authorization(&mut state, &assertion);
        assert_eq!(assertion_response[0], CTAP2_OK);
        let authenticator_data = assertion_authenticator_data(&assertion_response[1..]);
        let signature = preview_signature(&authenticator_data);

        let verifying_key =
            VerifyingKey::from_sec1_bytes(&decode_hex(EXPECTED_PUBLIC_KEY)).unwrap();
        let signature = Signature::from_der(&signature).unwrap();
        verifying_key.verify_prehash(&digest, &signature).unwrap();
    }

    fn pin_auth(message: &[u8]) -> Vec<u8> {
        software_key_core::digest::hmac(
            software_key_core::digest::HashAlgorithm::Sha256,
            &[0x5a; 32],
            message,
        )
        .unwrap()
    }

    fn create_standard_credential(state: &mut FidoState, rp_id: &str, marker: u8) -> Vec<u8> {
        let request = make_credential_request(rp_id, marker, &[-7]);
        exchange_with_vector_authorization(state, &request)
    }

    fn verify_packed(response: &[u8], client_hash: &[u8]) -> Vec<u8> {
        use der::Decode;
        use signature::Verifier;
        let mut decoder = minicbor::Decoder::new(&response[1..]);
        let mut auth_data = Vec::new();
        let mut signature = Vec::new();
        let mut certificate = Vec::new();
        for _ in 0..decoder.map().unwrap().unwrap() {
            match decoder.u8().unwrap() {
                1 => assert_eq!(decoder.str().unwrap(), "packed"),
                2 => auth_data = decoder.bytes().unwrap().to_vec(),
                3 => {
                    assert_eq!(decoder.map().unwrap(), Some(3));
                    for _ in 0..3 {
                        match decoder.str().unwrap() {
                            "alg" => assert_eq!(decoder.i64().unwrap(), -7),
                            "sig" => signature = decoder.bytes().unwrap().to_vec(),
                            "x5c" => {
                                assert_eq!(decoder.array().unwrap(), Some(1));
                                certificate = decoder.bytes().unwrap().to_vec();
                            }
                            _ => panic!("unexpected attestation statement"),
                        }
                    }
                }
                _ => decoder.skip().unwrap(),
            }
        }
        let cert = x509_cert::Certificate::from_der(&certificate).unwrap();
        let public = cert
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .as_bytes()
            .unwrap();
        let verifier = p256::ecdsa::VerifyingKey::from_sec1_bytes(public).unwrap();
        let sig = p256::ecdsa::Signature::from_der(&signature).unwrap();
        let mut message = auth_data;
        message.extend_from_slice(client_hash);
        verifier.verify(&message, &sig).unwrap();
        message[0] ^= 1;
        assert!(verifier.verify(&message, &sig).is_err());
        certificate
    }

    #[test]
    fn packed_attestation_covers_every_algorithm_and_survives_restart() {
        for algorithm in [
            FidoCredentialAlgorithm::Es256,
            FidoCredentialAlgorithm::Esp256,
            FidoCredentialAlgorithm::Ed25519,
            FidoCredentialAlgorithm::Esp384,
            FidoCredentialAlgorithm::Esp512,
            FidoCredentialAlgorithm::Es256K,
            FidoCredentialAlgorithm::Ps256,
            FidoCredentialAlgorithm::Ps384,
            FidoCredentialAlgorithm::Ps512,
            FidoCredentialAlgorithm::Rs256,
            FidoCredentialAlgorithm::Rs384,
            FidoCredentialAlgorithm::Rs512,
            FidoCredentialAlgorithm::MlDsa44,
            FidoCredentialAlgorithm::MlDsa65,
            FidoCredentialAlgorithm::MlDsa87,
        ] {
            let config = FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
            let mut state = FidoState::new(
                [0x11; 16],
                FidoConfiguration::default().with_credential_algorithms(vec![algorithm]),
            );
            let response = exchange_with_vector_authorization(
                &mut state,
                &make_credential_request(
                    "attestation.example",
                    0x61,
                    &[algorithm.cose_identifier()],
                ),
            );
            assert_eq!(response[0], CTAP2_OK);
            assert!(
                response.len() <= usize::from(MAX_CTAP_MESSAGE_SIZE),
                "{algorithm:?}: {}",
                response.len()
            );
            let certificate = verify_packed(&response, &[0x61; 32]);
            let mut restored = FidoState::decode_persistent(
                &state.encode_persistent().unwrap(),
                [0x11; 16],
                config,
            )
            .unwrap();
            let response = exchange_with_vector_authorization(
                &mut restored,
                &make_credential_request(
                    "attestation.example",
                    0x62,
                    &[algorithm.cose_identifier()],
                ),
            );
            assert_eq!(verify_packed(&response, &[0x62; 32]), certificate);
        }
    }

    #[test]
    fn version_four_migration_preserves_token_and_creates_attestation_lazily() {
        let mut state = FidoState::new([0x11; 16], FidoConfiguration::default());
        state.persistent_token_granted = true;
        let mut encoded = state.encode_persistent().unwrap();
        let mut decoder = minicbor::Decoder::new(&encoded);
        decoder.map().unwrap();
        for _ in 0..7 {
            decoder.skip().unwrap();
            decoder.skip().unwrap();
        }
        let length = decoder.position();
        encoded.truncate(length);
        encoded[0] = 0xa7;
        encoded[2] = 4;
        let mut restored =
            FidoState::decode_persistent(&encoded, [0x11; 16], FidoConfiguration::default())
                .unwrap();
        assert_eq!(
            restored.persistent_pin_uv_auth_token,
            state.persistent_pin_uv_auth_token
        );
        assert!(restored.persistent_token_granted);
        assert!(restored.attestation.is_none());
        let response = exchange_with_vector_authorization(
            &mut restored,
            &make_credential_request("migration.example", 0x61, &[-7]),
        );
        verify_packed(&response, &[0x61; 32]);
        assert!(restored.take_persistent_change());
    }

    fn make_credential_request(rp_id: &str, marker: u8, algorithms: &[i64]) -> Vec<u8> {
        registration_request(rp_id, marker, algorithms, None, None)
    }

    fn registration_request(
        rp_id: &str,
        marker: u8,
        algorithms: &[i64],
        exclude: Option<&[u8]>,
        protection: Option<u8>,
    ) -> Vec<u8> {
        let client_data_hash = [marker; 32];
        let mut request = vec![AUTHENTICATOR_MAKE_CREDENTIAL];
        let mut encoder = Encoder::new(&mut request);
        encoder
            .map(7 + u64::from(exclude.is_some()) + u64::from(protection.is_some()))
            .unwrap()
            .u8(1)
            .unwrap()
            .bytes(&client_data_hash)
            .unwrap()
            .u8(2)
            .unwrap()
            .map(2)
            .unwrap()
            .str("id")
            .unwrap()
            .str(rp_id)
            .unwrap()
            .str("name")
            .unwrap()
            .str(rp_id)
            .unwrap()
            .u8(3)
            .unwrap()
            .map(3)
            .unwrap()
            .str("id")
            .unwrap()
            .bytes(&[marker; 16])
            .unwrap()
            .str("name")
            .unwrap()
            .str("test-user")
            .unwrap()
            .str("displayName")
            .unwrap()
            .str("Test User")
            .unwrap()
            .u8(4)
            .unwrap()
            .array(u64::try_from(algorithms.len()).unwrap())
            .unwrap();
        for algorithm in algorithms {
            encoder
                .map(2)
                .unwrap()
                .str("alg")
                .unwrap()
                .i64(*algorithm)
                .unwrap()
                .str("type")
                .unwrap()
                .str("public-key")
                .unwrap();
        }
        if let Some(id) = exclude {
            encoder
                .u8(5)
                .unwrap()
                .array(1)
                .unwrap()
                .map(2)
                .unwrap()
                .str("id")
                .unwrap()
                .bytes(id)
                .unwrap()
                .str("type")
                .unwrap()
                .str("public-key")
                .unwrap();
        }
        if let Some(level) = protection {
            encoder
                .u8(6)
                .unwrap()
                .map(1)
                .unwrap()
                .str("credProtect")
                .unwrap()
                .u8(level)
                .unwrap();
        }
        encoder
            .u8(7)
            .unwrap()
            .map(1)
            .unwrap()
            .str("rk")
            .unwrap()
            .bool(true)
            .unwrap()
            .u8(8)
            .unwrap()
            .bytes(&pin_auth(&client_data_hash))
            .unwrap()
            .u8(9)
            .unwrap()
            .u8(2)
            .unwrap();
        request
    }

    #[test]
    fn inspects_ordered_make_credential_algorithms() {
        let mut request = vec![AUTHENTICATOR_MAKE_CREDENTIAL];
        let mut encoder = Encoder::new(&mut request);
        encoder
            .map(4)
            .unwrap()
            .u8(1)
            .unwrap()
            .bytes(&[0x55; 32])
            .unwrap()
            .u8(2)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .str("example.com")
            .unwrap()
            .u8(3)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .bytes(b"test-user")
            .unwrap()
            .u8(4)
            .unwrap()
            .array(4)
            .unwrap();
        for (algorithm, key_type) in [
            (-48, "public-key"),
            (-7, "public-key"),
            (-49, "public-key"),
            (-50, "not-public-key"),
        ] {
            encoder
                .map(2)
                .unwrap()
                .str("alg")
                .unwrap()
                .i64(algorithm)
                .unwrap()
                .str("type")
                .unwrap()
                .str(key_type)
                .unwrap();
        }

        assert_eq!(
            make_credential_algorithms(&request),
            Some(vec![-48, -7, -49])
        );
    }

    #[test]
    fn selects_the_first_supported_algorithm_in_client_preference_order() {
        let state = FidoState::new(*b"virtual-test-id!", FidoConfiguration::default());
        let request = make_credential_request("preference.example", 0x61, &[-7, -48, -49, -50]);
        assert_eq!(
            state.selected_make_credential_algorithm(&request),
            Some(FidoCredentialAlgorithm::Es256)
        );

        let request = make_credential_request("post-quantum.example", 0x62, &[-50, -7]);
        assert_eq!(
            state.selected_make_credential_algorithm(&request),
            Some(FidoCredentialAlgorithm::MlDsa87)
        );

        let request = make_credential_request("fallback.example", 0x63, &[-999, -7]);
        assert_eq!(
            state.selected_make_credential_algorithm(&request),
            Some(FidoCredentialAlgorithm::Es256)
        );
    }

    #[test]
    fn esp256_credentials_persist_and_complete_verified_assertions() {
        let algorithm = FidoCredentialAlgorithm::Esp256;
        let identifier = *b"virtual-test-id!";
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut state = FidoState::new(identifier, configuration);
        let request =
            make_credential_request("esp256.example", 0x09, &[algorithm.cose_identifier()]);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request)[0],
            CTAP2_OK
        );
        assert_eq!(state.credentials[0].private_key.algorithm(), algorithm);
        assert_ec2_public_key(&state.credentials[0].public_key_cose, algorithm, 1, 32);

        let encoded = state.encode_persistent().unwrap();
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut restored =
            FidoState::decode_persistent(&encoded, identifier, configuration).unwrap();
        let key = &restored.credentials[0].private_key.key;
        assert_eq!(key.key_kind(), KeyKind::Ec(EcCurve::P256));
        let public_key = key.public_key();
        let client_data_hash = [0x79; 32];
        let assertion_request = get_assertion_request(
            "esp256.example",
            &restored.credentials[0].credential_id,
            &client_data_hash,
        );
        let assertion = exchange_with_vector_authorization(&mut restored, &assertion_request);
        assert_eq!(assertion[0], CTAP2_OK);
        let mut signed = assertion_authenticator_data(&assertion[1..]);
        signed.extend_from_slice(&client_data_hash);
        let signature =
            ecdsa_signature_from_der(&assertion_signature_bytes(&assertion[1..]), 32).unwrap();
        public_key
            .verify_message(SignatureScheme::EcdsaP256Sha256, &signed, &signature)
            .unwrap();
    }

    #[test]
    fn ed25519_credentials_persist_and_complete_verified_assertions() {
        let algorithm = FidoCredentialAlgorithm::Ed25519;
        let identifier = *b"virtual-test-id!";
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut state = FidoState::new(identifier, configuration);
        let request =
            make_credential_request("ed25519.example", 0x19, &[algorithm.cose_identifier()]);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request)[0],
            CTAP2_OK
        );
        assert_okp_public_key(&state.credentials[0].public_key_cose, algorithm, 6, 32);

        let encoded = state.encode_persistent().unwrap();
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut restored =
            FidoState::decode_persistent(&encoded, identifier, configuration).unwrap();
        let CredentialPrivateKey {
            algorithm: FidoCredentialAlgorithm::Ed25519,
            key,
        } = &restored.credentials[0].private_key
        else {
            panic!("Ed25519 credential did not restore its signing key");
        };
        assert_eq!(key.key_kind(), KeyKind::Edwards(EdwardsCurve::Ed25519));
        let public_key = key.public_key();
        let client_data_hash = [0x78; 32];
        let assertion_request = get_assertion_request(
            "ed25519.example",
            &restored.credentials[0].credential_id,
            &client_data_hash,
        );
        let assertion = exchange_with_vector_authorization(&mut restored, &assertion_request);
        assert_eq!(assertion[0], CTAP2_OK);
        let mut signed = assertion_authenticator_data(&assertion[1..]);
        signed.extend_from_slice(&client_data_hash);
        public_key
            .verify_message(
                SignatureScheme::Ed25519,
                &signed,
                &assertion_signature_bytes(&assertion[1..]),
            )
            .unwrap();
    }

    #[test]
    fn esp384_credentials_persist_and_complete_verified_assertions() {
        let algorithm = FidoCredentialAlgorithm::Esp384;
        let identifier = *b"virtual-test-id!";
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut state = FidoState::new(identifier, configuration);
        let request =
            make_credential_request("esp384.example", 0x51, &[algorithm.cose_identifier()]);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request)[0],
            CTAP2_OK
        );
        assert_ec2_public_key(&state.credentials[0].public_key_cose, algorithm, 2, 48);

        let encoded = state.encode_persistent().unwrap();
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut restored =
            FidoState::decode_persistent(&encoded, identifier, configuration).unwrap();
        let key = &restored.credentials[0].private_key.key;
        assert_eq!(key.key_kind(), KeyKind::Ec(EcCurve::P384));
        let public_key = key.public_key();
        let client_data_hash = [0x77; 32];
        let assertion_request = get_assertion_request(
            "esp384.example",
            &restored.credentials[0].credential_id,
            &client_data_hash,
        );
        let assertion = exchange_with_vector_authorization(&mut restored, &assertion_request);
        assert_eq!(assertion[0], CTAP2_OK);
        let mut signed = assertion_authenticator_data(&assertion[1..]);
        signed.extend_from_slice(&client_data_hash);
        let signature =
            ecdsa_signature_from_der(&assertion_signature_bytes(&assertion[1..]), 48).unwrap();
        public_key
            .verify_message(SignatureScheme::EcdsaP384Sha384, &signed, &signature)
            .unwrap();
    }

    #[test]
    fn esp512_credentials_persist_and_complete_verified_assertions() {
        let algorithm = FidoCredentialAlgorithm::Esp512;
        let identifier = *b"virtual-test-id!";
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut state = FidoState::new(identifier, configuration);
        let request =
            make_credential_request("esp512.example", 0x52, &[algorithm.cose_identifier()]);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request)[0],
            CTAP2_OK
        );
        assert_ec2_public_key(&state.credentials[0].public_key_cose, algorithm, 3, 66);

        let encoded = state.encode_persistent().unwrap();
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut restored =
            FidoState::decode_persistent(&encoded, identifier, configuration).unwrap();
        let key = &restored.credentials[0].private_key.key;
        assert_eq!(key.key_kind(), KeyKind::Ec(EcCurve::P521));
        let public_key = key.public_key();
        let client_data_hash = [0x76; 32];
        let assertion_request = get_assertion_request(
            "esp512.example",
            &restored.credentials[0].credential_id,
            &client_data_hash,
        );
        let assertion = exchange_with_vector_authorization(&mut restored, &assertion_request);
        assert_eq!(assertion[0], CTAP2_OK);
        let mut signed = assertion_authenticator_data(&assertion[1..]);
        signed.extend_from_slice(&client_data_hash);
        let signature =
            ecdsa_signature_from_der(&assertion_signature_bytes(&assertion[1..]), 66).unwrap();
        public_key
            .verify_message(SignatureScheme::EcdsaP521Sha512, &signed, &signature)
            .unwrap();
    }

    #[test]
    fn es256k_credentials_persist_and_complete_verified_assertions() {
        let algorithm = FidoCredentialAlgorithm::Es256K;
        let identifier = *b"virtual-test-id!";
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut state = FidoState::new(identifier, configuration);
        let request =
            make_credential_request("es256k.example", 0x47, &[algorithm.cose_identifier()]);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request)[0],
            CTAP2_OK
        );
        assert_ec2_public_key(&state.credentials[0].public_key_cose, algorithm, 8, 32);

        let encoded = state.encode_persistent().unwrap();
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut restored =
            FidoState::decode_persistent(&encoded, identifier, configuration).unwrap();
        let key = &restored.credentials[0].private_key.key;
        assert_eq!(key.key_kind(), KeyKind::Ec(EcCurve::Secp256k1));
        let public_key = key.public_key();
        let client_data_hash = [0x75; 32];
        let assertion_request = get_assertion_request(
            "es256k.example",
            &restored.credentials[0].credential_id,
            &client_data_hash,
        );
        let assertion = exchange_with_vector_authorization(&mut restored, &assertion_request);
        assert_eq!(assertion[0], CTAP2_OK);
        let mut signed = assertion_authenticator_data(&assertion[1..]);
        signed.extend_from_slice(&client_data_hash);
        let signature =
            ecdsa_signature_from_der(&assertion_signature_bytes(&assertion[1..]), 32).unwrap();
        public_key
            .verify_message(SignatureScheme::EcdsaSecp256k1Sha256, &signed, &signature)
            .unwrap();
    }

    #[test]
    fn ps256_credentials_persist_and_complete_verified_assertions() {
        assert_rsa_cycle(FidoCredentialAlgorithm::Ps256, "ps256.example", 0x37);
    }

    #[test]
    fn ps384_credentials_persist_and_complete_verified_assertions() {
        assert_rsa_cycle(FidoCredentialAlgorithm::Ps384, "ps384.example", 0x38);
    }

    #[test]
    fn ps512_credentials_persist_and_complete_verified_assertions() {
        assert_rsa_cycle(FidoCredentialAlgorithm::Ps512, "ps512.example", 0x39);
    }

    #[test]
    fn rs256_credentials_persist_and_complete_verified_assertions() {
        assert_rsa_cycle(FidoCredentialAlgorithm::Rs256, "rs256.example", 0x61);
    }

    #[test]
    fn rs384_credentials_persist_and_complete_verified_assertions() {
        assert_rsa_cycle(FidoCredentialAlgorithm::Rs384, "rs384.example", 0x62);
    }

    #[test]
    fn rs512_credentials_persist_and_complete_verified_assertions() {
        assert_rsa_cycle(FidoCredentialAlgorithm::Rs512, "rs512.example", 0x63);
    }

    fn assert_rsa_cycle(algorithm: FidoCredentialAlgorithm, rp_id: &str, request_marker: u8) {
        let identifier = *b"virtual-test-id!";
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut state = FidoState::new(identifier, configuration);
        let request =
            make_credential_request(rp_id, request_marker, &[algorithm.cose_identifier()]);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request)[0],
            CTAP2_OK
        );
        assert_rsa_public_key(&state.credentials[0].public_key_cose, algorithm, 256);

        let encoded = state.encode_persistent().unwrap();
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut restored =
            FidoState::decode_persistent(&encoded, identifier, configuration).unwrap();
        let public_key = restored.credentials[0].private_key.key.public_key();
        let client_data_hash = [request_marker; 32];
        let assertion_request = get_assertion_request(
            rp_id,
            &restored.credentials[0].credential_id,
            &client_data_hash,
        );
        let assertion = exchange_with_vector_authorization(&mut restored, &assertion_request);
        assert_eq!(assertion[0], CTAP2_OK);
        let mut signed = assertion_authenticator_data(&assertion[1..]);
        signed.extend_from_slice(&client_data_hash);
        public_key
            .verify_message(
                algorithm.software_signing_algorithm(),
                &signed,
                &assertion_signature_bytes(&assertion[1..]),
            )
            .unwrap();
    }

    #[test]
    fn ml_dsa_credentials_persist_and_complete_verified_assertions() {
        assert_ml_dsa_cycle(FidoCredentialAlgorithm::MlDsa44, 1312, 2420);
        assert_ml_dsa_cycle(FidoCredentialAlgorithm::MlDsa65, 1952, 3309);
        assert_ml_dsa_cycle(FidoCredentialAlgorithm::MlDsa87, 2592, 4627);
    }

    fn assert_ml_dsa_cycle(
        algorithm: FidoCredentialAlgorithm,
        public_key_size: usize,
        signature_size: usize,
    ) {
        let identifier = *b"virtual-test-id!";
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut state = FidoState::new(identifier, configuration);
        let request = make_credential_request(
            "ml-dsa.example",
            u8::try_from(-algorithm.cose_identifier()).unwrap(),
            &[algorithm.cose_identifier()],
        );
        let registration = exchange_with_vector_authorization(&mut state, &request);
        assert_eq!(registration[0], CTAP2_OK);
        assert_eq!(state.credentials.len(), 1);
        assert_eq!(state.credentials[0].private_key.algorithm(), algorithm);
        assert_akp_public_key(
            &state.credentials[0].public_key_cose,
            algorithm,
            public_key_size,
        );

        let encoded = state.encode_persistent().unwrap();
        let configuration =
            FidoConfiguration::default().with_credential_algorithms(vec![algorithm]);
        let mut restored =
            FidoState::decode_persistent(&encoded, identifier, configuration).unwrap();
        assert_eq!(restored.credentials[0].private_key.algorithm(), algorithm);
        assert_eq!(
            restored.credentials[0]
                .private_key
                .serialized()
                .unwrap()
                .as_slice(),
            state.credentials[0]
                .private_key
                .serialized()
                .unwrap()
                .as_slice()
        );

        let client_data_hash = [0x7a; 32];
        let credential_id = restored.credentials[0].credential_id.clone();
        let assertion_request =
            get_assertion_request("ml-dsa.example", &credential_id, &client_data_hash);
        let assertion = exchange_with_vector_authorization(&mut restored, &assertion_request);
        assert_eq!(assertion[0], CTAP2_OK);
        let auth_data = assertion_authenticator_data(&assertion[1..]);
        let signature = assertion_signature_bytes(&assertion[1..]);
        assert_eq!(signature.len(), signature_size);
        assert!(assertion.len() < usize::from(MAX_CTAP_MESSAGE_SIZE));
        let mut signed = auth_data;
        signed.extend_from_slice(&client_data_hash);

        let CredentialPrivateKey {
            key: SoftwareSigningKey::MlDsa(key),
            ..
        } = &restored.credentials[0].private_key
        else {
            panic!("ML-DSA test credential has a classical private key");
        };
        post_quantum::verify_ml_dsa(
            key.parameter_set(),
            &key.public_key(),
            &signed,
            &[],
            &signature,
        )
        .unwrap();
    }

    fn assert_akp_public_key(
        encoded: &[u8],
        algorithm: FidoCredentialAlgorithm,
        public_key_size: usize,
    ) {
        let mut decoder = minicbor::Decoder::new(encoded);
        assert_eq!(decoder.map().unwrap(), Some(3));
        assert_eq!(decoder.u8().unwrap(), 1);
        assert_eq!(decoder.u8().unwrap(), 7);
        assert_eq!(decoder.u8().unwrap(), 3);
        assert_eq!(decoder.i64().unwrap(), algorithm.cose_identifier());
        assert_eq!(decoder.i8().unwrap(), -1);
        assert_eq!(decoder.bytes().unwrap().len(), public_key_size);
        assert_eq!(decoder.position(), encoded.len());
    }

    fn assert_ec2_public_key(
        encoded: &[u8],
        algorithm: FidoCredentialAlgorithm,
        curve: u8,
        coordinate_length: usize,
    ) {
        let mut decoder = minicbor::Decoder::new(encoded);
        assert_eq!(decoder.map().unwrap(), Some(5));
        assert_eq!(decoder.u8().unwrap(), 1);
        assert_eq!(decoder.u8().unwrap(), 2);
        assert_eq!(decoder.u8().unwrap(), 3);
        assert_eq!(decoder.i64().unwrap(), algorithm.cose_identifier());
        assert_eq!(decoder.i8().unwrap(), -1);
        assert_eq!(decoder.u8().unwrap(), curve);
        assert_eq!(decoder.i8().unwrap(), -2);
        assert_eq!(decoder.bytes().unwrap().len(), coordinate_length);
        assert_eq!(decoder.i8().unwrap(), -3);
        assert_eq!(decoder.bytes().unwrap().len(), coordinate_length);
        assert_eq!(decoder.position(), encoded.len());
    }

    fn assert_okp_public_key(
        encoded: &[u8],
        algorithm: FidoCredentialAlgorithm,
        curve: u8,
        public_key_length: usize,
    ) {
        let mut decoder = minicbor::Decoder::new(encoded);
        assert_eq!(decoder.map().unwrap(), Some(4));
        assert_eq!(decoder.u8().unwrap(), 1);
        assert_eq!(decoder.u8().unwrap(), 1);
        assert_eq!(decoder.u8().unwrap(), 3);
        assert_eq!(decoder.i64().unwrap(), algorithm.cose_identifier());
        assert_eq!(decoder.i8().unwrap(), -1);
        assert_eq!(decoder.u8().unwrap(), curve);
        assert_eq!(decoder.i8().unwrap(), -2);
        assert_eq!(decoder.bytes().unwrap().len(), public_key_length);
        assert_eq!(decoder.position(), encoded.len());
    }

    fn assert_rsa_public_key(
        encoded: &[u8],
        algorithm: FidoCredentialAlgorithm,
        modulus_length: usize,
    ) {
        let mut decoder = minicbor::Decoder::new(encoded);
        assert_eq!(decoder.map().unwrap(), Some(4));
        assert_eq!(decoder.u8().unwrap(), 1);
        assert_eq!(decoder.u8().unwrap(), 3);
        assert_eq!(decoder.u8().unwrap(), 3);
        assert_eq!(decoder.i64().unwrap(), algorithm.cose_identifier());
        assert_eq!(decoder.i8().unwrap(), -1);
        assert_eq!(decoder.bytes().unwrap().len(), modulus_length);
        assert_eq!(decoder.i8().unwrap(), -2);
        assert_eq!(decoder.bytes().unwrap(), &[1, 0, 1]);
        assert_eq!(decoder.position(), encoded.len());
    }

    fn get_assertion_request(
        rp_id: &str,
        credential_id: &[u8],
        client_data_hash: &[u8; 32],
    ) -> Vec<u8> {
        let mut request = vec![AUTHENTICATOR_GET_ASSERTION];
        Encoder::new(&mut request)
            .map(5)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(rp_id)
            .unwrap()
            .u8(2)
            .unwrap()
            .bytes(client_data_hash)
            .unwrap()
            .u8(3)
            .unwrap()
            .array(1)
            .unwrap()
            .map(2)
            .unwrap()
            .str("id")
            .unwrap()
            .bytes(credential_id)
            .unwrap()
            .str("type")
            .unwrap()
            .str("public-key")
            .unwrap()
            .u8(6)
            .unwrap()
            .bytes(&pin_auth(client_data_hash))
            .unwrap()
            .u8(7)
            .unwrap()
            .u8(2)
            .unwrap();
        request
    }

    fn management_request(subcommand: u8, parameters: Option<&[u8]>) -> Vec<u8> {
        let authenticated = if matches!(subcommand, 1 | 2 | 4 | 6 | 7) {
            let mut authenticated = vec![subcommand];
            if let Some(parameters) = parameters {
                authenticated.extend_from_slice(parameters);
            }
            Some(pin_auth(&authenticated))
        } else {
            None
        };
        let mut request = vec![AUTHENTICATOR_CREDENTIAL_MANAGEMENT];
        let mut encoder = Encoder::new(&mut request);
        encoder
            .map(1 + u64::from(parameters.is_some()) + 2 * u64::from(authenticated.is_some()))
            .unwrap()
            .u8(1)
            .unwrap()
            .u8(subcommand)
            .unwrap();
        if let Some(parameters) = parameters {
            encoder.u8(2).unwrap();
            encoder.writer_mut().extend_from_slice(parameters);
        }
        if let Some(authenticated) = authenticated {
            encoder
                .u8(3)
                .unwrap()
                .u8(2)
                .unwrap()
                .u8(4)
                .unwrap()
                .bytes(&authenticated)
                .unwrap();
        }
        request
    }

    fn test_credential(
        credential_id: Vec<u8>,
        rp_id: &str,
        preview_handle: Option<Vec<u8>>,
    ) -> ResidentCredential {
        let private_key =
            SoftwareSigningKey::from_serialized_for_kind(KeyKind::Ec(EcCurve::P256), &[0x11; 32])
                .unwrap();
        let SoftwarePublicKey::Ec {
            uncompressed: public_key,
            ..
        } = private_key.public_key()
        else {
            unreachable!();
        };
        ResidentCredential {
            rp_id: rp_id.to_owned(),
            rp_name: format!("{rp_id} test RP"),
            user_id: b"test-user-id".to_vec(),
            user_name: "test-user".to_owned(),
            user_display_name: "Test User".to_owned(),
            credential_id,
            private_key: CredentialPrivateKey {
                algorithm: FidoCredentialAlgorithm::Es256,
                key: private_key,
            },
            public_key_cose: encode_ec2(
                FidoCredentialAlgorithm::Es256.cose_identifier(),
                1,
                &public_key,
            )
            .unwrap(),
            counter: 0,
            discoverable: true,
            protection: CredProtect::default(),
            preview: preview_handle
                .map(|signing_key_handle| PreviewCredential { signing_key_handle }),
        }
    }

    fn assertion_authenticator_data(response: &[u8]) -> Vec<u8> {
        let mut decoder = minicbor::Decoder::new(response);
        let count = decoder.map().unwrap().unwrap();
        for _ in 0..count {
            match decoder.u8().unwrap() {
                2 => return decoder.bytes().unwrap().to_vec(),
                _ => decoder.skip().unwrap(),
            }
        }
        panic!("assertion response did not contain authenticator data");
    }

    fn assertion_signature_bytes(response: &[u8]) -> Vec<u8> {
        let mut decoder = minicbor::Decoder::new(response);
        let count = decoder.map().unwrap().unwrap();
        for _ in 0..count {
            match decoder.u8().unwrap() {
                3 => return decoder.bytes().unwrap().to_vec(),
                _ => decoder.skip().unwrap(),
            }
        }
        panic!("assertion response did not contain a signature");
    }

    fn assertion_user_field_count(response: &[u8]) -> Option<u64> {
        let mut decoder = minicbor::Decoder::new(response);
        let count = decoder.map().unwrap().unwrap();
        for _ in 0..count {
            match decoder.u8().unwrap() {
                4 => return decoder.map().unwrap(),
                _ => decoder.skip().unwrap(),
            }
        }
        None
    }

    fn preview_signature(authenticator_data: &[u8]) -> Vec<u8> {
        let mut decoder = minicbor::Decoder::new(&authenticator_data[37..]);
        assert_eq!(decoder.map().unwrap(), Some(1));
        assert_eq!(decoder.str().unwrap(), "previewSign");
        assert_eq!(decoder.map().unwrap(), Some(1));
        assert_eq!(decoder.u8().unwrap(), 6);
        decoder.bytes().unwrap().to_vec()
    }

    fn decode_hex(input: &str) -> Vec<u8> {
        input
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).unwrap();
                let low = (pair[1] as char).to_digit(16).unwrap();
                ((high << 4) | low) as u8
            })
            .collect()
    }
}
