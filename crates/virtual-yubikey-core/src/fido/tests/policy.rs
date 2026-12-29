use super::*;

const RP: &str = "policy.example";

fn fresh() -> FidoState {
    FidoState::new([7; 16], FidoConfiguration::default())
}

fn restart(state: &FidoState) -> FidoState {
    FidoState::decode_persistent(
        &state.encode_persistent().unwrap(),
        [7; 16],
        FidoConfiguration::default(),
    )
    .unwrap()
}

// The fixture builders put the PIN/UV parameters last.
fn without_uv(mut request: Vec<u8>) -> Vec<u8> {
    let mut decoder = minicbor::Decoder::new(&request[1..]);
    let fields = decoder.map().unwrap().unwrap() - 2;
    for _ in 0..fields {
        decoder.skip().unwrap();
        decoder.skip().unwrap();
    }
    request.truncate(1 + decoder.position());
    request[1] -= 2;
    request
}

fn discover() -> Vec<u8> {
    let mut request = vec![AUTHENTICATOR_GET_ASSERTION];
    Encoder::new(&mut request)
        .map(2)
        .unwrap()
        .u8(1)
        .unwrap()
        .str(RP)
        .unwrap()
        .u8(2)
        .unwrap()
        .bytes(&[42; 32])
        .unwrap();
    request
}

fn field(response: &[u8], field: u8) -> minicbor::Decoder<'_> {
    assert_eq!(response[0], CTAP2_OK);
    let mut decoder = minicbor::Decoder::new(&response[1..]);
    for _ in 0..decoder.map().unwrap().unwrap() {
        if decoder.u8().unwrap() == field {
            return decoder;
        }
        decoder.skip().unwrap();
    }
    panic!("missing response field {field}");
}

#[test]
fn cred_protect_advertised_and_signed_only_when_requested() {
    let mut state = fresh();
    let info = exchange(&mut state, &[AUTHENTICATOR_GET_INFO]);
    let mut extensions = field(&info, 2);
    assert!(
        (0..extensions.array().unwrap().unwrap())
            .any(|_| extensions.str().unwrap() == "credProtect")
    );
    for level in [None, Some(1), Some(2), Some(3)] {
        let request = registration_request(RP, level.unwrap_or(0), &[-7], None, level);
        let response = exchange_with_vector_authorization(&mut state, &request);
        verify_packed(&response, &[level.unwrap_or(0); 32]);
        let data = field(&response, 2).bytes().unwrap();
        assert_eq!(data[32] & 0x80 != 0, level.is_some());
        if let Some(level) = level {
            let mut decoder = minicbor::Decoder::new(
                &data[55 + usize::from(u16::from_be_bytes([data[53], data[54]]))..],
            );
            decoder.skip().unwrap(); // COSE public key
            assert_eq!(decoder.map().unwrap(), Some(1));
            assert_eq!(decoder.str().unwrap(), "credProtect");
            assert_eq!(decoder.u8().unwrap(), level);
        }
    }
}

#[test]
fn cred_protect_enumerates_effective_policy_after_restart() {
    for level in [None, Some(1), Some(2), Some(3)] {
        let mut state = fresh();
        let request = registration_request(RP, 1, &[-7], None, level);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request)[0],
            CTAP2_OK
        );
        let mut state = restart(&state);
        let mut parameters = Vec::new();
        Encoder::new(&mut parameters)
            .map(1)
            .unwrap()
            .u8(1)
            .unwrap()
            .bytes(&sha256(RP.as_bytes()))
            .unwrap();
        let response = exchange_with_vector_authorization(
            &mut state,
            &management_request(4, Some(&parameters)),
        );
        assert_eq!(field(&response, 10).u8().unwrap(), level.unwrap_or(1));
    }
}

#[test]
fn cred_protect_filters_discovery_allow_and_exclude_lists() {
    for level in 1..=3 {
        let mut state = fresh();
        let request = registration_request(RP, 1, &[-7], None, Some(level));
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request)[0],
            CTAP2_OK
        );
        let mut state = restart(&state);
        let id = state.credentials[0].credential_id.clone();
        let assertion = get_assertion_request(RP, &id, &[42; 32]);
        assert_eq!(
            exchange(&mut state, &discover())[0],
            if level == 1 {
                CTAP2_OK
            } else {
                CTAP2_ERR_NO_CREDENTIALS
            }
        );
        assert_eq!(
            exchange(&mut state, &without_uv(assertion.clone()))[0],
            if level == 3 {
                CTAP2_ERR_NO_CREDENTIALS
            } else {
                CTAP2_OK
            }
        );
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &assertion)[0],
            CTAP2_OK
        );
        let exclude = registration_request(RP, 2, &[-7], Some(&id), None);
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &exclude)[0],
            CTAP2_ERR_CREDENTIAL_EXCLUDED
        );
        assert_eq!(
            exchange(&mut state, &without_uv(exclude))[0],
            if level == 3 {
                CTAP2_OK
            } else {
                CTAP2_ERR_CREDENTIAL_EXCLUDED
            }
        );
    }
}

#[test]
fn cred_protect_invalid_levels_do_not_create_credentials() {
    let mut state = fresh();
    for level in [0, 4, 255] {
        let request = registration_request(RP, 1, &[-7], None, Some(level));
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &request),
            [CTAP1_ERR_INVALID_PARAMETER]
        );
        assert!(state.credentials.is_empty());
    }
}

fn option(state: &mut FidoState, name: &str) -> bool {
    get_option(state, name).unwrap_or_else(|| panic!("missing option {name}"))
}

fn get_option(state: &mut FidoState, name: &str) -> Option<bool> {
    let info = exchange(state, &[4]);
    let mut options = field(&info, 4);
    for _ in 0..options.map().unwrap().unwrap() {
        let key = options.str().unwrap();
        let value = options.bool().unwrap();
        if key == name {
            return Some(value);
        }
    }
    None
}

fn config_request(sub: u8, params: &[u8], protocol: u8, token: &[u8]) -> Vec<u8> {
    let mut message = vec![0xff; 32];
    message.extend_from_slice(&[0x0d, sub]);
    message.extend_from_slice(params);
    let mut mac = software_key_core::digest::hmac(
        software_key_core::digest::HashAlgorithm::Sha256,
        token,
        &message,
    )
    .unwrap();
    if protocol == 1 {
        mac.truncate(16);
    }
    let mut request = vec![0x0d];
    let mut enc = Encoder::new(&mut request);
    enc.map(3 + u64::from(!params.is_empty()))
        .unwrap()
        .u8(1)
        .unwrap()
        .u8(sub)
        .unwrap();
    if !params.is_empty() {
        enc.u8(2).unwrap().writer_mut().extend_from_slice(params);
    }
    enc.u8(3)
        .unwrap()
        .u8(protocol)
        .unwrap()
        .u8(4)
        .unwrap()
        .bytes(&mac)
        .unwrap();
    request
}

#[test]
fn config_requires_authenticated_permission_on_both_protocols() {
    for protocol in [1, 2] {
        let mut state = fresh();
        assert_eq!(exchange(&mut state, &[0x0d, 0xa1, 1, 2]), [0x36]);
        let cm = issue_authorization(&mut state, protocol, CM, None).unwrap();
        assert_eq!(
            exchange(&mut state, &config_request(2, &[], protocol, &cm)),
            [CTAP2_ERR_PIN_AUTH_INVALID]
        );
        let token = issue_authorization(&mut state, protocol, 0x20, None).unwrap();
        let mut wrong = config_request(3, &[0xa1, 1, 6], protocol, &token);
        wrong[6] = 7;
        assert_eq!(exchange(&mut state, &wrong), [CTAP2_ERR_PIN_AUTH_INVALID]);
        assert_eq!(field(&exchange(&mut state, &[4]), 13).u8().unwrap(), 4);
        let toggle = config_request(2, &[], protocol, &token);
        assert_eq!(exchange(&mut state, &toggle), [CTAP2_OK]);
        assert!(option(&mut state, "alwaysUv"));
        assert_eq!(exchange(&mut state, &toggle), [CTAP2_OK]);
        assert!(!option(&mut state, "alwaysUv"));
    }
}

#[test]
fn config_always_uv_persists_and_gates_ctap_and_u2f() {
    let mut state = fresh();
    assert!(option(&mut state, "authnrCfg"));
    assert!(!option(&mut state, "alwaysUv"));
    let token = issue_authorization(&mut state, 2, 0x20, None).unwrap();
    state.take_persistent_change();
    assert_eq!(
        exchange(&mut state, &config_request(2, &[], 2, &token)),
        [0]
    );
    assert!(state.take_persistent_change());
    let mut state = restart(&state);
    assert!(option(&mut state, "alwaysUv"));
    assert!(
        !exchange(&mut state, &[4])
            .windows(6)
            .any(|s| s == b"U2F_V2")
    );
    for ins in [1, 2] {
        let raw = [0, ins, 3, 0];
        let cmd = u2f::decode(&raw).unwrap();
        assert_eq!(
            u2f::exchange(&mut state, &cmd, crate::PresenceAuthorization::Absent)
                .unwrap()
                .status,
            0x6986
        );
    }
    let registration = make_credential_request(RP, 1, &[-7]);
    assert_eq!(
        exchange(&mut state, &without_uv(registration.clone())),
        [0x36]
    );
    assert_eq!(
        exchange_with_vector_authorization(&mut state, &registration)[0],
        0
    );
    assert_eq!(exchange(&mut state, &discover()), [0x36]);
    let request = get_assertion_request(RP, &state.credentials[0].credential_id, &[9; 32]);
    assert_eq!(
        exchange_with_vector_authorization(&mut state, &request)[0],
        0
    );
    assert_eq!(exchange(&mut state, &[7]), [0]);
    assert!(!option(&mut state, "alwaysUv"));
    assert!(
        exchange(&mut state, &[4])
            .windows(6)
            .any(|s| s == b"U2F_V2")
    );
}

#[test]
fn config_pin_minimum_persists_and_requires_change() {
    let mut state = fresh();
    assert!(option(&mut state, "setMinPINLength"));
    let token = issue_authorization(&mut state, 2, 0x20, None).unwrap();
    let set = |length| config_request(3, &[0xa1, 1, length], 2, &token);
    assert_eq!(exchange(&mut state, &set(6)), [0]);
    assert_eq!(
        exchange(&mut state, &set(5)),
        [CTAP2_ERR_PIN_POLICY_VIOLATION]
    );
    assert_eq!(exchange(&mut state, &set(8)), [0]);
    let mut state = restart(&state);
    let info = exchange(&mut state, &[4]);
    assert_eq!(field(&info, 13).u8().unwrap(), 8);
    assert!(field(&info, 12).bool().unwrap());
    assert_eq!(
        issue_authorization(&mut state, 2, CM, None),
        Err(CTAP2_ERR_PIN_POLICY_VIOLATION)
    );
    let legacy = pin_request(&mut state, 1, 5, b"123456", false);
    assert_eq!(exchange(&mut state, &legacy), [CTAP2_ERR_PIN_INVALID]);
    let short = pin_request(&mut state, 2, 4, b"123456", false);
    assert_eq!(
        exchange(&mut state, &short),
        [CTAP2_ERR_PIN_POLICY_VIOLATION]
    );
    assert_eq!(exchange(&mut state, &[7]), [0]);
    let info = exchange(&mut state, &[4]);
    assert_eq!(field(&info, 13).u8().unwrap(), 4);
    assert!(!field(&info, 12).bool().unwrap());
}

#[test]
fn config_explicit_force_change_clears_only_on_pin_change() {
    let mut state = fresh();
    let token = issue_authorization(&mut state, 2, 0x20, None).unwrap();
    let force = config_request(3, &[0xa1, 3, 0xf5], 2, &token);
    assert_eq!(exchange(&mut state, &force), [0]);
    assert!(field(&exchange(&mut state, &[4]), 12).bool().unwrap());
    let change = pin_request(&mut state, 2, 4, b"123456", false);
    assert_eq!(exchange(&mut state, &change), [0]);
    assert!(!field(&exchange(&mut state, &[4]), 12).bool().unwrap());
}

#[test]
fn config_before_pin_only_allows_reversing_always_uv_once_enabled() {
    let mut state = fresh();
    assert_eq!(exchange(&mut state, &[7]), [0]);
    let toggle = [0x0d, 0xa1, 1, 2];
    assert_eq!(
        exchange(&mut state, &[0x0d, 0xa2, 1, 3, 2, 0xa1, 3, 0xf5]),
        [CTAP2_ERR_PIN_NOT_SET]
    );
    assert_eq!(exchange(&mut state, &toggle), [0]);
    assert_eq!(exchange(&mut state, &[0x0d, 0xa1, 1, 1]), [0x36]);
    assert_eq!(exchange(&mut state, &toggle), [0]);
}

#[test]
fn config_default_profile_rejects_enterprise_enable() {
    let mut state = fresh();
    assert_eq!(get_option(&mut state, "ep"), None);
    let token = issue_authorization(&mut state, 2, ACFG, None).unwrap();
    state.take_persistent_change();
    assert_eq!(
        exchange(&mut state, &config_request(1, &[], 2, &token)),
        [CTAP1_ERR_INVALID_PARAMETER]
    );
    assert!(!state.take_persistent_change());
    assert_eq!(get_option(&mut state, "ep"), None);
}

#[test]
fn config_enterprise_attestation_is_opt_in_and_separate() {
    let mut state = FidoState::new(
        [7; 16],
        FidoConfiguration::default().with_enterprise_attestation(true),
    );
    assert!(!option(&mut state, "ep"));
    let mut request = make_credential_request(RP, 5, &[-7]);
    request[1] += 1;
    request.extend_from_slice(&[10, 2]);
    assert_eq!(
        exchange_with_vector_authorization(&mut state, &request)[0],
        CTAP1_ERR_INVALID_PARAMETER
    );
    let token = issue_authorization(&mut state, 2, 0x20, None).unwrap();
    let enable = config_request(1, &[], 2, &token);
    assert_eq!(exchange(&mut state, &enable), [0]);
    assert_eq!(exchange(&mut state, &enable), [0]);
    // A persisted enterprise identity remains usable under default settings.
    let mut state = restart(&state);
    assert!(option(&mut state, "ep"));
    let response = exchange_with_vector_authorization(&mut state, &request);
    assert!(field(&response, 4).bool().unwrap());
    let enterprise = verify_packed(&response, &[5; 32]);
    let normal = create_standard_credential(&mut state, RP, 6);
    assert_ne!(enterprise, verify_packed(&normal, &[6; 32]));
    let mut state = restart(&state);
    assert_eq!(
        enterprise,
        verify_packed(
            &exchange_with_vector_authorization(&mut state, &request),
            &[5; 32]
        )
    );
    assert_eq!(exchange(&mut state, &[7]), [0]);
    assert_eq!(get_option(&mut state, "ep"), None);
}

#[test]
fn config_min_pin_limits_new_lists_and_restores_existing_ones() {
    let mut state = fresh();
    state.policy.min_pin_rps = (0..8).map(|i| format!("{i}.example")).collect();
    let mut restored = restart(&state);
    assert_eq!(restored.policy.min_pin_rps, state.policy.min_pin_rps);
    let info = exchange(&mut restored, &[AUTHENTICATOR_GET_INFO]);
    assert_eq!(field(&info, 16).u8().unwrap(), 1);
    let token = issue_authorization(&mut restored, 2, ACFG, None).unwrap();
    restored.take_persistent_change();
    let params = b"\xa2\x01\x05\x02\x82\x6bone.example\x6btwo.example";
    assert_eq!(
        exchange(&mut restored, &config_request(3, params, 2, &token)),
        [CTAP2_ERR_KEY_STORE_FULL]
    );
    assert!(!restored.take_persistent_change());
    assert_eq!(restored.policy.min_pin, 4);
    assert_eq!(restored.policy.min_pin_rps, state.policy.min_pin_rps);
    let params = b"\xa1\x02\x81\x6bone.example";
    assert_eq!(
        exchange(&mut restored, &config_request(3, params, 2, &token)),
        [0]
    );
    assert_eq!(restart(&restored).policy.min_pin_rps, ["one.example"]);
}

#[test]
fn config_min_pin_extension_disclosed_only_to_listed_rps() {
    let mut state = fresh();
    let mut params = Vec::new();
    Encoder::new(&mut params)
        .map(2)
        .unwrap()
        .u8(1)
        .unwrap()
        .u8(5)
        .unwrap()
        .u8(2)
        .unwrap()
        .array(1)
        .unwrap()
        .str(RP)
        .unwrap();
    let token = issue_authorization(&mut state, 2, 0x20, None).unwrap();
    assert_eq!(
        exchange(&mut state, &config_request(3, &params, 2, &token)),
        [0]
    );
    let mut state = restart(&state);
    for rp in [RP, "another.example"] {
        let mut request = make_credential_request(rp, 1, &[-7]);
        let mut decoder = minicbor::Decoder::new(&request[1..]);
        decoder.map().unwrap();
        for _ in 0..8 {
            decoder.skip().unwrap();
        }
        let offset = decoder.position() + 1;
        let mut ext = Vec::new();
        Encoder::new(&mut ext)
            .u8(6)
            .unwrap()
            .map(1)
            .unwrap()
            .str("minPinLength")
            .unwrap()
            .bool(true)
            .unwrap();
        request.splice(offset..offset, ext);
        request[1] += 1;
        let response = exchange_with_vector_authorization(&mut state, &request);
        let data = field(&response, 2).bytes().unwrap();
        assert_eq!(data[32] & 0x80 != 0, rp == RP);
        if rp == RP {
            assert!(data.ends_with(b"\xa1\x6cminPinLength\x05"));
        }
    }
}

#[test]
fn version_six_preserves_credentials_and_u2f_with_default_policy() {
    let mut state = fresh();
    assert_eq!(create_standard_credential(&mut state, RP, 1)[0], CTAP2_OK);
    state.u2f_wrapping_key = Some(Zeroizing::new(vec![0x35; 32]));
    state.u2f_counter = 31;
    let encoded = Zeroizing::new(state.encode_persistent().unwrap());
    // Build the version 6 shape, without credential field 12 or state field 11.
    let mut decoder = minicbor::Decoder::new(&encoded);
    assert_eq!(decoder.map().unwrap(), Some(11));
    for _ in 0..6 {
        decoder.skip().unwrap();
    }
    assert_eq!(decoder.u8().unwrap(), 4);
    assert_eq!(decoder.array().unwrap(), Some(1));
    let start = decoder.position();
    assert_eq!(decoder.map().unwrap(), Some(12));
    for _ in 0..22 {
        decoder.skip().unwrap();
    }
    let policy = decoder.position();
    assert_eq!(decoder.u8().unwrap(), 12);
    assert_eq!(decoder.u8().unwrap(), 1);
    let after_policy = decoder.position();
    for _ in 0..12 {
        decoder.skip().unwrap();
    }
    let end = decoder.position();
    let mut old = Zeroizing::new(encoded[..policy].to_vec());
    old[start] -= 1;
    old.extend_from_slice(&encoded[after_policy..end]);
    old[0] -= 1;
    old[2] = 6;
    let mut restored =
        FidoState::decode_persistent(&old, [7; 16], FidoConfiguration::default()).unwrap();
    assert_eq!(restored.u2f_counter, 31);
    assert_eq!(restored.u2f_wrapping_key, state.u2f_wrapping_key);
    assert_eq!(
        restored.credentials[0].credential_id,
        state.credentials[0].credential_id
    );
    assert_eq!(restored.credentials[0].protection, CredProtect::Optional);
    assert_eq!(exchange(&mut restored, &discover())[0], CTAP2_OK);
    assert!(!option(&mut restored, "alwaysUv"));
    assert_eq!(restart(&restored).credentials[0].counter, 1);

    old[2] = 7;
    assert!(FidoState::decode_persistent(&old, [7; 16], FidoConfiguration::default()).is_err());
    let mut corrupt = encoded.clone();
    corrupt[policy + 1] = 0;
    assert!(FidoState::decode_persistent(&corrupt, [7; 16], FidoConfiguration::default()).is_err());
}

#[test]
fn cred_protect_new_discovery_discards_previous_verified_results() {
    let mut state = fresh();
    for marker in [1, 2] {
        let create = registration_request(RP, marker, &[-7], None, Some(3));
        assert_eq!(
            exchange_with_vector_authorization(&mut state, &create)[0],
            CTAP2_OK
        );
    }
    let mut verified = discover();
    verified[1] += 2;
    Encoder::new(&mut verified)
        .u8(6)
        .unwrap()
        .bytes(&pin_auth(&[42; 32]))
        .unwrap()
        .u8(7)
        .unwrap()
        .u8(2)
        .unwrap();
    let response = exchange_with_vector_authorization(&mut state, &verified);
    assert_eq!(field(&response, 5).u8().unwrap(), 2);
    assert_eq!(
        exchange(&mut state, &discover()),
        [CTAP2_ERR_NO_CREDENTIALS]
    );
    assert_eq!(
        exchange(&mut state, &[AUTHENTICATOR_GET_NEXT_ASSERTION])[0],
        CTAP2_ERR_NO_CREDENTIALS
    );
}

#[test]
fn version_seven_preserves_cred_protect_without_authenticator_config() {
    let mut state = fresh();
    let request = registration_request(RP, 1, &[-7], None, Some(3));
    assert_eq!(
        exchange_with_vector_authorization(&mut state, &request)[0],
        CTAP2_OK
    );
    let mut encoded = Zeroizing::new(state.encode_persistent().unwrap());
    let mut decoder = minicbor::Decoder::new(&encoded);
    assert_eq!(decoder.map().unwrap(), Some(11));
    for _ in 0..10 {
        decoder.skip().unwrap();
        decoder.skip().unwrap();
    }
    let end = decoder.position();
    assert_eq!(decoder.u8().unwrap(), 11);
    encoded.truncate(end);
    encoded[0] -= 1;
    // A missing policy is only valid for the older schema.
    assert!(FidoState::decode_persistent(&encoded, [7; 16], FidoConfiguration::default()).is_err());
    encoded[2] = 7;
    let restored =
        FidoState::decode_persistent(&encoded, [7; 16], FidoConfiguration::default()).unwrap();
    let mut upgraded = restart(&restored);
    assert_eq!(upgraded.credentials[0].protection, CredProtect::Required);
    assert_eq!(
        exchange(&mut upgraded, &discover()),
        [CTAP2_ERR_NO_CREDENTIALS]
    );
    assert!(!option(&mut upgraded, "alwaysUv"));
    assert_eq!(get_option(&mut upgraded, "ep"), None);
    assert_eq!(field(&exchange(&mut upgraded, &[4]), 13).u8().unwrap(), 4);
}
