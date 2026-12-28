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

#[test]
fn version_six_preserves_credentials_and_u2f_with_default_policy() {
    let mut state = fresh();
    assert_eq!(create_standard_credential(&mut state, RP, 1)[0], CTAP2_OK);
    state.u2f_wrapping_key = Some(Zeroizing::new(vec![0x35; 32]));
    state.u2f_counter = 31;
    let encoded = Zeroizing::new(state.encode_persistent().unwrap());
    // Build the version 6 shape, without credential field 12.
    let mut decoder = minicbor::Decoder::new(&encoded);
    assert_eq!(decoder.map().unwrap(), Some(10));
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
