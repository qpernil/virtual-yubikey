//! Exercise the public YubiKit PIV client over the card's raw APDU boundary.
use ml_dsa::{
    EncodedVerifyingKey, MlDsaParams, Signature, VerifyingKey, signature::digest::Update,
};
use software_key_core::post_quantum::{
    MlDsaParameterSet as Dsa, MlDsaPrehash, MlKemParameterSet as Kem, ml_kem_encapsulate,
    verify_ml_dsa_prehash,
};
use virtual_yubikey_core::{DeviceProfile, VirtualYubiKey};
use yubikit::{
    core::{Connection, Transport},
    keys::{
        MlDsaParameterSet, MlDsaPrivateKey, MlKemParameterSet, MlKemPrivateKey, PrivateKey,
        PublicKey,
    },
    piv::{
        DEFAULT_MANAGEMENT_KEY, KeyType, ManagementKey, ManagementKeyType, PinPolicy, PivSession,
        Slot, TouchPolicy,
    },
    smartcard::{SmartCardConnection, SmartCardError},
};

struct Card(VirtualYubiKey);

impl Connection for Card {
    type Error = SmartCardError;
    fn close(&mut self) {}
}

impl SmartCardConnection for Card {
    fn transport(&self) -> Transport {
        Transport::Usb
    }

    fn send_and_receive(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), SmartCardError> {
        let mut response = self.0.transmit(apdu);
        let sw = response.split_off(response.len() - 2);
        Ok((response, u16::from_be_bytes([sw[0], sw[1]])))
    }
}

const SLOT: Slot = Slot::Authentication;

fn exercise_keys(import: PrivateKey, check: impl Fn(&mut PivSession<Card>, KeyType, PublicKey)) {
    let mut profile = DeviceProfile::yubikey_5_8_ccid(887766);
    // YubiKit checks the firmware version before PQC generation and import.
    profile.firmware = [6, 0, 0];
    let mut piv = PivSession::new(Card(VirtualYubiKey::new(profile)))
        .map_err(|(e, _)| e)
        .unwrap();
    piv.authenticate(
        &ManagementKey::new(ManagementKeyType::Aes192, DEFAULT_MANAGEMENT_KEY).unwrap(),
    )
    .unwrap();
    let kind = KeyType::try_from(&import.algorithm()).unwrap();
    let generated = piv
        .generate_key(SLOT, kind, PinPolicy::Never, TouchPolicy::Never)
        .unwrap();
    let metadata = piv.get_slot_metadata(SLOT).unwrap();
    assert!(metadata.generated);
    assert_eq!(metadata.key_type, kind);
    assert_eq!(metadata.public_key, generated);
    check(&mut piv, kind, generated);

    piv.put_key(SLOT, &import, PinPolicy::Never, TouchPolicy::Never)
        .unwrap();
    let metadata = piv.get_slot_metadata(SLOT).unwrap();
    assert!(!metadata.generated);
    assert_eq!(metadata.key_type, kind);
    check(&mut piv, kind, metadata.public_key);
}

fn signatures<P: MlDsaParams>(parameters: MlDsaParameterSet, set: Dsa) {
    let import = MlDsaPrivateKey::new(parameters, vec![42; 32]).unwrap();
    exercise_keys(import.into(), |piv, kind, public| {
        let PublicKey::MlDsa(pk) = public else {
            panic!("expected ML-DSA")
        };
        let encoded = EncodedVerifyingKey::<P>::try_from(pk.key.as_slice()).unwrap();
        let vk = VerifyingKey::<P>::decode(&encoded);
        let message = b"YubiKit PIV interoperability";
        for ctx in [b"".as_slice(), &[b'x'; 255]] {
            let direct = if ctx.is_empty() {
                piv.sign(SLOT, kind, message)
            } else {
                piv.sign_with_context(SLOT, kind, message, ctx)
            }
            .unwrap();
            let mu = vk
                .compute_mu(
                    |state| {
                        state.update(message);
                        Ok(())
                    },
                    ctx,
                )
                .unwrap();
            let mut streamed = set.message_mu(&pk.key, ctx).unwrap();
            for chunk in message.chunks(5) {
                streamed.update(chunk);
            }
            let streamed = streamed.finalize();
            assert_eq!(streamed.as_slice(), mu.as_slice());
            let external = piv.sign_external_mu(SLOT, kind, &streamed).unwrap();
            let hash = MlDsaPrehash::from_id(1).unwrap();
            let digest = hash.digest(message);
            let hash_mu = set.prehash_mu(&pk.key, &digest, ctx, hash).unwrap();
            let hashed = piv.sign_external_mu(SLOT, kind, &hash_mu).unwrap();
            verify_ml_dsa_prehash(set, &pk.key, &digest, ctx, &hashed, hash).unwrap();
            assert!(!vk.verify_with_context(
                message,
                ctx,
                &Signature::<P>::try_from(hashed.as_slice()).unwrap()
            ));
            for bytes in [direct, external] {
                let signature = Signature::<P>::try_from(bytes.as_slice()).unwrap();
                assert!(vk.verify_with_context(message, ctx, &signature));
                assert!(!vk.verify_with_context(b"changed", ctx, &signature));
                assert!(!vk.verify_with_context(message, b"changed", &signature));
            }
        }
    });
}

#[test]
fn ml_dsa_44() {
    signatures::<ml_dsa::MlDsa44>(MlDsaParameterSet::MlDsa44, Dsa::MlDsa44);
}

#[test]
fn ml_dsa_65() {
    signatures::<ml_dsa::MlDsa65>(MlDsaParameterSet::MlDsa65, Dsa::MlDsa65);
}

#[test]
fn ml_dsa_87() {
    signatures::<ml_dsa::MlDsa87>(MlDsaParameterSet::MlDsa87, Dsa::MlDsa87);
}

#[test]
fn ml_kem_decapsulation() {
    for (parameters, kem) in [
        (MlKemParameterSet::MlKem512, Kem::MlKem512),
        (MlKemParameterSet::MlKem768, Kem::MlKem768),
        (MlKemParameterSet::MlKem1024, Kem::MlKem1024),
    ] {
        let import = MlKemPrivateKey::new(parameters, vec![42; 64]).unwrap();
        exercise_keys(import.into(), |piv, kind, public| {
            let PublicKey::MlKem(pk) = public else {
                panic!("expected ML-KEM")
            };
            let (ciphertext, expected) = ml_kem_encapsulate(kem, &pk.key).unwrap();
            let secret = piv.calculate_secret(SLOT, kind, &ciphertext).unwrap();
            assert!(secret.as_slice() == expected.as_slice());
        });
    }
}
