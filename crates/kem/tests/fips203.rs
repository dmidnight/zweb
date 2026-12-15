//! Public ML-KEM-768 ACVP test inputs. Never use these values as operational keys.
#![forbid(unsafe_code)]
use ml_kem::{
    B32, Decapsulate, Encapsulate, KeyExport, Seed, TryKeyInit,
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zweb_kem::{kem_decapsulate, kem_encapsulate, kem_public, kem_valid};

fn vectors() -> Value {
    serde_json::from_str(include_str!("acvp.json")).unwrap()
}
fn bytes(field: &Value) -> Vec<u8> {
    hex::decode(field.as_str().unwrap()).unwrap()
}
fn hash(input: &[u8]) -> String {
    hex::encode(Sha256::digest(input))
}

#[test]
fn key_generation_and_random_round_trip() {
    let test = &vectors()["keyGen"];
    let seed = [bytes(&test["d"]), bytes(&test["z"])].concat();
    let dk = DecapsulationKey::from_seed(Seed::try_from(seed.as_slice()).unwrap());
    let ek = dk.encapsulation_key();
    assert_eq!(hash(&ek.to_bytes()), test["ekSHA256"]);
    assert_eq!(kem_public(seed.clone()).unwrap(), ek.to_bytes().as_slice());
    let (ct, shared) = ek.encapsulate();
    assert_eq!(ct.len(), 1088);
    assert_eq!(dk.decapsulate(&ct), shared);
    assert_eq!(kem_decapsulate(seed, &ct).unwrap(), shared.as_slice());
}

#[test]
fn known_encapsulation_and_modulus_check() {
    let cases = vectors();
    let test = &cases["encapsulation"];
    let ek = EncapsulationKey::new_from_slice(&bytes(&test["ek"])).unwrap();
    // Fixed coins are only used in this offline known-answer test.
    let m = B32::try_from(bytes(&test["m"]).as_slice()).unwrap();
    let (ct, shared) = ek.encapsulate_deterministic(&m);
    assert_eq!(hash(&ct), test["cSHA256"]);
    assert_eq!(shared.as_slice(), bytes(&test["k"]));
    let result = kem_encapsulate(&ek.to_bytes(), m.to_vec()).unwrap();
    assert_eq!(&result[..1088], ct.as_slice());
    assert_eq!(&result[1088..], shared.as_slice());
    let malformed = bytes(&cases["invalidKey"]["ek"]);
    assert!(EncapsulationKey::new_from_slice(&malformed).is_err());
    assert!(!kem_valid(&malformed));
    assert!(kem_encapsulate(&malformed, m.to_vec()).is_none());
    assert!(kem_encapsulate(&ek.to_bytes(), vec![0; 32]).is_none());
    assert!(kem_encapsulate(&ek.to_bytes(), vec![42; 31]).is_none());
}

#[test]
fn known_decapsulation_and_implicit_rejection() {
    let cases = vectors();
    let tests = cases["decapsulations"].as_array().unwrap();
    assert_eq!(tests.len(), 2);
    for test in tests {
        // ACVP supplies the expanded key representation. Only this test reads it.
        #[allow(deprecated)]
        let dk = DecapsulationKey::from_expanded(bytes(&test["dk"]).as_slice().try_into().unwrap())
            .unwrap();
        let ct = Ciphertext::try_from(bytes(&test["c"]).as_slice()).unwrap();
        assert_eq!(dk.decapsulate(&ct).as_slice(), bytes(&test["k"]));
    }
}
