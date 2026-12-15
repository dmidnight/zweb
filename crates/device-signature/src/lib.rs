//! One-shot pure ML-DSA-65 on the exact bytes supplied by the wallet.
//! Callers must encode the application domain and all intent bindings.
#![forbid(unsafe_code)]

use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature, Signer, SigningKey, Verifier,
    VerifyingKey,
};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;
// Covers bounded service records as well as smaller WebAuthn ceremonies.
// Device-specific callers enforce their stricter limit before entering WASM.
const MAX_MESSAGE: usize = 32 * 1024 * 1024;

fn key(bytes: Vec<u8>) -> Option<SigningKey<MlDsa65>> {
    let bytes = Zeroizing::new(bytes);
    let seed = Zeroizing::new(Seed::try_from(bytes.as_slice()).ok()?);
    if *seed == Seed::default() {
        return None;
    }
    Some(SigningKey::from_seed(&seed))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn device_public(seed: Vec<u8>) -> Option<Vec<u8>> {
    Some(key(seed)?.verifying_key().encode().to_vec())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn sign_device(seed: Vec<u8>, message: Vec<u8>) -> Option<Vec<u8>> {
    let message = Zeroizing::new(message);
    let key = key(seed)?;
    if !(1..=MAX_MESSAGE).contains(&message.len()) {
        return None;
    }
    let signed: Signature<MlDsa65> = key.try_sign(&message).ok()?;
    Some(signed.encode().to_vec())
}

/// Check an independently pinned public key and an exact expected transcript.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn verify_device(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if !(1..=MAX_MESSAGE).contains(&message.len())
        || public.len() != 1952
        || public.iter().all(|b| *b == 0)
        || signature.len() != 3309
    {
        return false;
    }
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(public) else {
        return false;
    };
    let Ok(proof) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&encoded)
        .verify(message, &proof)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_the_exact_bytes() {
        let message = b"zweb.device.test/1\0\xff\0";
        let public = device_public(vec![42; 32]).unwrap();
        let signature = sign_device(vec![42; 32], message.to_vec()).unwrap();
        assert_eq!((public.len(), signature.len()), (1952, 3309));
        assert!(verify_device(&public, message, &signature));
        assert!(!verify_device(&public, &message[1..], &signature));
        assert!(!verify_device(&public[1..], message, &signature));
        assert!(!verify_device(&public, message, &signature[1..]));
        assert!(!verify_device(&[0; 1952], message, &signature));
        let other = device_public(vec![43; 32]).unwrap();
        assert!(!verify_device(&other, message, &signature));
    }

    #[test]
    fn no_default_seed_or_unbounded_transcripts() {
        for seed in [vec![], vec![0; 32], vec![1; 31], vec![1; 33]] {
            assert!(device_public(seed.clone()).is_none());
            assert!(sign_device(seed, vec![1]).is_none());
        }
        assert!(sign_device(vec![1; 32], vec![]).is_none());
        assert!(sign_device(vec![1; 32], vec![0; MAX_MESSAGE + 1]).is_none());
    }
}
