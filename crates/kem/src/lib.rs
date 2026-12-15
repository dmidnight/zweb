//! ML-KEM-768 for one-operation WebAssembly instances. The TypeScript API
//! supplies fresh CSPRNG output for every encapsulation and erases the instance.
#![forbid(unsafe_code)]

use ml_kem::{
    B32, Decapsulate, KeyExport, Seed, TryKeyInit,
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;

fn initialized(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc | b) != 0
}

fn key(seed: Vec<u8>) -> Option<DecapsulationKey> {
    let seed = Zeroizing::new(seed);
    let seed = Zeroizing::new(Seed::try_from(seed.as_slice()).ok()?);
    if !initialized(&seed[..32]) || !initialized(&seed[32..]) {
        return None;
    }
    Some(DecapsulationKey::from_seed(*seed))
}

fn recipient(bytes: &[u8]) -> Option<EncapsulationKey> {
    // TryKeyInit checks both length and the FIPS 203 modulus condition.
    let ek = EncapsulationKey::new_from_slice(bytes).ok()?;
    initialized(bytes).then_some(ek)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn kem_public(seed: Vec<u8>) -> Option<Vec<u8>> {
    Some(key(seed)?.encapsulation_key().to_bytes().to_vec())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn kem_valid(public: &[u8]) -> bool {
    recipient(public).is_some()
}

/// Internal only. Never reuse the 32-byte random input.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn kem_encapsulate(public: &[u8], coins: Vec<u8>) -> Option<Vec<u8>> {
    let coins = Zeroizing::new(coins);
    let m = Zeroizing::new(B32::try_from(coins.as_slice()).ok()?);
    if !initialized(&m[..]) {
        return None;
    }
    let (ct, shared) = recipient(public)?.encapsulate_deterministic(&m);
    let shared = Zeroizing::new(shared);
    let mut output = Vec::with_capacity(ct.len() + shared.len());
    output.extend_from_slice(&ct);
    output.extend_from_slice(&shared[..]);
    Some(output)
}

/// Implicit rejection deliberately returns a secret on invalid, correctly
/// sized ciphertexts. Require authenticated decryption in the calling protocol.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn kem_decapsulate(seed: Vec<u8>, ciphertext: &[u8]) -> Option<Vec<u8>> {
    let dk = key(seed)?;
    let ct = Ciphertext::try_from(ciphertext).ok()?;
    let shared = Zeroizing::new(dk.decapsulate(&ct));
    Some(shared.to_vec())
}
