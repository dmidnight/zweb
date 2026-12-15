//! Fixed ML-DSA-65 authority signatures. See README.md for the exact transcript.
#![forbid(unsafe_code)]

use ml_dsa::{Keypair, MlDsa65, Verifier};
use zeroize::Zeroizing;

pub const DOMAIN: &[u8] = b"zweb.ml-dsa-65/1\0";
pub const SEED_BYTES: usize = 32;
pub const PUBLIC_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;
pub const MAX_BODY: usize = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidSeed,
    InvalidInput,
    InvalidProof,
    SigningFailed,
}

/// Import exactly one independent random signing seed per authority.
/// Signing keys are distinct from all encryption and recovery keys.
pub struct Authority(ml_dsa::SigningKey<MlDsa65>);

impl Authority {
    pub fn from_seed(seed: Zeroizing<[u8; SEED_BYTES]>) -> Result<Self, Error> {
        if *seed == [0; SEED_BYTES] {
            return Err(Error::InvalidSeed);
        }
        let material = Zeroizing::new(ml_dsa::Seed::from(*seed));
        Ok(Self(ml_dsa::SigningKey::from_seed(&material)))
    }

    pub fn public(&self) -> Vec<u8> {
        self.0.verifying_key().encode().to_vec()
    }

    pub fn sign(&self, purpose: &str, context: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
        let message = transcript(&self.public(), purpose, context, body)?;
        let signature: ml_dsa::Signature<MlDsa65> =
            ml_dsa::Signer::try_sign(&self.0, &message).map_err(|_| Error::SigningFailed)?;
        Ok(signature.encode().to_vec())
    }
}

/// Purpose is a registered operation, context is the caller's canonical binding.
/// All input lengths are bounded before allocating the transcript.
pub fn transcript(
    public: &[u8],
    purpose: &str,
    context: &[u8],
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if public.len() != PUBLIC_BYTES
        || public.iter().all(|byte| *byte == 0)
        || !(1..=64).contains(&purpose.len())
        || !purpose.as_bytes()[0].is_ascii_lowercase()
        || !purpose
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
        || !(1..=4096).contains(&context.len())
        || !(1..=MAX_BODY).contains(&body.len())
    {
        return Err(Error::InvalidInput);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(
        DOMAIN.len() + public.len() + 12 + purpose.len() + context.len() + body.len(),
    ));
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(public);
    for item in [purpose.as_bytes(), context, body] {
        out.extend_from_slice(&(item.len() as u32).to_be_bytes());
        out.extend_from_slice(item);
    }
    Ok(out)
}

/// Always verify against a separately authenticated key, purpose and context.
pub fn verify(
    public: &[u8],
    purpose: &str,
    context: &[u8],
    body: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if signature.len() != SIGNATURE_BYTES {
        return Err(Error::InvalidProof);
    }
    let message = transcript(public, purpose, context, body)?;
    let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public)
        .map_err(|_| Error::InvalidProof)?;
    let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded);
    let proof =
        ml_dsa::Signature::<MlDsa65>::try_from(signature).map_err(|_| Error::InvalidProof)?;
    key.verify(&message, &proof)
        .map_err(|_| Error::InvalidProof)
}
