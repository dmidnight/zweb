//! Experimental fixed-suite signatures. Read README.md before using this crate.
#![forbid(unsafe_code)]

use ed25519_dalek as ed;
use ml_dsa::{Keypair, MlDsa65, Verifier};
use zeroize::Zeroizing;

pub const DOMAIN: &[u8] = b"zweb.hybrid.ed25519.ml-dsa-65/1\0";
pub const PUBLIC_BYTES: usize = 32 + 1952;
pub const SIGNATURE_BYTES: usize = 64 + 3309;
pub const MAX_BODY: usize = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidSeeds,
    InvalidInput,
    InvalidProof,
    SigningFailed,
}

/// Caller supplies independent seeds. No generation, persistence or export here.
pub struct Authority {
    classical: ed::SigningKey,
    lattice: ml_dsa::SigningKey<MlDsa65>,
}

impl Authority {
    pub fn from_seeds(
        classical: Zeroizing<[u8; 32]>,
        lattice: Zeroizing<[u8; 32]>,
    ) -> Result<Self, Error> {
        if classical == lattice || *classical == [0; 32] || *lattice == [0; 32] {
            return Err(Error::InvalidSeeds);
        }
        let seed = Zeroizing::new(ml_dsa::Seed::from(*lattice));
        Ok(Self {
            classical: ed::SigningKey::from_bytes(&classical),
            lattice: ml_dsa::SigningKey::from_seed(&seed),
        })
    }

    pub fn public(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_BYTES);
        out.extend_from_slice(self.classical.verifying_key().as_bytes());
        out.extend_from_slice(&self.lattice.verifying_key().encode());
        out
    }

    pub fn sign(&self, purpose: &str, context: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
        let message = transcript(&self.public(), purpose, context, body)?;
        let classical =
            ed::Signer::try_sign(&self.classical, &message).map_err(|_| Error::SigningFailed)?;
        let lattice: ml_dsa::Signature<MlDsa65> =
            ml_dsa::Signer::try_sign(&self.lattice, &message).map_err(|_| Error::SigningFailed)?;
        let mut out = Vec::with_capacity(SIGNATURE_BYTES);
        out.extend_from_slice(&classical.to_bytes());
        out.extend_from_slice(&lattice.encode());
        Ok(out)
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

/// The caller supplies the already authenticated pair and expected purpose/context.
/// A partial proof or either verification failure rejects the complete signature.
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
    let classical = ed::VerifyingKey::try_from(&public[..32]).map_err(|_| Error::InvalidProof)?;
    let sig = ed::Signature::from_slice(&signature[..64]).map_err(|_| Error::InvalidProof)?;
    classical
        .verify_strict(&message, &sig)
        .map_err(|_| Error::InvalidProof)?;
    let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(&public[32..])
        .map_err(|_| Error::InvalidProof)?;
    let lattice = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded);
    let proof = ml_dsa::Signature::<MlDsa65>::try_from(&signature[64..])
        .map_err(|_| Error::InvalidProof)?;
    lattice
        .verify(&message, &proof)
        .map_err(|_| Error::InvalidProof)
}
