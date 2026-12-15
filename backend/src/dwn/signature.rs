//! Receipts require an exact, unlabelled service public key. The storage
//! purpose is isolated from journal, issuer and wallet signing keys.
use crate::common::*;

fn exact(public: &V) -> bool {
    public.as_object().is_some_and(|fields| fields.len() == 3)
}

pub fn valid(public: &V) -> bool {
    exact(public) && valid_ml_dsa(public)
}

pub fn verify(public: &V, bytes: &[u8], signature: &str) -> bool {
    exact(public) && verify_ml_dsa(public, bytes, signature)
}
