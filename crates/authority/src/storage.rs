//! Encrypted records. Each recipient gets an independent ML-KEM-768
//! encapsulation and content key, including offline recovery and additional
//! devices. No shared DEK, unencrypted export or alternate unwrap path.
//!
//! A caller must pin the owner and sender from verified authority history and
//! supply the expected context independently of the provider. One current KEM
//! certificate per owner and key epoch. Advance the epoch on key replacement.
//! The public envelope exposes length, suite and traffic patterns. It omits
//! party keys and object labels. Static recipient keys lack forward secrecy.

use crate::{Authority, Result, public};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::AeadInPlace};
use hkdf::Hkdf;
use ml_kem::{
    Decapsulate, Encapsulate, KeyExport, Seed, TryKeyInit,
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;
use zweb_signature::{PUBLIC_BYTES, SIGNATURE_BYTES, verify};

pub const PROFILE: &str = "zweb.ml-kem-768.ml-dsa-65.hkdf-sha384.aes256gcm/1";
pub const MAX_PLAINTEXT: usize = 8 * 1024 * 1024;
const INVALID: &str = "Invalid encrypted record";
pub const MAX_ENVELOPE: usize = 2 * MAX_PLAINTEXT + 12_288;
const MAX_COUNTER: u64 = (1 << 53) - 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub network: String,
    pub epoch: u64,
    pub object: String,
    pub version: u64,
    pub policy: String,
    pub purpose: String,
}

fn label(s: &str) -> bool {
    (1..=256).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

impl Context {
    /// Only durable storage objects may be moved through the generic file CLI
    /// or re-encrypted. Protocol messages have separate authorization rules.
    pub fn is_storage(&self) -> bool {
        matches!(
            self.purpose.as_str(),
            "storage.record" | "storage.backup" | "storage.replica"
        )
    }

    pub fn validate(&self) -> Result<()> {
        if label(&self.network)
            && label(&self.object)
            && label(&self.policy)
            && (1..=MAX_COUNTER).contains(&self.version)
            && (1..=MAX_COUNTER).contains(&self.epoch)
            && (self.is_storage()
                || matches!(self.purpose.as_str(), "agents.handoff" | "treasury.dkg"))
        {
            Ok(())
        } else {
            Err(INVALID)
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Recipient {
    network: String,
    epoch: u64,
    kem: String,
    signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    profile: String,
    encapsulation: String,
    nonce: String,
    ciphertext: String,
    signature: String,
}

const PUBLIC_KEY_BYTES: usize = 1184;
const ENCAPSULATION_BYTES: usize = 1088;
pub const SEED_BYTES: usize = 64;

pub struct Secret(DecapsulationKey);

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    OsRng
        .try_fill_bytes(&mut *bytes)
        .map_err(|_| "No OS entropy")?;
    Ok(bytes)
}

fn decode(s: &str, size: usize) -> Result<Vec<u8>> {
    if s.len() != 2 * size || s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(INVALID);
    }
    hex::decode(s).map_err(|_| INVALID)
}

fn authority_bytes(encoded: &str) -> Result<Vec<u8>> {
    let bytes = decode(encoded, PUBLIC_BYTES)?;
    crate::Quorum {
        keys: vec![encoded.into()],
        threshold: 1,
    }
    .validate()
    .map_err(|_| INVALID)?;
    Ok(bytes)
}

// Hash a fixed-order tuple of strings and safe integers. No maps or floats.
fn binding(fields: &impl Serialize) -> Result<[u8; 48]> {
    Ok(Sha384::digest(serde_json::to_vec(fields).map_err(|_| INVALID)?).into())
}

impl Secret {
    pub fn generate() -> Result<Self> {
        Self::from_seed(random()?)
    }

    /// Import a high entropy ML-KEM-768 seed from separate custody. Never reuse a
    /// signing seed, a passkey credential ID or user-chosen material here.
    pub fn from_seed(seed: Zeroizing<[u8; SEED_BYTES]>) -> Result<Self> {
        if seed[..32] == [0; 32] || seed[32..] == [0; 32] || seed[..32] == seed[32..] {
            return Err(INVALID);
        }
        Ok(Self(DecapsulationKey::from_seed(Seed::from(*seed))))
    }

    pub fn recipient(&self, owner: &Authority, network: &str, epoch: u64) -> Result<Recipient> {
        if !label(network) || !(1..=MAX_COUNTER).contains(&epoch) {
            return Err(INVALID);
        }
        let kem = self.0.encapsulation_key().to_bytes();
        let scope = binding(&(PROFILE, network, epoch))?;
        let signature = owner
            .sign("storage.recipient", &scope, &kem)
            .map_err(|_| INVALID)?;
        Ok(Recipient {
            network: network.into(),
            epoch,
            kem: hex::encode(kem),
            signature: hex::encode(signature),
        })
    }

    /// Verify an explicit recipient grant against this device's actual KEM key.
    pub fn check_recipient(
        &self,
        recipient: &Recipient,
        owner: &str,
        context: &Context,
    ) -> Result<()> {
        context.validate()?;
        if recipient.authenticate(owner, context)? != *self.0.encapsulation_key() {
            return Err(INVALID);
        }
        Ok(())
    }
}

impl Recipient {
    fn authenticate(&self, owner: &str, ctx: &Context) -> Result<EncapsulationKey> {
        if self.network != ctx.network || self.epoch != ctx.epoch {
            return Err(INVALID);
        }
        let kem = decode(&self.kem, PUBLIC_KEY_BYTES)?;
        let scope = binding(&(PROFILE, &ctx.network, ctx.epoch))?;
        verify(
            &authority_bytes(owner)?,
            "storage.recipient",
            &scope,
            &kem,
            &decode(&self.signature, SIGNATURE_BYTES)?,
        )
        .map_err(|_| INVALID)?;
        // Check the FIPS 203 modulus condition even on a validly signed public key.
        if kem.iter().all(|b| *b == 0) {
            return Err(INVALID);
        }
        EncapsulationKey::new_from_slice(&kem).map_err(|_| INVALID)
    }
}

fn transcript(
    sender: &str,
    owner: &str,
    kem: &EncapsulationKey,
    context: &Context,
    ct: &Ciphertext,
    nonce: &[u8],
) -> Result<[u8; 48]> {
    binding(&(
        PROFILE,
        sender,
        owner,
        hex::encode(kem.to_bytes()),
        &context.network,
        context.epoch,
        &context.object,
        context.version,
        &context.policy,
        &context.purpose,
        hex::encode(ct),
        hex::encode(nonce),
    ))
}

fn cipher(shared: &[u8], aad: &[u8]) -> Result<Aes256Gcm> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha384>::new(Some(PROFILE.as_bytes()), shared)
        .expand_multi_info(&[b"zweb.storage.content-key\0", aad], &mut *key)
        .map_err(|_| INVALID)?;
    Aes256Gcm::new_from_slice(&*key).map_err(|_| INVALID)
}

/// The supplied recipient certificate must be authenticated under an
/// independently trusted owner. Encrypt separately for each backup/device.
pub fn seal(
    sender: &Authority,
    recipient: &Recipient,
    expected_owner: &str,
    context: &Context,
    plain: &[u8],
) -> Result<Envelope> {
    context.validate()?;
    if plain.len() > MAX_PLAINTEXT {
        return Err(INVALID);
    }
    let kem = recipient.authenticate(expected_owner, context)?;
    let nonce = random::<12>()?;
    let (ct, shared) = kem.encapsulate();
    let shared = Zeroizing::new(shared);
    let aad = transcript(&public(sender), expected_owner, &kem, context, &ct, &*nonce)?;
    let mut data = Zeroizing::new(Vec::with_capacity(plain.len() + 16));
    data.extend_from_slice(plain);
    cipher(&shared[..], &aad)?
        .encrypt_in_place(&Nonce::from(*nonce), &aad, &mut *data)
        .map_err(|_| INVALID)?;
    let signature = sender
        .sign("storage.envelope", &aad, &Sha384::digest(&*data))
        .map_err(|_| INVALID)?;
    Ok(Envelope {
        profile: PROFILE.to_owned(),
        encapsulation: hex::encode(ct),
        nonce: hex::encode(*nonce),
        ciphertext: hex::encode(&*data),
        signature: hex::encode(signature),
    })
}

/// Verify the sender and complete transcript before decapsulation. Release
/// nothing until the GCM tag confirms the derived key and context.
pub fn open(
    secret: &Secret,
    expected_sender: &str,
    expected_owner: &str,
    context: &Context,
    envelope: &Envelope,
) -> Result<Zeroizing<Vec<u8>>> {
    context.validate()?;
    if envelope.profile != PROFILE
        || !(32..=2 * (MAX_PLAINTEXT + 16)).contains(&envelope.ciphertext.len())
    {
        return Err(INVALID);
    }
    let sender = authority_bytes(expected_sender)?;
    authority_bytes(expected_owner)?;
    let ct = Ciphertext::try_from(decode(&envelope.encapsulation, ENCAPSULATION_BYTES)?.as_slice())
        .map_err(|_| INVALID)?;
    let nonce: [u8; 12] = decode(&envelope.nonce, 12)?
        .try_into()
        .map_err(|_| INVALID)?;
    let aad = transcript(
        expected_sender,
        expected_owner,
        secret.0.encapsulation_key(),
        context,
        &ct,
        &nonce,
    )?;
    let mut data = Zeroizing::new(decode(&envelope.ciphertext, envelope.ciphertext.len() / 2)?);
    verify(
        &sender,
        "storage.envelope",
        &aad,
        &Sha384::digest(&*data),
        &decode(&envelope.signature, SIGNATURE_BYTES)?,
    )
    .map_err(|_| INVALID)?;
    // ML-KEM implicit rejection yields another secret on invalid input. Only
    // successful authenticated decryption accepts a message.
    let shared = Zeroizing::new(secret.0.decapsulate(&ct));
    cipher(&shared[..], &aad)?
        .decrypt_in_place(&Nonce::from(nonce), &aad, &mut *data)
        .map_err(|_| INVALID)?;
    Ok(data)
}

impl Envelope {
    /// Store bytes with the provider. Retain the exact checkpoint separately
    /// in authenticated, rollback-resistant custody, together with Context.
    pub fn export(&self) -> Result<(Vec<u8>, String)> {
        let bytes = crate::canonical(self)?;
        if bytes.len() > MAX_ENVELOPE {
            return Err(INVALID);
        }
        let pin = hex::encode(Sha384::digest(&bytes));
        Ok((bytes, pin))
    }

    pub fn from_pinned(bytes: &[u8], pin: &str) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE || pin != hex::encode(Sha384::digest(bytes)) {
            return Err(INVALID);
        }
        crate::decode(bytes).map_err(|_| INVALID)
    }
}

/// This pin must come from trusted custody, never from the backup being read.
/// The pin selects a single approved branch even at identical object versions.
pub fn restore(
    secret: &Secret,
    expected_sender: &str,
    expected_owner: &str,
    context: &Context,
    pin: &str,
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let envelope = Envelope::from_pinned(bytes, pin)?;
    open(secret, expected_sender, expected_owner, context, &envelope)
}

pub struct Destination<'a> {
    pub sender: &'a Authority,
    pub recipient: &'a Recipient,
    pub owner: &'a str,
    pub context: &'a Context,
}

/// A provider or device change is a new signed revision, with a fresh key.
/// Only the endpoint with the existing secret can perform the transfer.
pub fn reencrypt(
    secret: &Secret,
    expected_sender: &str,
    expected_owner: &str,
    current: &Context,
    envelope: &Envelope,
    next: Destination<'_>,
) -> Result<Envelope> {
    current.validate()?;
    next.context.validate()?;
    if next.context.network != current.network
        || next.context.object != current.object
        || next.context.version != current.version + 1
        || (next.owner == expected_owner && next.context.epoch < current.epoch)
        || !current.is_storage()
        || !next.context.is_storage()
    {
        return Err(INVALID);
    }
    let current_kem = secret.0.encapsulation_key().to_bytes();
    let target_kem = decode(&next.recipient.kem, PUBLIC_KEY_BYTES)?;
    let unchanged = next.owner == expected_owner && next.context.epoch == current.epoch;
    // A same-device provider transfer keeps the authenticated KEM pin. A
    // change of device epoch or owner replaces the KEM key.
    if (current_kem.as_slice() == target_kem.as_slice()) != unchanged {
        return Err(INVALID);
    }
    let plain = open(secret, expected_sender, expected_owner, current, envelope)?;
    seal(
        next.sender,
        next.recipient,
        next.owner,
        next.context,
        &plain,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate;
    use serde_json::{from_value, json, to_value};

    fn context() -> Context {
        Context {
            network: "test".into(),
            epoch: 1,
            object: "private-object-001".into(),
            version: 1,
            policy: "policy-v1".into(),
            purpose: "storage.record".into(),
        }
    }

    fn flip(hex: &mut String, byte: usize) {
        let mut raw = hex::decode(&*hex).unwrap();
        raw[byte] ^= 1;
        *hex = hex::encode(raw);
    }

    #[test]
    fn reject_incomplete_or_repeated_seed_material() {
        let mut seed = [42; SEED_BYTES];
        assert!(Secret::from_seed(Zeroizing::new(seed)).is_err());
        seed[..32].fill(0);
        assert!(Secret::from_seed(Zeroizing::new(seed)).is_err());
        seed[..32].fill(42);
        seed[32..].fill(0);
        assert!(Secret::from_seed(Zeroizing::new(seed)).is_err());
    }

    #[test]
    fn cold_restore_and_provider_change_reject_rollback_and_wrong_recipient() -> Result<()> {
        let author = generate()?;
        let trusted = public(&author);
        let custodian = generate()?;
        let owner = public(&custodian);
        let old_ctx = context();
        let seed = random()?;
        let old_secret = Secret::from_seed(seed.clone())?;
        let old_key = old_secret.recipient(&custodian, &old_ctx.network, 1)?;
        let msg = b"do not expose this to either service";
        let original = seal(&author, &old_key, &owner, &old_ctx, msg)?;
        let (data, pin) = original.export()?;
        let wire = std::str::from_utf8(&data).unwrap();
        for text in [&old_ctx.object, &owner, &trusted, &hex::encode(msg)] {
            assert!(!wire.contains(text));
        }
        let fork = seal(&author, &old_key, &owner, &old_ctx, msg)?;
        assert_ne!(original.encapsulation, fork.encapsulation);
        assert_ne!(original.nonce, fork.nonce);
        assert_ne!(original.ciphertext, fork.ciphertext);
        let cold = Secret::generate()?;
        let backup_key = cold.recipient(&custodian, &old_ctx.network, 2)?;
        let backup_ctx = Context {
            purpose: "storage.backup".into(),
            epoch: 2,
            version: 2,
            ..old_ctx.clone()
        };
        let to = |ctx| Destination {
            sender: &author,
            recipient: &backup_key,
            owner: &owner,
            context: ctx,
        };
        let stale = old_secret.recipient(&custodian, &old_ctx.network, 2)?;
        assert!(
            reencrypt(
                &old_secret,
                &trusted,
                &owner,
                &old_ctx,
                &original,
                Destination {
                    recipient: &stale,
                    ..to(&backup_ctx)
                }
            )
            .is_err()
        );
        let replica = Context {
            purpose: "storage.replica".into(),
            version: 2,
            ..old_ctx.clone()
        };
        let moved = reencrypt(
            &old_secret,
            &trusted,
            &owner,
            &old_ctx,
            &original,
            Destination {
                sender: &author,
                recipient: &old_key,
                owner: &owner,
                context: &replica,
            },
        )?;
        assert_ne!(moved.encapsulation, original.encapsulation);
        assert_eq!(
            &**open(&old_secret, &trusted, &owner, &replica, &moved)?,
            msg
        );
        assert!(
            reencrypt(
                &old_secret,
                &trusted,
                &owner,
                &old_ctx,
                &original,
                to(&old_ctx)
            )
            .is_err()
        );
        let backup = reencrypt(
            &old_secret,
            &trusted,
            &owner,
            &old_ctx,
            &original,
            to(&backup_ctx),
        )?;
        let (bytes, checkpoint) = backup.export()?;
        drop(original);
        drop(old_secret);
        drop(old_key);
        let rebuilt = Secret::from_seed(seed)?;
        assert!(
            restore(
                &rebuilt,
                &trusted,
                &owner,
                &old_ctx,
                &pin,
                &fork.export()?.0
            )
            .is_err()
        );
        assert_eq!(
            &**restore(&rebuilt, &trusted, &owner, &old_ctx, &pin, &data)?,
            msg
        );
        assert!(restore(&rebuilt, &trusted, &owner, &backup_ctx, &checkpoint, &bytes).is_err());
        assert!(restore(&cold, &trusted, &owner, &backup_ctx, &checkpoint, &data).is_err());
        assert_eq!(
            &**restore(&cold, &trusted, &owner, &backup_ctx, &checkpoint, &bytes)?,
            msg
        );
        Ok(())
    }

    #[test]
    fn protocol_messages_cannot_be_converted_to_or_from_storage() -> Result<()> {
        let secret = Secret::generate()?;
        let author = generate()?;
        let sender = public(&author);
        let custodian = generate()?;
        let owner = public(&custodian);
        let recipient = secret.recipient(&custodian, "test", 1)?;
        let record = context();
        let original = seal(&author, &recipient, &owner, &record, b"record")?;
        for purpose in ["agents.handoff", "treasury.dkg"] {
            let protocol = Context {
                purpose: purpose.into(),
                ..record.clone()
            };
            let message = seal(&author, &recipient, &owner, &protocol, b"message")?;
            assert_eq!(
                &**open(&secret, &sender, &owner, &protocol, &message)?,
                b"message"
            );
            assert!(open(&secret, &sender, &owner, &record, &message).is_err());
            for (current, envelope, destination) in [
                (&record, &original, &protocol),
                (&protocol, &message, &record),
                (&protocol, &message, &protocol),
            ] {
                let next = Context {
                    version: 2,
                    ..destination.clone()
                };
                let target = Destination {
                    sender: &author,
                    recipient: &recipient,
                    owner: &owner,
                    context: &next,
                };
                assert!(reencrypt(&secret, &sender, &owner, current, envelope, target).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn owner_must_authorize_a_valid_ml_kem_recipient() -> Result<()> {
        let owner = generate()?;
        let trusted = public(&owner);
        let sender = generate()?;
        let cert = Secret::generate()?.recipient(&owner, "test", 1)?;
        let ctx = context();
        let rejects = |r: &Recipient| seal(&sender, r, &trusted, &ctx, b"data").is_err();
        assert!(seal(&sender, &cert, &public(&sender), &ctx, b"data").is_err());
        for index in [0, PUBLIC_KEY_BYTES - 1] {
            let mut r = cert.clone();
            flip(&mut r.kem, index);
            assert!(rejects(&r));
        }
        for index in [0, SIGNATURE_BYTES - 1] {
            let mut r = cert.clone();
            flip(&mut r.signature, index);
            assert!(rejects(&r));
        }
        for raw in [
            vec![0; PUBLIC_KEY_BYTES],
            vec![0xff; PUBLIC_KEY_BYTES], // Encoded coefficients exceed q.
            vec![1; PUBLIC_KEY_BYTES - 1],
            vec![1; PUBLIC_KEY_BYTES + 1],
        ] {
            let scope = binding(&(PROFILE, "test", 1))?;
            let signature = owner.sign("storage.recipient", &scope, &raw).unwrap();
            let invalid = Recipient {
                kem: hex::encode(raw),
                signature: hex::encode(signature),
                ..cert.clone()
            };
            assert!(rejects(&invalid));
        }
        assert!(rejects(&Secret::generate()?.recipient(&owner, "test", 2)?));
        assert!(rejects(&Secret::generate()?.recipient(&owner, "other", 1)?));
        Ok(())
    }

    #[test]
    fn rejects_partial_signatures_changed_context_and_alternative_wraps() -> Result<()> {
        let key = Secret::generate()?;
        let sender = generate()?;
        let owner = generate()?;
        let recipient = key.recipient(&owner, "test", 1)?;
        let ctx = context();
        let env = seal(&sender, &recipient, &public(&owner), &ctx, b"payload")?;
        let sender = public(&sender);
        let owner = public(&owner);
        let rejects = |e: &Envelope, c: &Context| open(&key, &sender, &owner, c, e).is_err();
        key.check_recipient(&recipient, &owner, &ctx)?;
        assert!(
            Secret::generate()?
                .check_recipient(&recipient, &owner, &ctx)
                .is_err()
        );
        assert!(open(&key, &owner, &owner, &ctx, &env).is_err());
        assert!(open(&key, &sender, &sender, &ctx, &env).is_err());
        for (field, val) in [
            ("network", json!("other")),
            ("epoch", json!(2)),
            ("object", json!("other")),
            ("version", json!(2)),
            ("policy", json!("other")),
            ("purpose", json!("agents.handoff")),
            ("purpose", json!("treasury.dkg")),
        ] {
            let mut c = to_value(&ctx).unwrap();
            c[field] = val;
            let c = from_value(c).unwrap();
            assert!(rejects(&env, &c));
        }
        for n in [0, SIGNATURE_BYTES - 1] {
            let mut forged = env.clone();
            flip(&mut forged.signature, n);
            assert!(rejects(&forged, &ctx));
        }
        for n in [0, ENCAPSULATION_BYTES - 1] {
            let mut forged = env.clone();
            flip(&mut forged.encapsulation, n);
            assert!(rejects(&forged, &ctx));
        }
        let mut partial = env.clone();
        partial.signature.truncate(128);
        assert!(rejects(&partial, &ctx));
        let mut downgrade = env.clone();
        downgrade.profile = "unknown".into();
        assert!(rejects(&downgrade, &ctx));
        let mut extra = to_value(&env).unwrap();
        extra["alternateWrap"] = json!("anything");
        assert!(from_value::<Envelope>(extra).is_err());
        let mut malformed = env;
        malformed.nonce.clear();
        assert!(rejects(&malformed, &ctx));
        Ok(())
    }

    #[test]
    fn valid_outer_signature_cannot_replace_key_confirmation() -> Result<()> {
        let key = Secret::generate()?;
        let sender = generate()?;
        let owner = generate()?;
        let recipient = key.recipient(&owner, "test", 1)?;
        let ctx = context();
        let owner = public(&owner);
        let mut env = seal(&sender, &recipient, &owner, &ctx, b"payload")?;
        let ct = Ciphertext::try_from(hex::decode(&env.encapsulation).unwrap().as_slice()).unwrap();
        let aad = transcript(
            &public(&sender),
            &owner,
            key.0.encapsulation_key(),
            &ctx,
            &ct,
            &hex::decode(&env.nonce).unwrap(),
        )?;
        flip(&mut env.ciphertext, 0);
        env.signature = hex::encode(
            sender
                .sign(
                    "storage.envelope",
                    &aad,
                    &Sha384::digest(hex::decode(&env.ciphertext).unwrap()),
                )
                .unwrap(),
        );
        assert!(open(&key, &public(&sender), &owner, &ctx, &env).is_err());
        Ok(())
    }
}
