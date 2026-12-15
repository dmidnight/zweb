pub type Result<T> = std::result::Result<T, String>;
#[cfg(feature = "fixture")]
pub mod fixture;
#[cfg(feature = "fixture")]
pub fn example(fvk: &[u8; 96]) -> Vec<u8> {
    fixture::example(&orchard::keys::FullViewingKey::from_bytes(fvk).unwrap())
}
use ff::PrimeField;
use orchard::{
    keys::{FullViewingKey, Scope},
    note::Rho,
    note_encryption::{IronwoodDomain, IronwoodNoteEncryption},
    Note,
};
use pczt::{
    roles::{
        signer::Signer,
        verifier::{OrchardError, Verifier},
    },
    Pczt,
};
use sha2::{Digest, Sha256};
use zcash_address::unified::{Address, Encoding, Receiver, Revision, Uitem};
use zcash_note_encryption::Domain;
use zcash_protocol::consensus::{BranchId, NetworkType};
pub fn derive(group: [u8; 32], entropy: [u8; 32]) -> Result<[u8; 96]> {
    if group == [0; 32] || group[31] & 128 != 0 || entropy == [0; 32] {
        return Err("Invalid group or entropy".into());
    }
    let mut bytes = [0; 96];
    bytes[..32].copy_from_slice(&group);
    for i in 0..512u32 {
        for (j, chunk) in bytes[32..].chunks_mut(32).enumerate() {
            chunk.copy_from_slice(
                &Sha256::new()
                    .chain_update(b"zweb.ironwood.fvk.1")
                    .chain_update(group)
                    .chain_update(entropy)
                    .chain_update(i.to_le_bytes())
                    .chain_update([j as u8])
                    .finalize(),
            );
        }
        if FullViewingKey::from_bytes(&bytes).is_some() {
            return Ok(bytes);
        }
    }
    Err("Invalid group key or viewing key derivation".into())
}
fn key(fvk: &[u8; 96]) -> Result<FullViewingKey> {
    FullViewingKey::from_bytes(fvk).ok_or("Invalid FVK".into())
}
pub fn incoming(fvk: &[u8; 96]) -> Result<[u8; 64]> {
    Ok(key(fvk)?.to_ivk(Scope::External).to_bytes())
}
pub fn fingerprint(fvk: &[u8; 96]) -> Result<String> {
    Ok(hex::encode(Sha256::digest(incoming(fvk)?)))
}
fn address(raw: [u8; 43]) -> Result<String> {
    Ok(
        Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(raw))])
            .map_err(|_| "Invalid address")?
            .encode(&NetworkType::Main),
    )
}
pub fn receiver(fvk: &[u8; 96], index: [u8; 11]) -> Result<String> {
    address(
        key(fvk)?
            .address_at(index, Scope::External)
            .to_raw_address_bytes(),
    )
}
#[derive(Debug, Clone)]
pub struct Plan {
    pub sighash: [u8; 32],
    pub actions: Vec<Spend>,
    pub outputs: Vec<Output>,
    pub fee: u64,
    pub expiry: u32,
}
#[derive(Debug, Clone)]
pub struct Spend {
    pub index: usize,
    pub alpha: [u8; 32],
    pub rk: [u8; 32],
}
#[derive(Debug, Clone)]
pub struct Output {
    pub address: String,
    pub amount: u64,
    pub change: bool,
}
fn validated(p: &Pczt, fvk: &FullViewingKey) -> Result<Plan> {
    let g = p.global();
    if *g.coin_type() != 133
        || *g.consensus_branch_id() != u32::from(BranchId::Nu7)
        || *g.expiry_height() == 0
        || !p.transparent().inputs().is_empty()
        || !p.transparent().outputs().is_empty()
        || !p.sapling().spends().is_empty()
        || !p.sapling().outputs().is_empty()
        || !p.orchard().actions().is_empty()
        || !(1..=64).contains(&p.ironwood().actions().len())
    {
        return Err("Expected a bounded mainnet NU7 Ironwood-only PCZT".into());
    }
    let sighash = Signer::new(p.clone())
        .map_err(|_| "Invalid signing package")?
        .shielded_sighash();
    let mut plan = Plan {
        sighash,
        actions: vec![],
        outputs: vec![],
        fee: 0,
        expiry: *g.expiry_height(),
    };
    let mut total = 0u64;
    let mut sent = 0u64;
    let invalid = || OrchardError::Custom("Invalid action");
    Verifier::new(p.clone())
        .with_ironwood(|b| {
            b.verify_cross_address_restriction()?;
            for (index, a) in b.actions().iter().enumerate() {
                let s = a.spend();
                let o = a.output();
                a.verify_cv_net()?;
                o.verify_note_commitment(s)?;
                let input = s.value().ok_or_else(invalid)?.inner();
                if input > 0 {
                    s.verify_nullifier(Some(fvk))?;
                    s.verify_rk(Some(fvk))?;
                    if s.spend_auth_sig().is_some() {
                        return Err(invalid());
                    }
                    let alpha = s.alpha().ok_or_else(invalid)?.to_repr();
                    if alpha == [0; 32] {
                        return Err(invalid());
                    }
                    plan.actions.push(Spend {
                        index,
                        alpha,
                        rk: *p.ironwood().actions()[index].spend().rk(),
                    });
                } else {
                    s.rk()
                        .verify(&sighash, s.spend_auth_sig().as_ref().ok_or_else(invalid)?)
                        .map_err(|_| invalid())?;
                }
                total = total.checked_add(input).ok_or_else(invalid)?;
                let value = o.value().ok_or_else(invalid)?;
                let amount = value.inner();
                sent = sent.checked_add(amount).ok_or_else(invalid)?;
                if amount > 0 {
                    let recipient = o.recipient().ok_or_else(invalid)?;
                    let rho = Rho::from_bytes(&s.nullifier().to_bytes())
                        .into_option()
                        .ok_or_else(invalid)?;
                    let note = Note::from_parts(
                        recipient,
                        value,
                        rho,
                        o.rseed().ok_or_else(invalid)?,
                        *o.note_version(),
                    )
                    .into_option()
                    .ok_or_else(invalid)?;
                    let mut memo = [0; 512];
                    memo[0] = 0xf6;
                    let ne = IronwoodNoteEncryption::new(None, note, memo);
                    if IronwoodDomain::epk_bytes(ne.epk()).0 != o.encrypted_note().epk_bytes
                        || ne.encrypt_note_plaintext().0 != o.encrypted_note().enc_ciphertext.0
                    {
                        return Err(invalid());
                    }
                    plan.outputs.push(Output {
                        address: address(recipient.to_raw_address_bytes())
                            .map_err(|_| invalid())?,
                        amount,
                        change: fvk.scope_for_address(&recipient) == Some(Scope::Internal),
                    });
                }
            }
            Ok(())
        })
        .map_err(|e| format!("Invalid Ironwood transfer: {e:?}"))?;
    plan.fee = total.checked_sub(sent).ok_or("Outputs exceed inputs")?;
    if plan.actions.is_empty()
        || plan.outputs.is_empty()
        || *p.ironwood().value_sum() != (plan.fee, false)
        || total > 2_100_000_000_000_000
    {
        return Err("Inconsistent value balance".into());
    }
    Ok(plan)
}
fn parse(raw: &[u8]) -> Result<Pczt> {
    if raw.len() > 2_000_000 {
        return Err("PCZT too large".into());
    }
    pczt::parse(raw).map_err(|_| "Invalid PCZT".into())
}
pub fn inspect(pczt: &[u8], fvk: &[u8; 96]) -> Result<Plan> {
    validated(&parse(pczt)?, &key(fvk)?)
}
pub fn apply(pczt: &[u8], fvk: &[u8; 96], signatures: &[(usize, [u8; 64])]) -> Result<Vec<u8>> {
    let p = parse(pczt)?;
    let plan = validated(&p, &key(fvk)?)?;
    if signatures.len() != plan.actions.len() {
        return Err("Incorrect signature count".into());
    }
    let mut signer = Signer::new(p).map_err(|_| "Invalid PCZT")?;
    for a in &plan.actions {
        let (_, sig) = signatures
            .iter()
            .find(|(i, _)| *i == a.index)
            .ok_or("Missing signature")?;
        signer
            .apply_ironwood_signature(a.index, (*sig).into())
            .map_err(|_| "Invalid spend signature")?;
    }
    let signed = signer.finish();
    if Signer::new(signed.clone())
        .map_err(|_| "Invalid result")?
        .shielded_sighash()
        != plan.sighash
    {
        return Err("Signing digest changed".into());
    }
    signed
        .serialize()
        .map_err(|_| "Serialization failed".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    use orchard::keys::SpendingKey;
    #[test]
    fn viewing_key() {
        let sk = SpendingKey::from_bytes([1; 32]).unwrap();
        let group = FullViewingKey::from(&sk).to_bytes()[..32]
            .try_into()
            .unwrap();
        let f = derive(group, [3; 32]).unwrap();
        assert_eq!(f[..32], group);
        let id = fingerprint(&f).unwrap();
        assert_eq!(id.len(), 64);
        assert_eq!(derive(group, [3; 32]).unwrap(), f);
        assert_ne!(fingerprint(&derive(group, [4; 32]).unwrap()).unwrap(), id);
        assert_ne!(
            receiver(&f, [0; 11]).unwrap(),
            receiver(&f, [1; 11]).unwrap()
        );
        assert!(derive([0; 32], [1; 32]).is_err());
        assert!(derive(group, [0; 32]).is_err());
        assert!(inspect(&[], &f).is_err());
    }
    #[cfg(feature = "fixture")]
    #[test]
    fn authenticated_transfer() {
        use orchard::keys::SpendAuthorizingKey;
        let sk = SpendingKey::from_bytes([1; 32]).unwrap();
        let f = FullViewingKey::from(&sk).to_bytes();
        let raw = example(&f);
        let plan = inspect(&raw, &f).unwrap();
        assert_eq!(plan.fee, 10000);
        assert_eq!(plan.actions.len(), 1);
        assert!(plan.outputs.iter().any(|o| o.change && o.amount == 90000));
        assert!(plan.outputs.iter().any(|o| !o.change && o.amount == 900000));
        assert!(inspect(&raw, &derive(f[..32].try_into().unwrap(), [4; 32]).unwrap()).is_err());
        let index = plan.actions[0].index;
        assert!(apply(&raw, &f, &[(index, [0; 64])]).is_err());
        let mut signer = Signer::new(parse(&raw).unwrap()).unwrap();
        signer
            .sign_ironwood(rand::rng(), index, &SpendAuthorizingKey::from(&sk))
            .unwrap();
        let sig = signer.finish().ironwood().actions()[index]
            .spend()
            .spend_auth_sig()
            .unwrap();
        let updated = apply(&raw, &f, &[(index, sig)]).unwrap();
        assert!(inspect(&updated, &f).is_err());
        assert_eq!(
            parse(&updated).unwrap().ironwood().actions()[index]
                .spend()
                .spend_auth_sig(),
            &Some(sig)
        );
    }
}
