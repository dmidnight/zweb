//! Offline interoperability tests only. The tree has a single synthetic leaf,
//! so the PCZT has no spendable input on the public network.
use incrementalmerkletree::Hashable;
use orchard::{
    keys::{FullViewingKey, Scope, SpendingKey},
    note::{RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
    Note, NoteVersion,
};
use pczt::roles::{creator::Creator, io_finalizer::IoFinalizer};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
};
use zcash_protocol::{consensus::MainNetwork, memo::MemoBytes, value::Zatoshis};

pub fn from_bytes(fvk: &[u8; 96]) -> Vec<u8> {
    example(&FullViewingKey::from_bytes(fvk).expect("valid test FVK"))
}

pub fn example(fvk: &FullViewingKey) -> Vec<u8> {
    build(fvk, 3_685_000)
}

pub fn at_height(fvk: &[u8; 96], height: u32) -> Vec<u8> {
    build(
        &FullViewingKey::from_bytes(fvk).expect("valid test FVK"),
        height,
    )
}

fn build(fvk: &FullViewingKey, height: u32) -> Vec<u8> {
    let rho = Rho::from_bytes(&[3; 32]).unwrap();
    let note = Note::from_parts(
        fvk.address_at(0u32, Scope::External),
        NoteValue::from_raw(1_000_000),
        rho,
        RandomSeed::from_bytes([4; 32], &rho).unwrap(),
        NoteVersion::V3,
    )
    .unwrap();
    let path = MerklePath::from_parts(
        0,
        std::array::from_fn(|level| MerkleHashOrchard::empty_root((level as u8).into())),
    );
    let mut builder = Builder::new(
        MainNetwork,
        height.into(),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(path.root(note.commitment().into())),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .add_ironwood_spend::<zip317::FeeRule>(fvk.clone(), note, path)
        .unwrap();
    let payee = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
    for (recipient, amount, scope) in [
        (&payee, 900_000, Scope::External),
        (
            fvk,
            100_000 - u64::from(zip317::minimum_fee(&MainNetwork, height.into())),
            Scope::Internal,
        ),
    ] {
        builder
            .add_ironwood_output::<zip317::FeeRule>(
                Some(fvk.to_ovk(scope)),
                recipient.address_at(0u32, scope),
                Zatoshis::const_from_u64(amount),
                MemoBytes::empty(),
            )
            .unwrap();
    }
    let built = builder
        .build_for_pczt(rand::rng(), &zip317::FeeRule::standard())
        .unwrap();
    let initial = Creator::build_from_parts(built.pczt_parts).unwrap();
    IoFinalizer::new(initial)
        .finalize_io(rand::rng())
        .unwrap()
        .serialize()
        .unwrap()
}

#[test]
fn finalized_ironwood_transfer() {
    use orchard::keys::SpendAuthorizingKey;
    use pczt::{roles::signer::Signer, Pczt};

    let key = SpendingKey::from_bytes([1; 32]).unwrap();
    let wire = from_bytes(&FullViewingKey::from(&key).to_bytes());
    let tx = Pczt::parse(&wire).unwrap();
    assert_eq!(tx.ironwood().actions().len(), 2);
    let unsigned: Vec<_> = tx
        .ironwood()
        .actions()
        .iter()
        .enumerate()
        .filter(|(_, a)| a.spend().spend_auth_sig().is_none())
        .map(|(i, _)| i)
        .collect();
    assert_eq!(unsigned.len(), 1);
    let mut signer = Signer::new(tx).unwrap();
    signer
        .sign_ironwood(rand::rng(), unsigned[0], &SpendAuthorizingKey::from(&key))
        .unwrap();
    let signed = signer.finish();
    assert!(signed
        .ironwood()
        .actions()
        .iter()
        .all(|a| a.spend().spend_auth_sig().is_some()));
}
