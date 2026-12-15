//! Offline conformance only. Public test seeds must never be used for real keys.
use sha2::{Digest, Sha256};
use x_wing::{
    Ciphertext, DecapsulationKeyRejectNonContrib as StrictKey, Decapsulator, Encapsulate,
    EncapsulationKey, KeyExport, TryDecapsulate,
};

struct Vector {
    seed: &'static str,
    eseed: &'static str,
    pk_hash: &'static str,
    ct_hash: &'static str,
    secret: &'static str,
}

// draft-connolly-cfrg-xwing-kem-06 Appendix C, in order. SHA-256 here only
// compresses expected test data. It plays no role in the key establishment.
const VECTORS:[Vector;3]=[
Vector {
seed:"7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
eseed:"3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
pk_hash:"2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb",
ct_hash:"17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33",
secret:"d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
},
Vector {
seed:"badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
eseed:"17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
pk_hash:"c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
ct_hash:"1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154",
secret:"f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
},
Vector {
seed:"ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
eseed:"22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
pk_hash:"6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
ct_hash:"d3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6",
secret:"953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
},
];

fn array<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

#[test]
fn appendix_c() {
    for v in VECTORS {
        let sk = StrictKey::from(array::<32>(v.seed));
        let pk = sk.encapsulation_key().to_bytes();
        assert_eq!(pk.len(), 1216);
        assert_eq!(hex::encode(Sha256::digest(&pk)), v.pk_hash);
        let recipient = EncapsulationKey::try_from(pk.as_slice()).unwrap();
        let (ct, secret) = recipient.encapsulate_deterministic(&array::<64>(v.eseed).into());
        assert_eq!(ct.len(), 1120);
        assert_eq!(hex::encode(Sha256::digest(&ct)), v.ct_hash);
        assert_eq!(secret, array::<32>(v.secret));
        assert_eq!(sk.try_decapsulate(&ct).unwrap(), secret);
    }
}

#[test]
fn fresh_encapsulations_and_wrong_recipient() {
    let sk = StrictKey::from(array::<32>(VECTORS[0].seed));
    let other = StrictKey::from(array::<32>(VECTORS[1].seed));
    let pk = sk.encapsulation_key();
    let (ct, k) = pk.encapsulate();
    let (ct2, k2) = pk.encapsulate();
    assert!(k != k2 && ct != ct2);
    assert!(sk.try_decapsulate(&ct).unwrap() == k);
    assert!(sk.try_decapsulate(&ct2).unwrap() == k2);
    assert!(other.try_decapsulate(&ct).unwrap() != k);
}

#[test]
fn both_components_affect_the_result() {
    let v = &VECTORS[0];
    let sk = StrictKey::from(array::<32>(v.seed));
    let (ct, k) = sk
        .encapsulation_key()
        .encapsulate_deterministic(&array::<64>(v.eseed).into());
    // Implicit rejection can produce an unrelated key instead of an error.
    for i in [0, 1087, 1088, 1119] {
        let mut altered = ct.clone();
        altered[i] ^= 1;
        assert!(sk.try_decapsulate(&altered).is_ok_and(|key| key != k));
    }
    let mut zero = ct;
    zero[1088..].fill(0);
    assert!(sk.try_decapsulate(&zero).is_err());
}

#[test]
fn rejects_wrong_lengths_and_noncanonical_ml_kem_key() {
    for len in [0, 1184, 1215, 1217] {
        assert!(EncapsulationKey::try_from(vec![0; len].as_slice()).is_err());
    }
    for len in [0, 1088, 1119, 1121] {
        assert!(Ciphertext::try_from(vec![0; len].as_slice()).is_err());
    }
    assert!(EncapsulationKey::try_from([0xff; 1216].as_slice()).is_err());
}
