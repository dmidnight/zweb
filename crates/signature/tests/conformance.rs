use zeroize::Zeroizing;
use zweb_signature::*;

fn fixture(a: u8) -> Authority {
    Authority::from_seed(Zeroizing::new([a; SEED_BYTES])).unwrap()
}
const PURPOSE: &str = "did.rotate";
const CTX: &[u8] = b"test-realm:epoch-2";
const BODY: &[u8] = b"example";

#[test]
fn strict_suite() {
    let signer = fixture(1);
    let public = signer.public();
    let signed = signer.sign(PURPOSE, CTX, BODY).unwrap();
    assert_eq!(public.len(), 1952);
    assert_eq!(signed.len(), 3309);
    assert_eq!(fixture(1).public(), public);
    verify(&public, PURPOSE, CTX, BODY, &signed).unwrap();
    for index in [0, 63, 64, SIGNATURE_BYTES - 1] {
        let mut altered = signed.clone();
        altered[index] ^= 1;
        assert!(verify(&public, PURPOSE, CTX, BODY, &altered).is_err());
    }
    for invalid in [
        &signed[..64],
        &signed[64..],
        &signed[..SIGNATURE_BYTES - 1],
        &[signed.as_slice(), b"x"].concat(),
    ] {
        assert!(verify(&public, PURPOSE, CTX, BODY, invalid).is_err());
    }
    assert!(verify(&public, "did.create", CTX, BODY, &signed).is_err());
    assert!(verify(&public, PURPOSE, b"different", BODY, &signed).is_err());
    assert!(verify(&public, PURPOSE, CTX, b"altered", &signed).is_err());
}
#[test]
fn reject_substitutions_and_foreign_encodings() {
    let a = fixture(1);
    let b = fixture(2);
    let sig = a.sign(PURPOSE, CTX, BODY).unwrap();
    assert!(verify(&b.public(), PURPOSE, CTX, BODY, &sig).is_err());
    let mut wrong_key = a.public();
    wrong_key[PUBLIC_BYTES - 1] ^= 1;
    assert!(verify(&wrong_key, PURPOSE, CTX, BODY, &sig).is_err());
    let prepended = [&[0xab; 64][..], &sig].concat();
    let mut extended_key = vec![0xab; 32];
    extended_key.extend(a.public());
    assert!(verify(&extended_key, PURPOSE, CTX, BODY, &sig).is_err());
    assert!(verify(&a.public(), PURPOSE, CTX, BODY, &prepended).is_err());
    assert!(verify(&extended_key, PURPOSE, CTX, BODY, &prepended).is_err());
    assert!(verify(&[0; PUBLIC_BYTES], PURPOSE, CTX, BODY, &sig).is_err());
}

#[test]
fn limits_and_framing() {
    let key = vec![7; PUBLIC_BYTES];
    let probe = |p: &str, c: &[u8], b: &[u8]| transcript(&key, p, c, b);
    assert!(probe(&"a".repeat(64), &[1; 4096], &vec![1; MAX_BODY]).is_ok());
    for purpose in ["", "Caps", "1x", "a\0b", "bad/name", &"a".repeat(65)] {
        assert!(probe(purpose, CTX, BODY).is_err());
    }
    assert!(probe(PURPOSE, &[], BODY).is_err());
    assert!(probe(PURPOSE, &[1; 4097], BODY).is_err());
    assert!(probe(PURPOSE, CTX, &[]).is_err());
    assert!(probe(PURPOSE, CTX, &vec![1; MAX_BODY + 1]).is_err());
    assert!(transcript(&key[1..], PURPOSE, CTX, BODY).is_err());
    assert_ne!(
        probe("a", b"bc", b"d").unwrap(),
        probe("ab", b"c", b"d").unwrap()
    );
    assert_eq!(
        &probe("a", b"b", b"c").unwrap()[DOMAIN.len() + PUBLIC_BYTES..],
        b"\0\0\0\x01a\0\0\0\x01b\0\0\0\x01c"
    );
    assert!(Authority::from_seed(Zeroizing::new([0; SEED_BYTES])).is_err());
}
