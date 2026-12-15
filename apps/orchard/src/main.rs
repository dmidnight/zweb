//! Shielded Ironwood receipt verifier. The operator supplies a dedicated external Orchard
//! IVK. Return no key material, decrypted memo or unrequested payment details.
use orchard::keys::IncomingViewingKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use zcash_address::unified::{Address, Encoding, Receiver, Revision, Uitem};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BranchId, NetworkType};
use zeroize::Zeroizing;

fn address(key: &IncomingViewingKey, index: [u8; 11]) -> Option<String> {
    let receiver = Receiver::Orchard(key.address_at(index).to_raw_address_bytes());
    Some(
        Address::try_from_items(Revision::R0, vec![Uitem::Data(receiver)])
            .ok()?
            .encode(&NetworkType::Main),
    )
}

#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Address {
        #[serde(default, deserialize_with = "explicit_vault")]
        vault: Option<String>,
        index: String,
    },
    Verify {
        #[serde(default, deserialize_with = "explicit_vault")]
        vault: Option<String>,
        index: String,
        transaction: String,
        txid: String,
        amount: String,
    },
}

// Omission selects the legacy operator. JSON null must never downgrade.
fn explicit_vault<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    <String as serde::Deserialize>::deserialize(d).map(Some)
}
fn read_key(path: &Path, private: bool) -> Option<IncomingViewingKey> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || (private && (meta.mode() & 0o077 != 0 || meta.nlink() != 1)) {
        return None;
    }
    let mut encoded = Zeroizing::new(String::with_capacity(131));
    file.take(131).read_to_string(&mut encoded).ok()?;
    let mut key = Zeroizing::new([0u8; 64]);
    let encoded = encoded.strip_suffix('\n').unwrap_or(&encoded);
    hex::decode_to_slice(encoded.strip_suffix('\r').unwrap_or(encoded), &mut key[..]).ok()?;
    IncomingViewingKey::from_bytes(&key).into()
}

fn fingerprint(key: &IncomingViewingKey) -> String {
    let bytes = Zeroizing::new(key.to_bytes());
    hex::encode(Sha256::digest(&bytes[..]))
}
// Different diversifier keys paired with one scalar can still recognize
// payments to one another. Enforce separate incoming authorities.
fn authority(key: &IncomingViewingKey) -> [u8; 32] {
    let bytes = Zeroizing::new(key.to_bytes());
    Sha256::digest(&bytes[32..]).into()
}
struct Keys {
    operator: IncomingViewingKey,
    vaults: HashMap<String, IncomingViewingKey>,
}
impl Keys {
    fn load() -> Option<Self> {
        let operator = read_key(
            Path::new(&std::env::var_os("WEB5_ORCHARD_IVK_FILE")?),
            false,
        )?;
        let mut vaults = HashMap::new();
        if let Some(dir) = std::env::var_os("ZWEB_VAULT_KEYS_DIR") {
            let path = Path::new(&dir);
            let meta = path.symlink_metadata().ok()?;
            if !path.is_absolute() || !meta.is_dir() || meta.mode() & 0o077 != 0 {
                return None;
            }
            let mut seen = HashSet::from([authority(&operator)]);
            for entry in path.read_dir().ok()? {
                let entry = entry.ok()?;
                if vaults.len() >= 4096 || !entry.file_type().ok()?.is_file() {
                    return None;
                }
                let key = read_key(&entry.path(), true)?;
                let id = fingerprint(&key);
                if entry.file_name().to_str()? != format!("{id}.ivk")
                    || !seen.insert(authority(&key))
                {
                    return None;
                }
                vaults.insert(id, key);
            }
        }
        Some(Self { operator, vaults })
    }
    fn route(&self, request: Request) -> Option<Value> {
        let id = match &request {
            Request::Address { vault, .. } | Request::Verify { vault, .. } => vault,
        };
        if let Some(id) = id {
            let (public_id, key) = self.vaults.get_key_value(id)?;
            let mut answer = process(key, request)?;
            answer["vault"] = json!(public_id);
            Some(answer)
        } else {
            process(&self.operator, request)
        }
    }
}
fn process(key: &IncomingViewingKey, request: Request) -> Option<Value> {
    let index = match &request {
        Request::Address { index, .. } | Request::Verify { index, .. } => index,
    };
    let mut j = [0; 11];
    hex::decode_to_slice(index, &mut j).ok()?;
    if hex::encode(j) != *index {
        return None;
    }
    let address = address(key, j)?;
    if let Request::Verify {
        transaction,
        txid,
        amount,
        ..
    } = request
    {
        let zats = amount.parse::<u64>().ok()?;
        if !(1..=2_100_000_000_000_000).contains(&zats) || zats.to_string() != amount {
            return None;
        }
        let bytes = hex::decode(transaction).ok()?;
        let mut reader = bytes.as_slice();
        // V5 and later transactions encode their own branch. Consensus and depth
        // come from the local node, this process verifies the payment contents.
        let tx = Transaction::read(&mut reader, BranchId::Nu7).ok()?;
        if !reader.is_empty()
            || tx.txid().to_string() != txid
            || tx.transparent_bundle().is_some()
            || tx.coinbase_bundle().is_some()
            || tx.sprout_bundle().is_some()
            || !tx.uninterpreted_bundles().is_empty()
        {
            return None;
        }
        let ironwood = tx.ironwood_bundle()?;
        if !ironwood.flags().outputs_enabled() {
            return None;
        }
        let recipient = key.address_at(j);
        let notes = ironwood.decrypt_outputs_with_keys(std::slice::from_ref(key));
        let mut matches = notes.iter().filter(|(_, _, _, to, _)| *to == recipient);
        if matches.next()?.2.value().inner() != zats || matches.next().is_some() {
            return None;
        }
        Some(json!({"address":address,"verified":true}))
    } else {
        Some(json!({"address":address}))
    }
}

fn run() -> Option<Value> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(4_001_025)
        .read_to_end(&mut input)
        .ok()?;
    if input.len() > 4_001_024 {
        return None;
    }
    Keys::load()?.route(serde_json::from_slice(&input).ok()?)
}

mod ipc;

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() == 2 && args[0] == "fingerprint" {
        let Some(key) = read_key(Path::new(&args[1]), true) else {
            std::process::exit(1)
        };
        println!("{}", fingerprint(&key));
        return;
    }
    if args.len() == 1 && args[0] == "serve" {
        if ipc::serve().is_err() {
            std::process::exit(1)
        }
        return;
    }
    if args.len() == 1 && args[0] == "check" {
        let result = ipc::query(&json!({"op":"address","index":"00".repeat(11)}));
        if !result.is_ok_and(|v| {
            v["address"]
                .as_str()
                .is_some_and(|a| a.len() == 106 && a.starts_with("u1"))
        }) {
            std::process::exit(1)
        }
        return;
    }
    if args.len() == 1 && args[0] == "query" {
        let request: Value = serde_json::from_reader(std::io::stdin().take(4_001_025)).unwrap();
        println!("{}", ipc::query(&request).unwrap());
        return;
    }
    if !args.is_empty() {
        std::process::exit(1)
    }
    if let Some(response) = run() {
        println!("{response}")
    } else {
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::{
        note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho},
        note_encryption::{IronwoodDomain, IronwoodNoteEncryption},
        value::NoteValue,
        Note,
    };
    use zcash_note_encryption::Domain;
    fn fixture() -> IncomingViewingKey {
        let mut bytes = [0; 64];
        bytes[32] = 1;
        IncomingViewingKey::from_bytes(&bytes).unwrap()
    }
    // Transaction-format test fixture. Note plaintext, commitment, ephemeral
    // key and encryption are real. Proof and signatures are inert placeholders.
    fn encrypted(key: &IncomingViewingKey, count: u8) -> Vec<u8> {
        let mut data = hex::decode("0600008098b684d8d90a197700000000000000000000000000").unwrap();
        data.push(count);
        for i in 1..=count {
            let nf = [i; 32];
            let rho = Rho::from_bytes(&nf).unwrap();
            let rseed = RandomSeed::from_bytes([9; 32], &rho).unwrap();
            let note = Note::from_parts(
                key.address_at(0u32),
                NoteValue::from_raw(12345),
                rho,
                rseed,
                NoteVersion::V3,
            )
            .unwrap();
            let cmx = ExtractedNoteCommitment::from(note.commitment());
            let enc = IronwoodNoteEncryption::new(None, note, [7; 512]);
            let pk = IronwoodDomain::epk_bytes(enc.epk()).0;
            data.extend(pk);
            data.extend(nf);
            data.extend(pk);
            data.extend(cmx.to_bytes());
            data.extend(pk);
            data.extend(enc.encrypt_note_plaintext().as_ref());
            data.extend([0; 80]);
        }
        data.push(7);
        data.extend([0; 40]);
        let len = orchard::Proof::expected_proof_size(count as usize);
        data.push(253);
        data.extend((len as u16).to_le_bytes());
        data.resize(data.len() + len + 64 * (count as usize + 1), 0);
        data
    }
    fn proof(data: &[u8], amount: &str, index: &str) -> Request {
        let tx = Transaction::read(data, BranchId::Nu7).unwrap();
        Request::Verify {
            vault: None,
            index: index.to_owned(),
            transaction: hex::encode(data),
            txid: tx.txid().to_string(),
            amount: amount.into(),
        }
    }
    #[test]
    fn exact_ironwood_output() {
        let key = fixture();
        let mut data = encrypted(&key, 1);
        let index = "00".repeat(11);
        let good = process(&key, proof(&data, "12345", &index)).unwrap();
        assert_eq!(
            good,
            json!({"verified":true,"address":"u1p09xfn8mkr59jkwv0newkt84fhl65yfun53sa0jwdjq25f9dfl3r08fxtpf8np0cvsmnukzknmt398yr7lm77lk2sq3lfg8wp5852c2x"})
        );
        let vector = json!({
            "address": good["address"],
            "index": index,
            "amount": "12345",
            "transaction": hex::encode(&data),
            "txid": Transaction::read(data.as_slice(),BranchId::Nu7).unwrap().txid().to_string()
        });
        let committed: Value = serde_json::from_str(include_str!("../tests/note.json")).unwrap();
        assert_eq!(vector, committed);
        assert!(process(&key, proof(&data, "12344", &index)).is_none());
        assert!(process(&key, proof(&data, "12345", &"01".repeat(11))).is_none());
        assert!(process(&key, proof(&encrypted(&key, 2), "12345", &index)).is_none());
        data[195] ^= 1;
        assert!(process(&key, proof(&data, "12345", &index)).is_none());
    }
    #[test]
    fn nu8_ironwood_uses_the_encoded_branch_for_txid() {
        let key = fixture();
        let index = "00".repeat(11);
        let mut data = encrypted(&key, 1);
        let original = Transaction::read(data.as_slice(), BranchId::Nu7).unwrap();
        // V6 stores its branch immediately after the version and group ID.
        data[8..12].copy_from_slice(&u32::from(BranchId::Nu8).to_le_bytes());
        let upgraded = Transaction::read(data.as_slice(), BranchId::Nu8).unwrap();
        assert_ne!(original.txid(), upgraded.txid());
        let mut request = proof(&data, "12345", &index);
        if let Request::Verify { txid, .. } = &mut request {
            assert_eq!(*txid, upgraded.txid().to_string());
            *txid = original.txid().to_string();
        }
        assert!(process(&key, request).is_none());
        assert!(process(&key, proof(&data, "12345", &index)).is_some());
    }
    #[test]
    fn rejects_transparent_activity_and_invalid_bindings() {
        let key = fixture();
        let index = "00".repeat(11);
        let mut data = encrypted(&key, 1);
        let mut wrong = proof(&data, "12345", &index);
        if let Request::Verify { txid, .. } = &mut wrong {
            *txid = "ff".repeat(32)
        }
        assert!(process(&key, wrong).is_none());
        let mut extra = proof(&data, "12345", &index);
        if let Request::Verify { transaction, .. } = &mut extra {
            transaction.push_str("00")
        }
        assert!(process(&key, extra).is_none());
        // V5 header, CompactSize transparent input count, output count and output.
        data.splice(21..22, [1, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(process(&key, proof(&data, "12345", &index)).is_none());
        let mut input = encrypted(&key, 1);
        let mut vin = vec![1];
        vin.extend([1; 36]);
        vin.push(0);
        vin.extend([0; 4]);
        input.splice(20..21, vin);
        assert!(process(&key, proof(&input, "12345", &index)).is_none());
    }
    #[test]
    fn strict_requests() {
        assert!(serde_json::from_str::<Request>(
            r#"{"op":"address","index":"0000000000000000000000","key":"x"}"#
        )
        .is_err());
        let key = fixture();
        assert!(process(
            &key,
            Request::Address {
                vault: None,
                index: "00".repeat(10)
            }
        )
        .is_none());
        assert!(process(
            &key,
            Request::Address {
                vault: None,
                index: "AA".repeat(11)
            }
        )
        .is_none());
        let first = process(
            &key,
            Request::Address {
                vault: None,
                index: "00".repeat(11),
            },
        )
        .unwrap();
        let second = process(
            &key,
            Request::Address {
                vault: None,
                index: "01".repeat(11),
            },
        )
        .unwrap();
        assert_ne!(first, second);
    }
}
