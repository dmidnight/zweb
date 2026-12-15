//! The web service never receives viewing keys or decrypted notes.
//! The Orchard receiver in a ZIP 316 unified address receives Ironwood notes.
use crate::common::*;
use pasta_curves::{
    group::{Group, GroupEncoding},
    pallas,
};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};
use zcash_address::unified::{Address, Container, Encoding, Receiver, Revision};
use zcash_protocol::consensus::NetworkType;

pub fn valid_address(address: &str) -> bool {
    if address.len() != 106 || !address.starts_with("u1") {
        return false;
    }
    let Ok((NetworkType::Main, Revision::R0, ua)) = Address::decode(address) else {
        return false;
    };
    // ZIP 316 decodes the receiver container without validating the Orchard
    // transmission key. After its 11-byte diversifier require a canonical
    // nonidentity Pallas point, matching the wallet and Orchard's key decoder.
    let items = ua.items();
    let [Receiver::Orchard(raw)] = items.as_slice() else {
        return false;
    };
    let mut compressed = [0_u8; 32];
    compressed.copy_from_slice(&raw[11..]);
    Option::<pallas::Point>::from(pallas::Point::from_bytes(&compressed))
        .is_some_and(|p| !bool::from(p.is_identity()) && p.to_bytes() == compressed)
        && ua.encode(&NetworkType::Main) == address
}

fn exchange(mut socket: UnixStream, input: &V) -> std::io::Result<V> {
    let timeout = Some(Duration::from_secs(16));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;
    let data = serde_json::to_vec(input)?;
    if data.len() > 4_001_024 {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    socket.write_all(&(data.len() as u32).to_be_bytes())?;
    socket.write_all(&data)?;
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix)?;
    let size = u32::from_be_bytes(prefix) as usize;
    if !(1..=1024).contains(&size) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; size];
    socket.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn query(input: &V) -> Result<V> {
    let unavailable = || err(503, "Shielded receiver unavailable");
    let path = std::env::var_os("WEB5_ORCHARD_SOCKET").ok_or_else(unavailable)?;
    if !Path::new(&path).is_absolute() {
        return Err(unavailable());
    }
    UnixStream::connect(path)
        .and_then(|socket| exchange(socket, input))
        .map_err(|_| unavailable())
}

pub fn valid_vault(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn scoped(mut input: V, vault: Option<&str>) -> Result<V> {
    if let Some(pin) = vault {
        require(valid_vault(pin), "Invalid receiver fingerprint.")?;
        input["vault"] = json!(pin);
    }
    let result = query(&input)?;
    // A misconfigured receiver must never silently use its default.
    check(
        result.get("vault") == input.get("vault"),
        503,
        "Shielded receiver binding mismatch.",
    )?;
    Ok(result)
}

pub fn address(index: &str) -> Result<String> {
    scoped_address(index, None)
}
pub fn scoped_address(index: &str, vault: Option<&str>) -> Result<String> {
    let result = scoped(json!({"op":"address","index":index}), vault)?;
    let address = text(&result["address"]);
    check(valid_address(address), 503, "Invalid shielded receiver")?;
    Ok(address.to_owned())
}

pub fn verify_note(note: &V) -> Result<bool> {
    let result = scoped(
        json!({"op":"verify","index":note["index"],"transaction":note["transaction"],"txid":note["txid"],"amount":note["amount"]}),
        note.get("vault").map(text),
    )?;
    Ok(result["verified"] == true
        && result["address"] == note["payTo"]
        && valid_address(text(&note["payTo"])))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn valid_checksum_cannot_rescue_a_malformed_transmission_key() {
        use zcash_address::unified::Uitem;
        let address = |key: [u8; 32]| {
            let mut bytes = [0; 43];
            bytes[11..].copy_from_slice(&key);
            Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(bytes))])
                .unwrap()
                .encode(&NetworkType::Main)
        };
        assert!(valid_address(&address(
            pallas::Point::generator().to_bytes()
        )));
        for key in [[0; 32], [0xbb; 32], [0xff; 32]] {
            let value = address(key);
            assert!(Address::decode(&value).is_ok());
            assert!(!valid_address(&value));
        }
    }
    #[test]
    fn accepts_only_orchard_only_mainnet() {
        let address="u1p09xfn8mkr59jkwv0newkt84fhl65yfun53sa0jwdjq25f9dfl3r08fxtpf8np0cvsmnukzknmt398yr7lm77lk2sq3lfg8wp5852c2x";
        assert!(valid_address(address));
        assert!(!valid_address(&address.replace("mt3", "mt2")));
        assert!(!valid_address("t1HxutHFt2Sejz7fs92wFVAbsFM7NDjsBG6"));
    }
}
