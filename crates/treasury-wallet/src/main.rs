//! Owner-only export of a vault's incoming view from its binary FVK.
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::ExitCode,
};
use zeroize::Zeroizing;
use zweb_treasury_wallet::{fingerprint, incoming, inspect, receiver};
fn require(valid: bool) -> Result<(), String> {
    if valid {
        Ok(())
    } else {
        Err("Invalid private file or directory".into())
    }
}
fn private(meta: &fs::Metadata) -> Result<(), String> {
    require(meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::geteuid() })
}
fn read(path: &str, limit: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "Cannot open private input")?;
    let m = f.metadata().map_err(|_| "Missing metadata")?;
    private(&m)?;
    require(m.is_file() && m.nlink() == 1 && m.len() <= limit)?;
    let mut data = Zeroizing::new(Vec::with_capacity((limit + 1) as usize));
    f.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| "Cannot read private input")?;
    require(data.len() as u64 == m.len())?;
    Ok(data)
}
fn export(fvk: &[u8; 96], dir: &Path) -> Result<String, String> {
    let m = fs::symlink_metadata(dir).map_err(|_| "Expected a private vault directory")?;
    private(&m)?;
    require(m.is_dir())?;
    let id = fingerprint(fvk)?;
    let raw = Zeroizing::new(incoming(fvk)?);
    let data = Zeroizing::new(hex::encode(&raw[..]));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(format!("{id}.ivk")))
        .map_err(|_| "Cannot create new IVK")?;
    file.write_all(data.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| "Incomplete IVK export")?;
    Ok(id)
}
fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [op, path, arg] = args.as_slice() else {
        return Err(
            "Expected export-ivk FVK DIR | receiver FVK INDEX_HEX | inspect FVK PCZT".into(),
        );
    };
    let data = read(path, 96)?;
    let fvk: &[u8; 96] = data
        .as_slice()
        .try_into()
        .map_err(|_| "Expected binary FVK")?;
    match op.as_str() {
        "export-ivk" => println!("{}", export(fvk, Path::new(arg))?),
        "receiver" => {
            let mut index = [0; 11];
            hex::decode_to_slice(arg, &mut index).map_err(|_| "Expected 22 hex characters")?;
            println!("{}", receiver(fvk, index)?)
        }
        "inspect" => {
            let plan = inspect(&read(arg, 2_000_000)?, fvk)?;
            let outputs=plan.outputs.iter().map(|o|json!({"address":o.address,"amount":o.amount.to_string(),"change":o.change})).collect::<Vec<_>>();
            println!(
                "{}",
                json!({"vaultFingerprint":fingerprint(fvk)?,"consensusBranchId":format!("{:08x}",plan.branch_id),"sighash":hex::encode(plan.sighash),"fee":plan.fee.to_string(),"outputs":outputs,"expiryHeight":plan.expiry,"spends":plan.actions.len()})
            )
        }
        _ => return Err("Unknown operation".into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::keys::{FullViewingKey, SpendingKey};
    use std::os::unix::fs::DirBuilderExt;
    #[test]
    fn export_is_private_and_create_only() {
        let root = std::env::temp_dir().join(format!(
            "zweb-vault-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([1; 32]).unwrap()).to_bytes();
        let id = export(&fvk, &root).unwrap();
        let path = root.join(format!("{id}.ivk"));
        let raw = read(path.to_str().unwrap(), 128).unwrap();
        assert_eq!(&raw[..], hex::encode(incoming(&fvk).unwrap()).as_bytes());
        assert!(export(&fvk, &root).is_err());
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
