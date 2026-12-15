// Import only a ZIP 316 mainnet Unified Incoming Viewing Key.
use orchard::keys::IncomingViewingKey;
use std::{
    env,
    fs::{OpenOptions, Permissions},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::ExitCode,
};
use zcash_address::unified::{Container, Encoding, Ivk, Uivk};
use zcash_protocol::consensus::NetworkType;
use zeroize::Zeroizing;

fn extract(text: &str) -> Option<Zeroizing<String>> {
    let (network, _, key) = Uivk::decode(text.trim_end_matches(['\r', '\n'])).ok()?;
    if network != NetworkType::Main {
        return None;
    }
    for item in key.items() {
        if let Ivk::Orchard(raw) = item {
            let bytes = Zeroizing::new(raw);
            if bool::from(IncomingViewingKey::from_bytes(&bytes).is_some()) {
                return Some(Zeroizing::new(hex::encode(&bytes[..])));
            }
        }
    }
    None
}

fn import(reader: impl Read, path: &Path) -> io::Result<()> {
    let mut text = Zeroizing::new(String::new());
    reader.take(65537).read_to_string(&mut text)?;
    if text.len() > 65536 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let hex = extract(&text).ok_or(io::ErrorKind::InvalidData)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(hex.as_bytes())?;
    file.sync_all()
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let stdin = io::stdin();
    if let (Some(path), None, false) = (args.next(), args.next(), stdin.is_terminal()) {
        if import(stdin.lock(), Path::new(&path)).is_ok() {
            return ExitCode::SUCCESS;
        }
        eprintln!("Import failed. Check the mainnet incoming viewing key and ensure the output path is new and writable.");
    } else {
        eprintln!("Usage: import-ivk NEW_PRIVATE_FILE < MAINNET_UIVK_FILE");
    }
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use zcash_address::unified::{Fvk, Revision, Ufvk, Uitem};

    fn fixture(item: Ivk, net: NetworkType) -> String {
        Uivk::try_from_items(Revision::R0, vec![Uitem::Data(item)])
            .unwrap()
            .encode(&net)
    }

    #[test]
    fn rejects_wrong_network_pool_class_and_invalid_scalar() {
        let mut raw = [0; 64];
        raw[32] = 1;
        let full =
            Ufvk::try_from_items(Revision::R0, vec![Uitem::Data(Fvk::Orchard([0; 96]))]).unwrap();
        for bad in [
            full.encode(&NetworkType::Main),
            fixture(Ivk::Sapling(raw), NetworkType::Main),
            fixture(Ivk::Orchard(raw), NetworkType::Test),
            fixture(Ivk::Orchard([0; 64]), NetworkType::Main),
            hex::encode(raw),
            fixture(Ivk::Orchard(raw), NetworkType::Main) + "x",
        ] {
            assert!(extract(&bad).is_none());
        }
    }

    #[test]
    fn imports_once_with_private_permissions() {
        let mut raw = [0; 64];
        raw[32] = 1;
        let text = fixture(Ivk::Orchard(raw), NetworkType::Main) + "\n";
        let path = env::temp_dir().join(format!("web5-ivk-test-{}", std::process::id()));
        import(text.as_bytes(), &path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), hex::encode(raw));
        assert_eq!(
            import(text.as_bytes(), &path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        fs::remove_file(path).unwrap();
    }
}
