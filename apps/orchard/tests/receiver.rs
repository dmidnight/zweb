//! Exercise the actual process boundary with the deterministic Ironwood fixture.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    process::{Child, Command},
    thread::sleep,
    time::Duration,
};
struct Server(Child, std::path::PathBuf);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = fs::remove_dir_all(&self.1);
    }
}
#[test]
fn isolated_ironwood_receiver() {
    exercise(false);
    exercise(true);
}
fn exercise(scoped: bool) {
    let dir = std::env::temp_dir().join(format!("w5i-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.join("sock");
    let key = dir.join("ivk");
    let mut dummy = [0; 64];
    dummy[32] = 1;
    let vault = hex::encode(Sha256::digest(dummy));
    let keys = dir.join("keys");
    fs::create_dir(&keys).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
    let add = |bytes: [u8; 64]| {
        let id = hex::encode(Sha256::digest(bytes));
        let path = keys.join(format!("{id}.ivk"));
        fs::write(&path, hex::encode(bytes)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_web5-orchard"))
            .arg("fingerprint")
            .arg(&path)
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(String::from_utf8(result.stdout).unwrap(), format!("{id}\n"));
        id
    };
    if scoped {
        assert_eq!(add(dummy), vault);
        dummy[32] = 2;
    }
    fs::write(&key, hex::encode(dummy)).unwrap();
    dummy[32] = 3;
    let other = add(dummy);
    let child = Command::new(env!("CARGO_BIN_EXE_web5-orchard"))
        .arg("serve")
        .env_clear()
        .env("WEB5_ORCHARD_IVK_FILE", &key)
        .env("WEB5_ORCHARD_SOCKET", &socket)
        .env("ZWEB_VAULT_KEYS_DIR", &keys)
        .spawn()
        .unwrap();
    let _guard = Server(child, dir);
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        sleep(Duration::from_millis(10));
    }
    assert_eq!(
        fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let send = |request: &Value| -> Value {
        let mut stream = UnixStream::connect(&socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let data = serde_json::to_vec(request).unwrap();
        stream
            .write_all(&(data.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&data).unwrap();
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let n = u32::from_be_bytes(prefix);
        assert!(n <= 1024);
        let mut out = vec![0; n as usize];
        stream.read_exact(&mut out).unwrap();
        serde_json::from_slice(&out).unwrap()
    };
    let mut vector: Value = serde_json::from_str(include_str!("note.json")).unwrap();
    let address = vector.as_object_mut().unwrap().remove("address").unwrap();
    let mut request = json!({"op":"address","index":vector["index"]});
    let default = send(&request);
    let mut expected = json!({"address":address});
    if scoped {
        assert_ne!(default["address"], address);
        request["vault"] = json!(vault);
        vector["vault"] = json!(vault);
        expected["vault"] = json!(vault);
    }
    assert_eq!(send(&request), expected);
    request["vault"] = json!(other);
    let wrong = send(&request);
    assert_eq!(wrong["vault"], other);
    assert_ne!(wrong["address"], address);
    for invalid in [
        Value::Null,
        json!(""),
        json!("../ivk"),
        json!(other.to_uppercase()),
        json!("00".repeat(32)),
    ] {
        request["vault"] = invalid;
        assert!(send(&request).is_null());
    }
    vector["op"] = json!("verify");
    expected["verified"] = json!(true);
    assert_eq!(send(&vector), expected);
    let mut wrong = vector.clone();
    wrong["vault"] = json!(other);
    assert!(send(&wrong).is_null());
    if scoped {
        wrong.as_object_mut().unwrap().remove("vault");
        assert!(send(&wrong).is_null());
    }
    // Aliasing a diversifier key to the operator's incoming scalar blocks boot.
    dummy[32] = if scoped { 2 } else { 1 };
    dummy[0] = 42;
    add(dummy);
    let mut reader = Command::new(env!("CARGO_BIN_EXE_web5-orchard"))
        .env_clear()
        .env("WEB5_ORCHARD_IVK_FILE", &key)
        .env("ZWEB_VAULT_KEYS_DIR", &keys)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    reader
        .stdin
        .take()
        .unwrap()
        .write_all(
            json!({"op":"address","index":vector["index"]})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    assert!(!reader.wait().unwrap().success());
    vector["amount"] = json!("999");
    assert!(send(&vector).is_null());
}
