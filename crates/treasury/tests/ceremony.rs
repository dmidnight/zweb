use serde_json::{Value as V, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::PermissionsExt,
    process::{Child, Command, Stdio},
};
use zweb_treasury_wallet as wallet;
const CLI: &str = env!("CARGO_BIN_EXE_zweb-treasury");
struct Participant(Child, BufReader<std::process::ChildStdout>);
impl Participant {
    fn new(args: &[&str]) -> Self {
        let mut child = Command::new(CLI)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let b = BufReader::new(child.stdout.take().unwrap());
        Self(child, b)
    }
    fn send(&mut self, value: &V) {
        writeln!(self.0.stdin.as_mut().unwrap(), "{}", value).unwrap();
    }
    fn receive(&mut self) -> V {
        let mut data = String::new();
        self.1.read_line(&mut data).unwrap();
        serde_json::from_str(&data).expect("message")
    }
    fn finish(mut self, ok: bool) {
        drop(self.0.stdin.take());
        assert_eq!(self.0.wait().unwrap().success(), ok)
    }
    fn reject(mut self, input: &V) {
        self.send(input);
        drop(self.0.stdin.take());
        // A process that proceeded to the next round and only then failed
        // because of EOF must not satisfy the rejection assertion.
        let mut line = String::new();
        assert_eq!(self.1.read_line(&mut line).unwrap(), 0);
        assert!(!self.0.wait().unwrap().success());
    }
}
fn exchange(group: &mut [Participant]) -> V {
    V::Array(group.iter_mut().map(Participant::receive).collect())
}
fn broadcast(group: &mut [Participant], value: &V) {
    for p in group {
        p.send(value)
    }
}
fn file(path: &str, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn cmd(args: &[&str], ok: bool) -> Vec<u8> {
    let p = Command::new(CLI).args(args).output().unwrap();
    assert_eq!(p.status.success(), ok, "{}", args[0]);
    p.stdout
}
#[test]
fn shielded_two_of_three_nu7() {
    shielded_two_of_three(3_600_000, "77190ad9");
}
#[test]
fn shielded_two_of_three_nu8() {
    shielded_two_of_three(3_685_000, "42e13092");
}
fn start_dkg(tmp: &tempfile::TempDir) -> Vec<Participant> {
    let path = |s: &str| tmp.path().join(s).to_str().unwrap().to_string();
    (1..=3)
        .map(|i| {
            Participant::new(&[
                "dkg",
                &i.to_string(),
                "2",
                "3",
                &path(&format!("key{i}")),
                &path(&format!("view{i}")),
            ])
        })
        .collect()
}
#[test]
fn dkg_rejects_substituted_or_repeated_key_material_before_delivery() {
    let tmp = tempfile::tempdir().unwrap();
    let mut devices = start_dkg(&tmp);
    let first = exchange(&mut devices);
    let mut duplicate = first.clone();
    duplicate[0]["signer"] = first[1]["signer"].clone();
    devices.pop().unwrap().reject(&duplicate);
    let mut copied = first.clone();
    copied[0]["transport"]["kem"] = first[2]["transport"]["kem"].clone();
    devices.pop().unwrap().reject(&copied);
    let mut changed = first.clone();
    changed[1]["transport"]["signature"] = first[2]["transport"]["signature"].clone();
    let mut last = devices.pop().unwrap();
    last.send(&changed);
    let pin = last.receive();
    last.reject(&pin["confirm"]);
    assert_eq!(tmp.path().read_dir().unwrap().count(), 0);
}
#[test]
fn dkg_requires_signed_envelopes_bound_to_both_endpoints() {
    let tmp = tempfile::tempdir().unwrap();
    let mut devices = start_dkg(&tmp);
    let first = exchange(&mut devices);
    for row in first.as_array().unwrap() {
        assert_eq!(row["profile"], "zweb.treasury.dkg/2");
        assert_eq!(row["signer"].as_str().unwrap().len(), 1952 * 2);
        assert_eq!(row["transport"]["kem"].as_str().unwrap().len(), 1184 * 2);
    }
    broadcast(&mut devices, &first);
    let pins = exchange(&mut devices);
    assert_eq!(pins[0], pins[1]);
    assert_eq!(pins[0], pins[2]);
    broadcast(&mut devices, &pins[0]["confirm"]);
    let encrypted = exchange(&mut devices);
    let envelope = &encrypted[0]["boxes"]["3"];
    assert_eq!(envelope["profile"], zweb_authority::storage::PROFILE);
    assert_eq!(envelope["signature"].as_str().unwrap().len(), 3309 * 2);
    assert_eq!(envelope["encapsulation"].as_str().unwrap().len(), 1088 * 2);
    let mut wrong_sender = encrypted.clone();
    wrong_sender[0]["boxes"]["3"] = encrypted[1]["boxes"]["3"].clone();
    devices.pop().unwrap().reject(&wrong_sender);
    let mut wrong_recipient = encrypted.clone();
    wrong_recipient[0]["boxes"]["2"] = envelope.clone();
    devices.pop().unwrap().reject(&wrong_recipient);
    let mut unsigned = encrypted;
    unsigned[1]["boxes"]["1"]
        .as_object_mut()
        .unwrap()
        .remove("signature");
    devices.pop().unwrap().reject(&unsigned);
    assert_eq!(tmp.path().read_dir().unwrap().count(), 0);
}
fn shielded_two_of_three(height: u32, branch: &str) {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = |s: &str| tmp.path().join(s).to_str().unwrap().to_string();
    let mut devices = start_dkg(&tmp);
    let first = exchange(&mut devices);
    broadcast(&mut devices, &first);
    let pins = exchange(&mut devices);
    assert_eq!(pins[0], pins[1]);
    assert_eq!(pins[0], pins[2]);
    broadcast(&mut devices, &pins[0]["confirm"]);
    let encrypted = exchange(&mut devices);
    broadcast(&mut devices, &encrypted);
    let groups = exchange(&mut devices);
    assert_eq!(groups[0], groups[1]);
    assert_eq!(groups[0], groups[2]);
    broadcast(&mut devices, &groups[0]["confirm"]);
    let summary = exchange(&mut devices);
    for p in devices {
        p.finish(true)
    }
    let view = path("view1");
    assert_eq!(
        summary[0],
        serde_json::from_slice::<V>(&cmd(&["verify-group", &view], true)).unwrap()
    );
    cmd(&["export-view", &view, &path("fvk")], true);
    cmd(&["export-incoming", &view, &path("ivk")], true);
    cmd(&["export-incoming", &view, &path("ivk")], false);
    let fvk = fs::read(path("fvk")).unwrap().try_into().unwrap();
    assert_eq!(
        summary[0]["vaultFingerprint"],
        hex::encode(Sha256::digest(fs::read(path("ivk")).unwrap()))
    );
    let raw = wallet::fixture::at_height(&fvk, height);
    let plan = wallet::inspect(&raw, &fvk).unwrap();
    let o = plan.outputs.iter().find(|o| !o.change).unwrap();
    let p = path("payment");
    let tx = path("tx");
    let out = path("signed");
    let expires_at = (time::OffsetDateTime::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let mut proposal = json!({"id":"id","realm":"realm","vault":"vault","policyDigest":"policy","threshold":2,"network":"zcash:mainnet","asset":"ZEC","profile":"zweb.vault.payment/1","vaultFingerprint":summary[0]["vaultFingerprint"],"groupKey":summary[0]["groupKey"],"amount":o.amount.to_string(),"maxFee":plan.fee.to_string(),"recipient":o.address,"expiryHeight":plan.expiry,"expiresAt":expires_at});
    file(&tx, &raw);
    file(&p, proposal.to_string().as_bytes());
    let job: V = serde_json::from_slice(&cmd(&["inspect", &view, &p, &tx], true)).unwrap();
    assert_eq!(job["consensusBranchId"], branch);
    let digest = job["digest"].as_str().unwrap();
    assert_eq!(
        digest,
        format!(
            "sha256:{}",
            hex::encode(Sha256::digest(proposal.to_string()))
        )
    );
    let signer = |name: &str| Participant::new(&["sign", &path(name), &p, &tx, digest]);
    let mut single = signer("key1");
    let c = single.receive();
    single.send(&json!([c]));
    single.finish(false);
    let mut pair = [signer("key1"), signer("key3")];
    let messages = exchange(&mut pair);
    assert_ne!(c, messages[0]);
    broadcast(&mut pair, &messages);
    let shares = exchange(&mut pair);
    for p in pair {
        p.finish(true)
    }
    signer("key1").finish(false);
    let aggregate = || Participant::new(&["aggregate", &view, &p, &tx, &out]);
    let mut bad = aggregate();
    bad.send(&messages);
    bad.send(&json!([shares[0], shares[0]]));
    bad.finish(false);
    let mut ok = aggregate();
    ok.send(&messages);
    ok.send(&shares);
    assert_eq!(ok.receive()["signed"], true);
    ok.finish(true);
    assert_ne!(raw, fs::read(&out).unwrap());
    cmd(&["sign", &path("key1"), &p, &tx, "wrong"], false);
    for (key, bad) in [
        ("maxFee", json!("0")),
        ("amount", json!("1")),
        ("recipient", json!("wrong")),
        ("expiryHeight", json!(1)),
        ("threshold", json!(1)),
        ("expiresAt", json!("2010-01-01T00:00:00Z")),
    ] {
        let original = proposal[key].take();
        proposal[key] = bad;
        file(&p, proposal.to_string().as_bytes());
        cmd(&["inspect", &view, &p, &tx], false);
        proposal[key] = original;
    }
    fs::set_permissions(&view, fs::Permissions::from_mode(0o644)).unwrap();
    cmd(&["verify-group", &view], false);
}
