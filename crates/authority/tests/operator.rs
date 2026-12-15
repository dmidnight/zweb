//! One executable per ceremony step. No in-process access to a signing key.
#![cfg(unix)]
#![forbid(unsafe_code)]
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::Command,
};
use zweb_authority::{
    canonical, decode,
    identity::{Checkpoint, Resolved},
    Intent, Proof,
};

struct Ceremony(tempfile::TempDir);

impl Ceremony {
    fn dir(&self) -> &Path {
        self.0.path()
    }
    fn call(&self, args: &[&str], success: bool) -> Vec<u8> {
        let out = Command::new(env!("CARGO_BIN_EXE_zweb-authority"))
            .current_dir(self.dir())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            success,
            "{}: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr)
        );
        if success {
            assert!(out.stderr.is_empty());
            decode::<serde_json::Value>(&out.stdout).expect("noncanonical CLI output");
        } else {
            assert!(out.stdout.is_empty());
        }
        out.stdout
    }
    fn save(&self, name: &str, args: &[&str]) {
        fs::write(self.dir().join(name), self.call(args, true)).unwrap();
    }
    fn reject(&self, args: &[&str]) {
        self.call(args, false);
    }
    fn keygen(&self, name: &str) {
        self.save(&format!("{name}.pub"), &["keygen", name]);
    }
    fn pin(&self, intent: &str) -> Checkpoint {
        decode(&self.call(&["checkpoint", intent], true)).unwrap()
    }
    fn witness(&self, did: &str) {
        for n in 1..=3 {
            self.save(
                &format!("w{n}.proof"),
                &[
                    "witness",
                    &format!("w{n}"),
                    &format!("journal{n}"),
                    "test",
                    did,
                    "candidate",
                ],
            );
        }
    }
}

#[test]
fn strict_secret_and_wire_handling() {
    let cli = Ceremony(tempfile::tempdir().unwrap());
    cli.keygen("key");
    let path = cli.dir().join("key");
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.len(), 32);
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    cli.reject(&["keygen", "key"]);
    let invalid = cli.dir().join("invalid");
    fs::copy(&path, &invalid).unwrap();
    fs::write(&invalid, [1u8; 64]).unwrap();
    cli.reject(&["public", "invalid"]);
    assert_eq!(
        cli.call(&["public", "key"], true),
        fs::read(cli.dir().join("key.pub")).unwrap()
    );
    cli.reject(&["quorum", "2", "key.pub", "key.pub"]);
    symlink("key", cli.dir().join("alias")).unwrap();
    cli.reject(&["public", "alias"]);
    let mut intent = Intent {
        profile: zweb_authority::INTENT_PROFILE.into(),
        purpose: "wallet.request".into(),
        network: "test".into(),
        audience: "service".into(),
        epoch: 1,
        operation: "bb".repeat(32),
        challenge: "aa".repeat(32),
        issued: 10,
        expires: 20,
        body: serde_json::json!({}),
    };
    let path_i = cli.dir().join("input");
    fs::write(&path_i, canonical(&intent).unwrap()).unwrap();
    cli.reject(&["sign", "key", "input"]);
    intent.issued = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    intent.expires = intent.issued + 120;
    fs::write(&path_i, canonical(&intent).unwrap()).unwrap();
    cli.save("sig", &["sign", "key", "input"]);
    cli.save("q", &["quorum", "1", "key.pub"]);
    cli.call(&["verify", "q", "input", "sig"], true);
    let mut extended: Proof = decode(&fs::read(cli.dir().join("sig")).unwrap()).unwrap();
    assert_eq!(extended.key.len(), 2 * 1952);
    assert_eq!(extended.signature.len(), 2 * 3309);
    extended.signature.insert_str(0, &"ab".repeat(64));
    fs::write(cli.dir().join("extended"), canonical(&extended).unwrap()).unwrap();
    cli.reject(&["verify", "q", "input", "extended"]);
    extended.key.insert_str(0, &"cd".repeat(32));
    fs::write(
        cli.dir().join("extended.pub"),
        canonical(&extended.key).unwrap(),
    )
    .unwrap();
    cli.reject(&["quorum", "1", "extended.pub"]);
    let mut unknown = intent.clone();
    unknown.profile = "zweb.intent/1".into();
    fs::write(&path_i, canonical(&unknown).unwrap()).unwrap();
    cli.reject(&["sign", "key", "input"]);
    cli.reject(&["verify", "q", "input", "sig"]);
    intent.epoch += 1;
    let mut changed = canonical(&intent).unwrap();
    fs::write(&path_i, &changed).unwrap();
    cli.reject(&["verify", "q", "input", "sig"]);
    changed.push(b'\n');
    fs::write(&path_i, changed).unwrap();
    cli.reject(&["sign", "key", "input"]);
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    cli.reject(&["public", "key"]);
}

#[test]
fn offline_inception_and_successor_require_independent_witnesses_and_external_head() {
    let cli = Ceremony(tempfile::tempdir().unwrap());
    for key in ["a", "b", "c", "r1", "r2", "w1", "w2", "w3", "w4"] {
        cli.keygen(key);
    }
    for n in 1..=3 {
        fs::create_dir(cli.dir().join(format!("journal{n}"))).unwrap();
    }
    cli.save("current", &["quorum", "1", "a.pub"]);
    cli.save("next", &["quorum", "1", "b.pub"]);
    cli.save("fresh", &["quorum", "1", "c.pub"]);
    cli.save("recover", &["quorum", "2", "r1.pub", "r2.pub"]);
    cli.save(
        "witnesses",
        &["quorum", "3", "w1.pub", "w2.pub", "w3.pub", "w4.pub"],
    );
    cli.reject(&[
        "incept",
        "test",
        "current",
        "current",
        "recover",
        "witnesses",
    ]);
    cli.save(
        "start",
        &["incept", "test", "current", "next", "recover", "witnesses"],
    );
    let first = cli.pin("start");
    let did = &first.did;
    cli.reject(&["sign", "w1", "start"]);
    for k in ["a", "r1", "r2"] {
        cli.save(&format!("{k}.proof"), &["sign", k, "start"]);
    }
    cli.reject(&["verify", "recover", "start", "r1.proof"]);
    cli.reject(&["verify", "recover", "start", "r1.proof", "r1.proof"]);
    cli.call(
        &["verify", "recover", "start", "r1.proof", "r2.proof"],
        true,
    );
    cli.save(
        "candidate",
        &["candidate", "-", "start", "a.proof", "r1.proof"],
    );
    cli.reject(&["witness", "w1", "journal1", "test", did, "candidate"]);
    cli.save(
        "candidate",
        &["candidate", "-", "start", "a.proof", "r1.proof", "r2.proof"],
    );
    cli.witness(did);
    cli.reject(&[
        "finalize",
        "test",
        did,
        "-",
        "candidate",
        "w1.proof",
        "w2.proof",
    ]);
    cli.save(
        "history",
        &[
            "finalize",
            "test",
            did,
            "-",
            "candidate",
            "w1.proof",
            "w2.proof",
            "w3.proof",
        ],
    );
    cli.reject(&["history", "other", did, &first.head, "history"]);
    cli.reject(&[
        "rotate",
        "test",
        did,
        &first.head,
        "history",
        "fresh",
        "next",
        "recover",
        "witnesses",
    ]);
    cli.save(
        "rotation",
        &[
            "rotate",
            "test",
            did,
            &first.head,
            "history",
            "next",
            "fresh",
            "recover",
            "witnesses",
        ],
    );
    let second = cli.pin("rotation");
    cli.reject(&["sign", "w1", "rotation", did, &first.head, "history"]);
    for k in ["a", "b"] {
        cli.save(
            &format!("{k}.proof"),
            &["sign", k, "rotation", did, &first.head, "history"],
        );
    }
    cli.save(
        "candidate",
        &["candidate", "history", "rotation", "a.proof", "b.proof"],
    );
    cli.witness(did);
    cli.reject(&[
        "finalize",
        "test",
        did,
        "-",
        "candidate",
        "w1.proof",
        "w2.proof",
        "w3.proof",
    ]);
    cli.save(
        "history2",
        &[
            "finalize",
            "test",
            did,
            &first.head,
            "candidate",
            "w1.proof",
            "w2.proof",
            "w3.proof",
        ],
    );
    cli.reject(&["history", "test", did, &second.head, "history"]);
    cli.reject(&["history", "test", did, &first.head, "history2"]);
    let verified: Resolved =
        decode(&cli.call(&["history", "test", did, &second.head, "history2"], true)).unwrap();
    assert_eq!(verified.checkpoint, second);
    assert_eq!(second.epoch, 2);
    assert_eq!(
        verified.policy.unwrap().current.keys,
        vec![decode::<String>(&fs::read(cli.dir().join("b.pub")).unwrap()).unwrap()]
    );

    // Simulate loss of the online controller and the offline successor.
    let unavailable = cli.dir().join("unavailable");
    fs::create_dir(&unavailable).unwrap();
    for k in ["b", "c"] {
        fs::rename(cli.dir().join(k), unavailable.join(k)).unwrap();
    }
    for k in ["d", "e"] {
        cli.keygen(k);
    }
    cli.save("replacement", &["quorum", "1", "d.pub"]);
    cli.save("future", &["quorum", "1", "e.pub"]);
    cli.save(
        "loss",
        &[
            "recover",
            "test",
            did,
            &second.head,
            "history2",
            "replacement",
            "future",
            "recover",
            "witnesses",
        ],
    );
    cli.reject(&["sign", "a", "loss", did, &second.head, "history2"]);
    let third = cli.pin("loss");
    for (intent, input, output, old) in [
        ("loss", "history2", "history3", &second),
        ("retirement", "history3", "history4", &third),
    ] {
        if intent == "retirement" {
            cli.save(intent, &["retire", "test", did, &old.head, input]);
        }
        for signer in ["r1", "r2", "d"] {
            cli.save(
                &format!("{signer}.proof"),
                &["sign", signer, intent, did, &old.head, input],
            );
        }
        cli.save(
            "candidate",
            &[
                "candidate",
                input,
                intent,
                "r1.proof",
                "r2.proof",
                "d.proof",
            ],
        );
        cli.witness(did);
        cli.save(
            output,
            &[
                "finalize",
                "test",
                did,
                &old.head,
                "candidate",
                "w1.proof",
                "w2.proof",
                "w3.proof",
            ],
        );
        let pin = cli.pin(intent);
        let state: Resolved =
            decode(&cli.call(&["history", "test", did, &pin.head, output], true)).unwrap();
        assert_eq!(state.checkpoint, pin);
        assert_eq!(state.policy.is_none(), intent == "retirement");
        if intent == "retirement" {
            cli.reject(&["retire", "test", did, &pin.head, output]);
        }
    }
}
