//! Offline encrypted file transfer. No private key or message bytes on argv,
//! stdin or stdout. See ../../storage.md for the trust and checkpoint model.
#![forbid(unsafe_code)]

use rand::{RngCore, rngs::OsRng};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;
use zweb_authority::{
    Authority, Result, canonical, decode, import,
    storage::{
        self, Context, Destination, Envelope, MAX_ENVELOPE, MAX_PLAINTEXT, Recipient, Secret,
    },
};

const IO: &str = "File operation failed";
const USAGE: &str = "Usage:
zweb-seal keygen KEM_SEED
zweb-seal certify OWNER_KEY KEM_SEED CONTEXT CERT
zweb-seal seal SENDER_KEY OWNER_PUB CERT CONTEXT CLEAR ENVELOPE PIN
zweb-seal restore KEM_SEED SENDER_PUB OWNER_PUB CONTEXT ENVELOPE PIN CLEAR
zweb-seal reencrypt KEM_SEED SENDER_PUB OWNER_PUB CONTEXT ENVELOPE PIN NEW_SENDER_KEY NEW_OWNER_PUB NEW_CERT NEW_CONTEXT NEW_ENVELOPE NEW_PIN";

fn input(path: &str, limit: usize, private: bool) -> Result<Zeroizing<Vec<u8>>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| IO)?;
    let info = f.metadata().map_err(|_| IO)?;
    if !info.is_file() || info.len() > limit as u64 {
        return Err("Expected bounded regular file");
    }
    if private && (info.mode() & 0o7777 != 0o600 || info.nlink() != 1) {
        return Err("Expected single-link, owner-only key file");
    }
    // Avoid reallocating buffers containing key or plaintext bytes.
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    f.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| IO)?;
    if bytes.len() != info.len() as usize {
        return Err("Input length changed");
    }
    Ok(bytes)
}

fn parent(path: &str) -> &Path {
    Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

// File permissions and atomic no-clobber installation are both required.
// Use a trusted directory. A different principal must not control path parents.
fn write(path: &str, data: &[u8]) -> Result<()> {
    let mut temp = NamedTempFile::new_in(parent(path)).map_err(|_| IO)?;
    if temp.as_file().metadata().map_err(|_| IO)?.mode() & 0o077 != 0 {
        return Err("Expected private output");
    }
    temp.write_all(data).map_err(|_| IO)?;
    temp.as_file().sync_all().map_err(|_| IO)?;
    temp.persist_noclobber(path)
        .map_err(|_| "Cannot install new output file")?;
    File::open(parent(path))
        .and_then(|d| d.sync_all())
        .map_err(|_| IO)
}

fn kem(path: &str) -> Result<Secret> {
    let seed = input(path, storage::SEED_BYTES, true)?;
    Secret::from_seed(Zeroizing::new(
        seed.as_slice()
            .try_into()
            .map_err(|_| "Invalid KEM seed length")?,
    ))
}
fn signer(path: &str) -> Result<Authority> {
    import(&input(path, zweb_signature::SEED_BYTES, true)?)
}
fn public_key(path: &str) -> Result<String> {
    decode(&input(path, 4096, false)?)
}
fn context(path: &str) -> Result<Context> {
    let ctx: Context = decode(&input(path, 4096, false)?)?;
    ctx.validate()?;
    if !ctx.is_storage() {
        return Err("Protocol messages require their dedicated ceremony");
    }
    Ok(ctx)
}
fn cert(path: &str) -> Result<Recipient> {
    decode(&input(path, 16384, false)?)
}
fn pinned(path: &str, pin: &str) -> Result<Envelope> {
    let checkpoint: String = decode(&input(pin, 128, false)?)?;
    Envelope::from_pinned(&input(path, MAX_ENVELOPE, false)?, &checkpoint)
}
fn export(envelope: &Envelope, path: &str, pin: &str) -> Result<()> {
    if pin == path || Path::new(pin).try_exists().map_err(|_| IO)? {
        return Err("New, separate checkpoint path required");
    }
    let (wire, checkpoint) = envelope.export()?;
    write(path, &wire)?;
    // Each write is atomic, but the pair is not. On failure the ciphertext
    // is uncommitted. Never recover a missing pin from the remote envelope.
    write(pin, &canonical(&checkpoint)?)
}

fn run(command: &str, paths: &[&str]) -> Result<()> {
    match (command, paths) {
        ("keygen", [out]) => {
            let mut seed = Zeroizing::new([0u8; storage::SEED_BYTES]);
            OsRng
                .try_fill_bytes(&mut *seed)
                .map_err(|_| "No OS entropy")?;
            write(out, &*seed)
        }
        ("certify", [owner, secret, ctx, out]) => {
            let ctx = context(ctx)?;
            let cert = kem(secret)?.recipient(&signer(owner)?, &ctx.network, ctx.epoch)?;
            write(out, &canonical(&cert)?)
        }
        ("seal", [sender, owner, recipient, ctx, input_path, out, pin]) => {
            let envelope = storage::seal(
                &signer(sender)?,
                &cert(recipient)?,
                &public_key(owner)?,
                &context(ctx)?,
                &input(input_path, MAX_PLAINTEXT, false)?,
            )?;
            export(&envelope, out, pin)
        }
        ("restore", [key, sender, owner, ctx, data, pin, out]) => {
            let plain = storage::open(
                &kem(key)?,
                &public_key(sender)?,
                &public_key(owner)?,
                &context(ctx)?,
                &pinned(data, pin)?,
            )?;
            write(out, &plain)
        }
        (
            "reencrypt",
            [
                key,
                sender,
                owner,
                ctx,
                data,
                pin,
                new_sender,
                new_owner,
                new_cert,
                new_ctx,
                out,
                new_pin,
            ],
        ) => {
            let envelope = storage::reencrypt(
                &kem(key)?,
                &public_key(sender)?,
                &public_key(owner)?,
                &context(ctx)?,
                &pinned(data, pin)?,
                Destination {
                    sender: &signer(new_sender)?,
                    recipient: &cert(new_cert)?,
                    owner: &public_key(new_owner)?,
                    context: &context(new_ctx)?,
                },
            )?;
            export(&envelope, out, new_pin)
        }
        _ => Err(USAGE),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let paths: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(message) = paths
        .split_first()
        .ok_or(USAGE)
        .and_then(|(cmd, rest)| run(cmd, rest))
    {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    use zweb_authority::{public, seeds};

    #[test]
    fn file_cli_rejects_protocol_contexts() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        for purpose in ["agents.handoff", "treasury.dkg"] {
            let path = dir.path().join(purpose);
            let file = path.to_str().unwrap();
            let ctx = Context {
                network: "test".into(),
                epoch: 1,
                object: "message".into(),
                version: 1,
                policy: "policy-v1".into(),
                purpose: purpose.into(),
            };
            ctx.validate()?;
            write(file, &canonical(&ctx)?)?;
            assert!(context(file).is_err());
        }
        Ok(())
    }

    #[test]
    fn storage_file_transfer_and_cold_restore() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let p = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
        for name in ["sender", "owner"] {
            let seed = seeds()?;
            write(&p(name), &*seed)?;
            write(
                &p(&format!("{name}.pub")),
                &canonical(&public(&import(&*seed)?))?,
            )?;
        }
        for (id, epoch, purpose) in [("a", 1, "storage.record"), ("b", 2, "storage.backup")] {
            let key = p(&format!("{id}.seed"));
            let ctx = p(&format!("{id}.ctx"));
            write(
                &ctx,
                &canonical(&Context {
                    network: "test".into(),
                    epoch,
                    version: epoch,
                    object: "stable".into(),
                    policy: "consent-v1".into(),
                    purpose: purpose.into(),
                })?,
            )?;
            run("keygen", &[&key])?;
            assert!(run("keygen", &[&key]).is_err());
            run(
                "certify",
                &[&p("owner"), &key, &ctx, &p(&format!("{id}.cert"))],
            )?;
        }
        write(&p("plain"), b"binary\0private")?;
        run(
            "seal",
            &[
                &p("sender"),
                &p("owner.pub"),
                &p("a.cert"),
                &p("a.ctx"),
                &p("plain"),
                &p("a.box"),
                &p("a.pin"),
            ],
        )?;
        run(
            "reencrypt",
            &[
                &p("a.seed"),
                &p("sender.pub"),
                &p("owner.pub"),
                &p("a.ctx"),
                &p("a.box"),
                &p("a.pin"),
                &p("sender"),
                &p("owner.pub"),
                &p("b.cert"),
                &p("b.ctx"),
                &p("b.box"),
                &p("b.pin"),
            ],
        )?;
        for old in ["a.seed", "a.box", "owner", "sender", "a.cert", "b.cert"] {
            fs::remove_file(p(old)).unwrap();
        }
        let restore = |pin: &str| {
            run(
                "restore",
                &[
                    &p("b.seed"),
                    &p("sender.pub"),
                    &p("owner.pub"),
                    &p("b.ctx"),
                    &p("b.box"),
                    &p(pin),
                    &p("result"),
                ],
            )
        };
        assert!(restore("a.pin").is_err());
        assert!(!Path::new(&p("result")).exists());
        restore("b.pin")?;
        assert_eq!(fs::read(p("result")).unwrap(), b"binary\0private");
        assert_eq!(fs::metadata(p("result")).unwrap().mode() & 0o077, 0);
        assert!(restore("b.pin").is_err());
        Ok(())
    }

    #[test]
    fn storage_rejects_swapped_or_truncated_seed_files() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
        let recipient = path("recipient.seed");
        let sender = path("sender.seed");
        run("keygen", &[&recipient])?;
        write(&sender, &*seeds()?)?;
        assert!(signer(&recipient).is_err());
        assert!(kem(&sender).is_err());
        for (key, len) in [
            (&recipient, storage::SEED_BYTES),
            (&sender, zweb_signature::SEED_BYTES),
        ] {
            let file = OpenOptions::new().write(true).open(key).unwrap();
            assert_eq!(file.metadata().unwrap().len(), len as u64);
            file.set_len(len as u64 - 1).unwrap();
        }
        assert!(kem(&recipient).is_err());
        assert!(signer(&sender).is_err());
        Ok(())
    }

    #[test]
    fn storage_rejects_unsafe_key_files() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("private");
        let link = dir.path().join("link");
        let name = key.to_str().unwrap();
        run("keygen", &[name])?;
        symlink(&key, &link).unwrap();
        assert!(kem(link.to_str().unwrap()).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(kem(name).is_err());
        Ok(())
    }
}
