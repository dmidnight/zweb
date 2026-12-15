//! Optional private post-commit stream. An absent receipt must show up as
//! missing coverage when reconciled with the independent journal inventory.
use crate::common::*;
use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

fn append(path: &Path, deployment: &str, image: &str, book: &V, at: i64) -> std::io::Result<()> {
    let digest = |s: &str| {
        s.strip_prefix("sha256:").is_some_and(|v| {
            v.len() == 64
                && v.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
    };
    if !path.is_absolute() || !digest(deployment) || !digest(image) || !digest(text(&book["head"]))
    {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    // The authoritative snapshot and read model are published atomically.
    // When configured, the witness signature was checked before publication.
    let record = json!({"kind":"commit","deployment":deployment,"image":image,"at":at,
        "id":hash(&json!(["zweb.telemetry/1",deployment,book["head"]])),
        "projectedMs":0,"witnessedMs":if book["witness"].is_object(){Some(0)}else{None}});
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    f.write_all(format!("{record}\n").as_bytes())?;
    f.sync_data()
}

pub(super) fn committed(book: &V) {
    let Some(path) = std::env::var_os("ZWEB_COMMIT_STREAM") else {
        return;
    };
    if append(
        Path::new(&path),
        &std::env::var("ZWEB_DEPLOYMENT_DIGEST").unwrap_or_default(),
        &std::env::var("ZWEB_IMAGE_DIGEST").unwrap_or_default(),
        book,
        millis(),
    )
    .is_err()
    {
        eprintln!("Zweb commit telemetry unavailable. Reconcile coverage before release.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("commits");
        let d = hash(&json!("test"));
        let mut book = json!({"head":d,"realm":"private","key":"private"});
        append(&path, &d, &d, &book, 1).unwrap();
        book["witness"] = json!({"signature":"private"});
        append(&path, &d, &d, &book, 2).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("private"));
        let rows: Vec<V> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 2);
        assert!(rows[0]["witnessedMs"].is_null());
        assert_eq!(rows[1]["witnessedMs"], 0);
        assert_ne!(rows[1]["id"], d);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(append(&link, &d, &d, &book, 2).is_err());
    }
}
