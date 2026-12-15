#![forbid(unsafe_code)]
use std::{
    env,
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zweb_authority::{
    canonical, decode,
    distribution::{bounded_file, Bundle, Trust, MAX_ARTIFACT, MAX_META},
    Proof, Result,
};

const USAGE: &str = "zweb-update bootstrap ROOT PIN NEW_DIR
zweb-update prepare ROOT PIN COUNTER MANIFEST SBOM REPORT ARTIFACT
zweb-update verify ROOT PIN STATE_DIR EXTERNAL_HEAD MANIFEST SBOM REPORT ARTIFACT INTENT PROOF...
zweb-update prepare-rotation ROOT PIN NEXT_ROOT NEXT_PIN
zweb-update rotate ROOT PIN STATE_DIR EXTERNAL_HEAD NEXT_ROOT NEXT_PIN INTENT PROOF...
PIN is the independently authenticated SHA-384 of the exact root file, lowercase hex.
Keep the latest receipt head outside the update state. Verify stages a file without installing it.";

fn parse<T: serde::de::DeserializeOwned + serde::Serialize>(path: &str, limit: usize) -> Result<T> {
    let bytes = bounded_file(Path::new(path), limit)?;
    decode(&bytes)
}

fn run(args: &[String]) -> Result<()> {
    let [command, root, pin, rest @ ..] = args else {
        return Err(USAGE);
    };
    let trust = Trust::pinned(&bounded_file(Path::new(root), MAX_META)?, pin)?;
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|n| n.as_secs())
            .map_err(|_| "bad clock")
    };
    let read = |file: &String| bounded_file(Path::new(file), MAX_META);
    let proofs = |paths: &[String]| {
        paths
            .iter()
            .map(|p| parse(p, 16384))
            .collect::<Result<Vec<Proof>>>()
    };
    let output = match (command.as_str(), rest) {
        ("bootstrap", [dir]) => canonical(&trust.bootstrap(Path::new(dir))?),
        ("prepare-rotation", [root, pin]) => {
            let next = Trust::pinned(&read(root)?, pin)?;
            canonical(&trust.prepare_rotation(&next, now()?)?)
        }
        ("rotate", [dir, head, root, pin, i, paths @ ..]) if (2..=32).contains(&paths.len()) => {
            let next = Trust::pinned(&read(root)?, pin)?;
            canonical(&trust.rotate(
                Path::new(dir),
                head,
                &next,
                &parse(i, 8192)?,
                &proofs(paths)?,
                now()?,
            )?)
        }
        ("prepare", [counter, m, s, q, a]) => {
            let bundle = Bundle {
                manifest: &read(m)?,
                sbom: &read(s)?,
                report: &read(q)?,
                artifact: &bounded_file(Path::new(a), MAX_ARTIFACT)?,
            };
            canonical(&trust.prepare(
                &bundle,
                counter.parse().map_err(|_| "bad counter")?,
                now()?,
            )?)
        }
        ("verify", [dir, head, m, s, q, a, i, paths @ ..]) if (1..=16).contains(&paths.len()) => {
            let intent = parse(i, 8192)?;
            let proofs = proofs(paths)?;
            let bundle = Bundle {
                manifest: &read(m)?,
                sbom: &read(s)?,
                report: &read(q)?,
                artifact: &bounded_file(Path::new(a), MAX_ARTIFACT)?,
            };
            canonical(&trust.verify_and_stage(
                Path::new(dir),
                head,
                &bundle,
                &intent,
                &proofs,
                now()?,
            )?)
        }
        _ => return Err(USAGE),
    }
    .map_err(|_| "cannot encode result")?;
    std::io::stdout()
        .write_all(&output)
        .map_err(|_| "cannot write result")?;
    Ok(())
}

fn main() {
    if let Err(message) = run(&env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("{message}");
        std::process::exit(1)
    }
}
