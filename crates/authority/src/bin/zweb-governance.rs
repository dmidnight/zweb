#![forbid(unsafe_code)]
use std::io::BufReader;
use std::time::{SystemTime, UNIX_EPOCH};
fn run() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [path, genesis, head] = args.as_slice() else {
        return Err(
            "usage: zweb-governance ARCHIVE.jsonl TRUSTED_GENESIS_SHA384 TRUSTED_HEAD_SHA384",
        );
    };
    let archive =
        BufReader::new(std::fs::File::open(path).map_err(|_| "cannot open governance archive")?);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "invalid clock")?
        .as_secs();
    let checkpoint = zweb_authority::governance::audit(archive, genesis, head, now)?;
    println!(
        "{}",
        serde_json::to_string(&checkpoint).map_err(|_| "invalid checkpoint")?
    );
    Ok(())
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
