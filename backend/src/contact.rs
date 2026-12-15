// Proof of receipt establishes recent access to a delivery channel, not ownership.
// Never put the destination or code on the command line, into evidence or into logs.
use crate::common::*;
use hmac::{Hmac, Mac};
use rand::Rng;
use std::{
    env, fs,
    io::Write,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;

const DAY: i64 = 86_400_000;
const MINUTE: i64 = 60_000;
const ATTEMPTS: i64 = 5;
const BLOCKED: &str = "Too many receipt requests. Try again later.";
const FAILED: &str =
    "Receipt delivery unavailable. Check your destination and contact the issuer before retrying.";

fn valid(channel: &str, address: &str) -> bool {
    if address.trim() != address
        || address.len() > 512
        || address.is_empty()
        || address.chars().any(char::is_control)
    {
        return false;
    }
    match channel {
        "EmailReceipt" => {
            let Some((name, domain)) = address.split_once('@') else {
                return false;
            };
            address.len() <= 254
                && (1..=64).contains(&name.len())
                && !name.starts_with(['.', '-'])
                && !name.ends_with('.')
                && !name.contains("..")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                && domain.contains('.')
                && domain.split('.').all(|v| {
                    (1..=63).contains(&v.len())
                        && !v.starts_with('-')
                        && !v.ends_with('-')
                        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
        "SmsReceipt" | "WhatsAppReceipt" => {
            address.starts_with('+')
                && (9..=16).contains(&address.len())
                && !address.starts_with("+0")
                && address[1..].bytes().all(|v| v.is_ascii_digit())
        }
        "PostalReceipt" => {
            (8..=300).contains(&address.chars().count())
                && address.chars().any(char::is_alphabetic)
                && address
                    .chars()
                    .all(|v| v.is_alphanumeric() || " ,.'’#/-".contains(v))
        }
        _ => false,
    }
}

fn protected(key: &str, data: V) -> String {
    let mut h = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).expect("HMAC key");
    h.update(canonical(&data).as_bytes());
    b64(&h.finalize().into_bytes())
}

fn adapter() -> Result<PathBuf> {
    let path = PathBuf::from(env::var_os("ZWEB_CONTACT_ADAPTER").unwrap_or_default());
    let missing = || err(503, "Receipt delivery is not configured.");
    if !path.is_absolute() {
        return Err(missing());
    }
    let meta = fs::symlink_metadata(&path).map_err(|_| missing())?;
    if !meta.is_file() {
        return Err(missing());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 || mode & 0o6022 != 0 {
            return Err(missing());
        }
    }
    Ok(path)
}

fn deliver(path: &Path, payload: &V) -> Result<()> {
    let mut data = payload.to_string();
    data.push('\n');
    // Keep input below the pipe capacity. No child output is read or logged.
    check(data.len() <= 2048, 422, "Receipt request too long.")?;
    let mut child = Command::new(path)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| err(503, FAILED))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    if child
        .stdin
        .take()
        .is_some_and(|mut pipe| pipe.write_all(data.as_bytes()).is_ok())
    {
        loop {
            match child.try_wait() {
                Ok(Some(exit)) => return check(exit.success(), 503, FAILED),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => break,
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(err(503, FAILED))
}

// Reservations count even on delivery failure. Retain up to a day for throttling,
// or until a longer-lived postal challenge expires.
fn reserve(db: &mut V, record: V, at: i64) -> Result<()> {
    if let Some(rows) = db["contactChallenges"].as_array_mut() {
        rows.retain(|v| num(&v["at"]) > at - DAY || num(&v["until"]) > at);
    }
    let rows = arr(&db["contactChallenges"]);
    let recent = |field: &str, window: i64| {
        rows.iter()
            .filter(|v| num(&v["at"]) > at - window && v[field] == record[field])
            .count()
    };
    check(
        rows.len() < 8192
            && recent("owner", MINUTE) == 0
            && recent("owner", DAY) < 12
            && recent("destination", DAY) < 3
            && recent("network", MINUTE) < 12
            && recent("network", DAY) < 256
            && rows.iter().filter(|v| num(&v["at"]) > at - MINUTE).count() < 40,
        429,
        BLOCKED,
    )?;
    if let Some(rows) = db["contactChallenges"].as_array_mut() {
        for row in rows
            .iter_mut()
            .filter(|v| v["application"] == record["application"] && v["owner"] == record["owner"])
        {
            row["status"] = json!("superseded");
            row["mac"] = V::Null;
        }
    }
    push(&mut db["contactChallenges"], record);
    Ok(())
}

fn secret(r: &Request) -> Result<String> {
    let key = r.store.read_key("zweb.contact.v1")?;
    check(text(&key["d"]).len() >= 32, 503, FAILED)?;
    Ok(text(&key["d"]).to_owned())
}

pub fn start(r: &Request) -> Result<V> {
    let app = text(&r.input["applicationId"]);
    let owner = text(&r.user["id"]);
    let address = text(&r.input["address"]);
    require(
        !app.is_empty()
            && !owner.is_empty()
            && r.input == json!({"applicationId":app,"address":address}),
        "Expected an application and destination.",
    )?;
    let path = adapter()?;
    let key = secret(r)?;
    let id = uuid();
    let opening = token(32);
    let code = format!("{:08}", rand::rngs::OsRng.gen_range(0..100_000_000u32));
    let info=r.store.update(|db|{
        r.authorize(db)?;
        let channel=crate::market::contact_type(db,owner,app)?;
        require(valid(&channel,address),"Use an email address, international +phone number or one-line postal address for the requested channel.")?;
        let at=millis();
        let until=at+if channel=="PostalReceipt"{21*DAY}else{10*MINUTE};
        let commitment=hash(&json!(["zweb.contact.v1",channel,address,opening]));
        let normalized=address.nfkc().collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
        let destination=protected(&key,json!(["destination",normalized]));
        let network=protected(&key,json!(["ip",r.ip]));
        let mac=protected(&key,json!(["code",id,app,owner,channel,commitment,code]));
        reserve(db,json!({"id":id,"owner":owner,"channel":channel,"application":app,"destination":destination,"network":network,
            "at":at,"until":until,"commitment":commitment,"mac":mac,"status":"reserved","attempts":0}),at)?;
        Ok(json!({"id":id,"channel":channel,"expiresAt":iso(until),"commitment":commitment,"opening":opening}))
    })?;
    let outcome = deliver(
        &path,
        &json!({"version":1,"id":id,"channel":info["channel"],"address":address,"code":code,"expiresAt":info["expiresAt"]}),
    );
    r.store.update(|db| {
        let row = db["contactChallenges"]
            .as_array_mut()
            .and_then(|rows| {
                rows.iter_mut()
                    .find(|v| v["id"] == id && v["status"] == "reserved")
            })
            .ok_or_else(|| err(409, "Receipt challenge superseded."))?;
        row["status"] = if outcome.is_ok() {
            json!("sent")
        } else {
            row["mac"] = V::Null;
            json!("failed")
        };
        Ok(())
    })?;
    outcome?;
    Ok(info)
}

fn redeem(
    db: &mut V,
    key: &str,
    owner: &str,
    app: &str,
    channel: &str,
    code: &str,
    at: i64,
) -> Option<V> {
    let row = db["contactChallenges"]
        .as_array_mut()?
        .iter_mut()
        .find(|v| {
            v["application"] == app
                && v["owner"] == owner
                && v["channel"] == channel
                && v["status"] == "sent"
                && num(&v["until"]) > at
                && num(&v["attempts"]) < ATTEMPTS
        })?;
    let mac = protected(
        key,
        json!([
            "code",
            row["id"],
            app,
            owner,
            channel,
            row["commitment"],
            code
        ]),
    );
    row["attempts"] = json!(num(&row["attempts"]) + 1);
    if !bool::from(mac.as_bytes().ct_eq(text(&row["mac"]).as_bytes())) {
        if num(&row["attempts"]) == ATTEMPTS {
            row["mac"] = V::Null;
            row["status"] = json!("locked");
        }
        return None;
    }
    row["mac"] = V::Null;
    row["status"] = json!("used");
    Some(
        json!({"channel":channel,"challengeId":row["id"],"commitment":row["commitment"],"verifiedAt":iso(at),"challengeExpiresAt":iso(num(&row["until"]))}),
    )
}

pub fn confirm(r: &Request) -> Result<V> {
    let app = text(&r.input["applicationId"]);
    let owner = text(&r.user["id"]);
    let code = text(&r.input["code"]);
    require(
        !app.is_empty()
            && !owner.is_empty()
            && code.len() == 8
            && code.bytes().all(|v| v.is_ascii_digit())
            && r.input == json!({"applicationId":app,"code":code}),
        "Enter the eight-digit receipt code.",
    )?;
    let key = secret(r)?;
    // Incorrect guesses must commit the counter and consume the passkey approval.
    r.store
        .update(|db| {
            r.authorize(db)?;
            let channel = crate::market::contact_type(db, owner, app)?;
            let Some(evidence) = redeem(db, &key, owner, app, &channel, code, millis()) else {
                return Ok(None);
            };
            crate::market::received(db, owner, app, &evidence).map(Some)
        })?
        .ok_or_else(|| err(422, "Invalid, expired or already used receipt code."))
}

pub fn configured() -> bool {
    adapter().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(at: i64) -> V {
        let mac = protected(
            "key",
            json!([
                "code",
                "id",
                "app",
                "user",
                "EmailReceipt",
                "digest",
                "01342017"
            ]),
        );
        json!({"owner":"user","application":"app","id":"id","channel":"EmailReceipt","commitment":"digest","destination":"opaque","network":"local",
            "at":at,"until":at+10*MINUTE,"mac":mac,"attempts":0,"status":"sent"})
    }
    #[test]
    fn channel_format() {
        assert!(valid("EmailReceipt", "first.last+1@example.org"));
        assert!(valid("WhatsAppReceipt", "+14155550129"));
        assert!(valid("SmsReceipt", "+14155550129"));
        assert!(valid("PostalReceipt", "7 Rue d’Essai, Québec, CA"));
        assert!(!valid("SmsReceipt", "+04155550129"));
        assert!(!valid(
            "EmailReceipt",
            "hello@example.org\r\nBcc: other@example.org"
        ));
        assert!(!valid("PostalReceipt", "Box 314\nmore"));
        assert!(!valid("Other", "+14155550129"));
    }
    #[test]
    fn challenge_bound_to_delivery_and_consumed() {
        let mut db = json!({});
        reserve(&mut db, row(100), 100).unwrap();
        let mut attempt =
            |who, app, channel, t| redeem(&mut db, "key", who, app, channel, "01342017", t);
        assert!(attempt("user", "app", "EmailReceipt", 100 + 10 * MINUTE).is_none());
        assert!(attempt("user", "app", "SmsReceipt", 110).is_none());
        assert!(attempt("other", "app", "EmailReceipt", 110).is_none());
        assert!(attempt("user", "other", "EmailReceipt", 110).is_none());
        let e = attempt("user", "app", "EmailReceipt", 110).unwrap();
        assert_eq!(e["commitment"], "digest");
        assert_eq!(e["verifiedAt"], iso(110));
        assert!(!e.to_string().contains("01342017"));
        assert!(attempt("user", "app", "EmailReceipt", 111).is_none());
    }
    #[test]
    fn throttle_supersession_and_lockout() {
        let mut db = json!({});
        reserve(&mut db, row(100), 100).unwrap();
        assert_eq!(reserve(&mut db, row(105), 105).unwrap_err().status, 429);
        for _ in 0..ATTEMPTS {
            assert!(redeem(
                &mut db,
                "key",
                "user",
                "app",
                "EmailReceipt",
                "77777777",
                110
            )
            .is_none());
        }
        assert!(redeem(
            &mut db,
            "key",
            "user",
            "app",
            "EmailReceipt",
            "01342017",
            111
        )
        .is_none());
        for n in 1..=2 {
            let t = 100 + n * MINUTE;
            reserve(&mut db, row(t), t).unwrap();
        }
        assert_eq!(db["contactChallenges"][1]["status"], "superseded");
        assert_eq!(
            reserve(&mut db, row(4 * MINUTE), 4 * MINUTE)
                .unwrap_err()
                .status,
            429
        );
        assert!(reserve(&mut db, row(2 * DAY), 2 * DAY).is_ok());
        assert_eq!(arr(&db["contactChallenges"]).len(), 1);
    }
    #[test]
    #[cfg(unix)]
    fn adapter_stdin_only_and_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("private executable");
        fs::write(
            &path,
            r#"#!/bin/sh
read -r line
test "$#" = 0 && test "$line" = '{"code":"00000001"}' && test -z "$HOME"
"#,
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(deliver(&path, &json!({"code":"00000001"})).is_ok());
        assert_eq!(
            deliver(&path, &json!({"code":"00000002"}))
                .unwrap_err()
                .status,
            503
        );
    }
}
