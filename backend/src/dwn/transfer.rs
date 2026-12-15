//! A single device approval commits to an ordered hash chain. Only a matching
//! final link makes staged rows visible. Object writes, receipts, the cursor,
//! and publication are all part of the same database transaction.
use super::*;
use crate::{auth::session_key, storage::Objects};
use std::collections::{HashMap, HashSet};

const START: &str = "/api/dwn/transfer/start";
const CANCEL: &str = "/api/dwn/transfer/cancel";
const IDLE: i64 = 60 * 60 * 1000;
const SAFE: i64 = 9_007_199_254_740_991;

fn discard(upload: &V, objects: &mut Objects<'_>) -> Result<()> {
    for row in arr(&upload["rows"]) {
        for key in ["blobRef", "receiptRef"] {
            if let Some(reference) = row[key].as_str() {
                objects.remove(reference)?;
            }
        }
    }
    Ok(())
}

// Reclaim pending objects on the next committed write after logout, session
// revocation, or inactivity, even if that wallet never starts another upload.
pub(crate) fn sweep(db: &mut V, objects: &mut Objects<'_>) -> Result<()> {
    let at = millis();
    let Some(root) = db.as_object_mut() else {
        return Ok(());
    };
    let mut expired = Vec::new();
    if let Some(tenants) = root.get("dwn").and_then(V::as_object) {
        for (user, tenant) in tenants {
            let Some(upload) = arr(&tenant["uploads"]).first() else {
                continue;
            };
            if num(&upload["until"]) <= at
                || !root
                    .get("auth")
                    .and_then(|a| find(&a["sessions"], "hash", text(&upload["session"])))
                    .is_some_and(|s| s["userId"] == user.as_str() && num(&s["expires"]) > at)
            {
                discard(upload, objects)?;
                expired.push(user.clone());
            }
        }
    }
    for user in expired {
        db["dwn"][user]["uploads"] = json!([]);
    }
    Ok(())
}

fn check_space(db: &V, user: &str, origin: &str, bytes: i64) -> Result<()> {
    check(
        used(db, user).checked_add(bytes).is_some_and(|sum| {
            sum <= SAFE && lease::quota(db, user, origin).is_none_or(|limit| sum <= limit)
        }),
        413,
        "Insufficient storage capacity. Renew the lease or remove records.",
    )
}

fn ack(job: &V) -> V {
    let done = job["done"] == true;
    let cursor = num(&job["cursor"]);
    let head = num(&job["base"]) + if done { cursor } else { 0 };
    json!({"transfer":job["transfer"],"cursor":cursor,"done":done,"head":head})
}

fn allowed(job: &V, r: &Request, owner: &V, signer: &Signer) -> Result<()> {
    check(
        job["transfer"] == r.input["transfer"]
            && job["session"] == session_key(r)
            && job["origin"] == r.origin
            && job["authority"] == owner["witnessed"]
            && job["provider"] == hash(&signer.public)
            && num(&job["until"]) > millis(),
        403,
        "Transfer unavailable. Check the active wallet and approve again.",
    )
}

fn begin(
    db: &mut V,
    objects: &mut Objects<'_>,
    r: &Request,
    owner: &V,
    signer: &Signer,
) -> Result<V> {
    let user = text(&owner["id"]);
    let input = &r.input;
    fields(
        input,
        &["transfer", "mode", "root", "count", "bytes", "provider"],
    )?;
    object_id(&input["root"])?;
    let count = num(&input["count"]);
    let bytes = input["bytes"].as_i64().unwrap_or(-1);
    let mode = text(&input["mode"]);
    let base = head(db, user);
    require(
        (1..=SAFE - base).contains(&count)
            && (0..=SAFE).contains(&bytes)
            && match mode {
                "write" => bytes >= count * 48 && bytes <= count.saturating_mul(MAX),
                "delete" => bytes == 0,
                _ => false,
            },
        "Invalid transfer totals.",
    )?;
    check(
        input["provider"] == hash(&signer.public),
        409,
        "Storage provider key changed.",
    )?;
    let proof_id = hash(&json!(r.approval_id));
    let current = &db["dwn"][user]["uploads"][0];
    if current["transfer"] == input["transfer"] {
        allowed(current, r, owner, signer)?;
        check(
            current["digest"] == r.digest && current["proofId"] == proof_id,
            403,
            "Different transfer approval.",
        )?;
        return Ok(ack(current));
    }
    check(
        db["dwn"][user]["transferProofs"]
            .get(text(&input["transfer"]))
            .is_none(),
        409,
        "Transfer already committed.",
    )?;
    let approval = r.authorize(db)?;
    if mode == "write" {
        check_space(db, user, &r.origin, bytes)?;
    }
    let tenant = &mut db["dwn"][user];
    discard(&tenant["uploads"][0], objects)?;
    let job = merge(
        input,
        &json!({"base":base,"session":session_key(r),"authority":owner["witnessed"],
        "origin":r.origin,"until":millis()+IDLE,"next":input["root"],"cursor":0,
        "received":0,"rows":[],"digest":r.digest,"proofId":proof_id,"approval":approval,"done":false}),
    );
    let reply = ack(&job);
    tenant["uploads"] = V::Array(vec![job]);
    Ok(reply)
}

struct Part<'a> {
    changes: Vec<batch::Change<'a>>,
    digest: String,
    bytes: i64,
    mode: &'static str,
}
impl<'a> Part<'a> {
    fn parse(input: &'a V) -> Result<Self> {
        let writing = input.get("write").is_some();
        let mode = if writing { "write" } else { "delete" };
        fields(input, &["transfer", "cursor", "next", mode])?;
        require(
            input.get("next").is_some()
                && input["cursor"]
                    .as_i64()
                    .is_some_and(|n| (0..=SAFE).contains(&n)),
            "Invalid transfer cursor.",
        )?;
        if !input["next"].is_null() {
            object_id(&input["next"])?;
        }
        let changes = batch::changes(&input[mode], writing)?;
        let pairs: Vec<_> = changes
            .iter()
            .map(|c| (&c.id, c.write.map_or(0, |(_, n)| n)))
            .collect();
        let digest = hash(&json!([
            "zweb.drive.part/1",
            input["transfer"],
            mode,
            input["cursor"],
            pairs,
            input["next"]
        ]));
        let bytes = pairs.iter().map(|(_, n)| *n).sum();
        Ok(Self {
            changes,
            digest,
            bytes,
            mode,
        })
    }
}

fn stage(
    tenant: &V,
    job: &mut V,
    part: &Part<'_>,
    signer: &Signer,
    user: &str,
    objects: &mut Objects<'_>,
) -> Result<()> {
    let current: HashMap<_, _> = arr(&tenant["records"])
        .iter()
        .map(|row| (text(&row["id"]), row))
        .collect();
    let staged: HashSet<_> = arr(&job["rows"])
        .iter()
        .map(|row| text(&row["id"]))
        .collect();
    for change in &part.changes {
        let id = change.id.as_str();
        require(
            !staged.contains(id),
            "Repeated record across transfer parts.",
        )?;
        let old = current.get(id);
        if change.write.is_some() {
            check(
                old.is_none(),
                409,
                "Record already exists. Re-encrypt before uploading again.",
            )?;
        } else {
            check(
                old.is_some_and(|row| row["deleted"] != true),
                404,
                "Record not found.",
            )?;
        }
    }
    for (offset, change) in part.changes.iter().enumerate() {
        let id = change.id.as_str();
        let at = now();
        let (bytes, created) = match change.write {
            Some((_, size)) => (size, at.as_str()),
            None => (num(&current[id]["bytes"]), text(&current[id]["createdAt"])),
        };
        let seq = num(&job["base"]) + num(&job["cursor"]) + offset as i64 + 1;
        let mut row = json!({"id":id,"bytes":bytes,"seq":seq,"createdAt":created,"deleted":change.write.is_none()});
        let body = merge(
            &row,
            &json!({"profile":"zweb.storage/1","origin":job["origin"],"at":at,"account":user}),
        );
        let receipt = signer.sign(&body)?;
        row["receiptRef"] = json!(objects.put(&json!({"receipt":receipt}))?);
        if let Some((value, _)) = change.write {
            row["prefix"] = json!(b64(&unb64(&value[..12])?[..8]));
            row["blobRef"] = json!(objects.put(&json!({"ciphertext":value}))?);
        }
        row["transfer"] = job["transfer"].clone();
        push(&mut job["rows"], row);
    }
    Ok(())
}

fn publish(tenant: &mut V, job: &mut V, objects: &mut Objects<'_>) -> Result<()> {
    if job["mode"] == "delete" {
        let retired: HashSet<_> = arr(&job["rows"])
            .iter()
            .map(|row| text(&row["id"]))
            .collect();
        let rows = tenant["records"]
            .as_array_mut()
            .ok_or_else(|| err(409, "Storage history changed."))?;
        for row in rows.iter().filter(|r| retired.contains(text(&r["id"]))) {
            for key in ["blobRef", "receiptRef"] {
                if let Some(reference) = row[key].as_str() {
                    objects.remove(reference)?;
                }
            }
        }
        rows.retain(|r| !retired.contains(text(&r["id"])));
        if let Some(grants) = tenant["grants"].as_array_mut() {
            grants.retain(|g| !retired.contains(text(&g["id"])));
        }
    }
    if let V::Array(rows) = job["rows"].take() {
        for row in rows {
            push(&mut tenant["records"], row);
        }
    }
    tenant["head"] = json!(num(&job["base"]) + num(&job["count"]));
    // Retain just one device proof per approved selection, not a copy per chunk.
    let proof = job["approval"].take();
    let command = json!({"transfer":job["transfer"],"mode":job["mode"],"count":job["count"],
        "bytes":job["bytes"],"root":job["root"],"provider":job["provider"]});
    tenant["transferProofs"][text(&job["transfer"])] = json!({"command":command,"proof":proof});
    job["done"] = json!(true);
    Ok(())
}

fn accept(
    db: &mut V,
    objects: &mut Objects<'_>,
    r: &Request,
    owner: &V,
    signer: &Signer,
    part: &Part<'_>,
) -> Result<V> {
    let user = text(&owner["id"]);
    let current = &db["dwn"][user]["uploads"][0];
    allowed(current, r, owner, signer)?;
    if current["lastDigest"] == part.digest {
        return Ok(ack(current));
    }
    check(
        current["done"] == false && current["base"] == head(db, user),
        409,
        "Storage changed. Sync and approve the transfer again.",
    )?;
    check(
        current["mode"] == part.mode
            && current["cursor"] == r.input["cursor"]
            && current["next"] == part.digest,
        403,
        "Part does not match the approved transfer.",
    )?;
    let cursor = num(&current["cursor"]) + part.changes.len() as i64;
    let received = num(&current["received"]) + part.bytes;
    let done = r.input["next"].is_null();
    let count = num(&current["count"]);
    let bytes = num(&current["bytes"]);
    require(
        cursor <= count
            && done == (cursor == count)
            && received <= bytes
            && (!done || received == bytes),
        "Transfer totals do not match.",
    )?;
    if part.mode == "write" {
        check_space(db, user, &r.origin, bytes)?;
    }
    let tenant = &mut db["dwn"][user];
    let mut job = tenant["uploads"][0].take();
    stage(tenant, &mut job, part, signer, user, objects)?;
    job["cursor"] = json!(cursor);
    job["received"] = json!(received);
    job["lastDigest"] = json!(part.digest);
    job["next"] = r.input["next"].clone();
    job["until"] = json!(millis() + IDLE);
    if done {
        publish(tenant, &mut job, objects)?;
    }
    let reply = ack(&job);
    tenant["uploads"][0] = job;
    Ok(reply)
}

pub(super) fn handle(r: &Request) -> Result<V> {
    let transfer = text(&r.input["transfer"]);
    require(
        transfer.len() == 43 && b64(&unb64(transfer)?) == transfer,
        "Invalid transfer id.",
    )?;
    let path = r.path.as_str();
    if path == CANCEL {
        fields(&r.input, &["transfer"])?;
        return r.store.dwn_tx(true, |db, objects| {
            r.check_user(db)?;
            let user = text(&r.user["id"]);
            let job = &db["dwn"][user]["uploads"][0];
            if job["transfer"] == transfer && job["done"] == false {
                check(
                    job["session"] == session_key(r) && job["origin"] == r.origin,
                    403,
                    "Transfer unavailable.",
                )?;
                discard(job, objects)?;
                db["dwn"][user]["uploads"] = json!([]);
            }
            Ok(json!({"cancelled":true}))
        });
    }
    check(
        matches!(path, START | PART_PATH),
        404,
        "Unknown transfer operation.",
    )?;
    let part = (path == PART_PATH)
        .then(|| Part::parse(&r.input))
        .transpose()?;
    let signer = Signer::load(&r.store)?;
    r.store.dwn_tx(true, |db, objects| {
        let owner = r.check_user(db)?;
        let reply = match part {
            None => begin(db, objects, r, &owner, &signer)?,
            Some(ref p) => accept(db, objects, r, &owner, &signer, p)?,
        };
        r.check_user(db)?;
        Ok(reply)
    })
}
