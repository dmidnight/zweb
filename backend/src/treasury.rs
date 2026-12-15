//! Realm-scoped custody registry. External key shares never enter this process.
use crate::{
    common::*,
    disbursement,
    governance::{actors_at, epoch},
    marketpay, orchard, zebra,
};
use std::{collections::HashSet, os::unix::fs::PermissionsExt};
const TABLE: &str = "providerVaults";
const ROLES: [&str; 4] = ["owner", "custodian", "board", "director"];
fn unavailable() -> Error {
    err(404, "Vault or appointment unavailable.")
}
fn governance<'a>(db: &'a V, realm: &str) -> Result<&'a V> {
    find(&db["organizations"], "realm", realm)
        .map(|b| &b["state"]["governance"])
        .filter(|g| g["formed"] == true)
        .ok_or_else(unavailable)
}
fn roster(g: &V) -> Vec<V> {
    arr(&actors_at(g, &now()))
        .iter()
        .filter(|p| {
            p["kind"] == "person"
                && !text(&p["controller"]).is_empty()
                && ROLES.iter().any(|role| has(&p["roles"], role))
        })
        .cloned()
        .collect()
}
fn member<'a>(people: &'a [V], user: &str) -> Result<&'a V> {
    people
        .iter()
        .find(|p| p["id"] == user)
        .ok_or_else(unavailable)
}
fn appointment(g: &V, p: &V) -> V {
    let role = ROLES.iter().find(|role| has(&p["roles"], role)).unwrap();
    json!({"user":p["id"],"role":role,"controller":p["controller"],"epoch":epoch(g,text(&p["id"]),role)})
}
fn appointments(g: &V, signers: &V) -> Result<V> {
    let roster = roster(g);
    let mut seen = HashSet::new();
    let mut names = vec![];
    for id in arr(signers) {
        let person = member(&roster, text(id))?;
        require(
            seen.insert(person["controller"].clone()),
            "Choose independent controllers.",
        )?;
        names.push(appointment(g, person))
    }
    Ok(V::Array(names))
}
pub fn vault<'a>(db: &'a V, realm: &str, vault_id: &str) -> Result<&'a V> {
    find(&db[TABLE], "id", vault_id)
        .filter(|v| v["realm"] == realm)
        .ok_or_else(unavailable)
}
pub fn is_signer(db: &V, v: &V, user: &str) -> bool {
    let Ok(g) = governance(db, text(&v["realm"])) else {
        return false;
    };
    member(&roster(g), user).is_ok_and(|p| arr(&v["appointments"]).contains(&appointment(g, p)))
}
fn current(db: &V, v: &V) -> bool {
    governance(db, text(&v["realm"])).is_ok_and(|g| {
        g["version"] == v["constitution"]
            && appointments(g, &v["signers"]).is_ok_and(|a| a == v["appointments"])
    })
}
pub fn active(db: &V, v: &V) -> bool {
    v["status"] == "active" && current(db, v) && has_closure(db, v)
}
// Prior versions activated successors on votes alone. Do not grandfather
// those records as evidence of migration.
fn has_closure(db: &V, v: &V) -> bool {
    if v["predecessor"].is_null() {
        return true;
    }
    let Ok(old) = vault(db, text(&v["realm"]), text(&v["predecessor"])) else {
        return false;
    };
    let proof = &old["closure"];
    let st = &proof["statement"];
    old["status"] == "retired"
        && old["successor"] == v["id"]
        && st["profile"] == "zweb.vault.closure/1"
        && st["predecessor"] == old["id"]
        && st["successor"] == v["id"]
        && st["realm"] == v["realm"]
        && st["oldDigest"] == old["digest"]
        && st["newDigest"] == v["digest"]
        && st["remaining"] == "0"
        && verify_es256(
            &v["closureObserver"],
            canonical(st).as_bytes(),
            text(&proof["signature"]),
        )
}
pub fn beneficiary(db: &V, realm: &str, id: &str) -> Result<V> {
    let v = vault(db, realm, id)?;
    check(
        active(db, v) && v["purpose"] == "revenue",
        409,
        "Choose an active revenue vault.",
    )?;
    Ok(json!({"id":id,"receiver":v["receiver"]}))
}
// A policy transition can authorize a narrowly scoped sweep. It cannot
// authorize ordinary payments or establish that the old balance is empty.
fn ready(db: &V, old: &V, next: &V) -> bool {
    next["status"] == "pending"
        && next["predecessor"] == old["id"]
        && next["oldDigest"] == old["digest"]
        && next["realm"] == old["realm"]
        && next["purpose"] == old["purpose"]
        && old["activatedAt"].is_string()
        && old["status"] == "frozen"
        && old["receiver"] != next["receiver"]
        && old["groupKey"] != next["groupKey"]
        && old["address"] != next["address"]
        && current(db, next)
        && arr(&next["signers"])
            .iter()
            .all(|s| has(&next["approvals"], text(s)))
        && arr(&old["signers"])
            .iter()
            .filter(|s| has(&next["succession"], text(s)) && is_signer(db, old, text(s)))
            .count() as i64
            >= num(&old["threshold"])
}

pub fn sweep_target<'a>(db: &'a V, old: &V, recipient: &V) -> Result<&'a V> {
    arr(&db[TABLE])
        .iter()
        .find(|next| {
            next["address"] == *recipient
                && ready(db, old, next)
                && provisioned(next)
                && disbursement::observer().is_some_and(|key| key == next["closureObserver"])
        })
        .ok_or_else(|| {
            err(
                409,
                "Only migration to the authorized successor is available.",
            )
        })
}

fn closure(db: &V, old: &V, next: &V, height: i64) -> Result<V> {
    check(
        ready(db, old, next),
        409,
        "Review successor enrollment and current predecessor quorum.",
    )?;
    check(
        height > 0,
        409,
        "A synchronized observer and Zcash node are required.",
    )?;
    let mut history = vec![];
    let mut balance = 0_i128;
    for order in arr(&db["marketOrders"])
        .iter()
        .filter(|o| o["vault"] == old["receiver"])
    {
        let invoice = &order["order"];
        check(
            invoice["status"] == "paid"
                || (invoice["status"] == "open"
                    && invoice["transaction"].is_null()
                    && parse_time(&invoice["expiresAt"]) > 0
                    && parse_time(&invoice["expiresAt"]) <= millis()),
            409,
            "Resolve pending or unexpired invoices for the original vault.",
        )?;
        history.push(json!(["invoice", hash(order)]));
    }
    let amount = |x: &V| {
        text(x)
            .parse::<u64>()
            .map(i128::from)
            .map_err(|_| err(409, "Invalid vault amount."))
    };
    for entry in arr(&db["vaultRevenue"])
        .iter()
        .filter(|e| e["vault"] == old["id"])
    {
        balance += amount(&entry["amount"])?;
        history.push(json!(["revenue", hash(entry)]));
    }
    // A previous migration also credited this vault. Count those funds once.
    for spend in arr(&db["treasurySpends"])
        .iter()
        .filter(|s| s["migration"] == old["id"] && s["status"] == "settled")
    {
        balance += amount(&spend["package"]["amount"])?;
        history.push(json!(["inbound", hash(spend)]));
    }
    let mut sweeps = vec![];
    for spend in arr(&db["treasurySpends"])
        .iter()
        .filter(|s| s["package"]["vault"] == old["id"])
    {
        history.push(json!(["spend", hash(spend)]));
        match text(&spend["status"]) {
            "cancelled" => continue,
            "settled" => {}
            _ => {
                return Err(err(
                    409,
                    "Cancel pending requests and reconcile every exported transfer first.",
                ))
            }
        }
        let package = &spend["package"];
        let receipt = &spend["receipt"];
        check(
            package["realm"] == old["realm"]
                && package["policyDigest"] == old["digest"]
                && package["vaultFingerprint"] == old["receiver"]
                && package["groupKey"] == old["groupKey"]
                && spend["digest"] == hash(package)
                && disbursement::evidence(spend, receipt)?
                    == omit(receipt, &["chain", "signature"])
                && receipt["chain"]["transaction"] == receipt["transaction"]
                && num(&receipt["chain"]["confirmations"]) >= 10
                && num(&receipt["chain"]["height"]) <= height - 9,
            409,
            "Reconcile invalid or stale payment evidence.",
        )?;
        balance -= amount(&package["amount"])? + amount(&receipt["fee"])?;
        check(
            spend["migration"].is_null() || spend["migration"] == next["id"],
            409,
            "Funds moved to a different successor. Investigate custody before proceeding.",
        )?;
        if spend["migration"] == next["id"] {
            check(
                package["recipient"] == next["address"]
                    && spend["observer"] == next["closureObserver"],
                409,
                "Check the signed migration settlement.",
            )?;
            sweeps.push(receipt["transaction"].clone());
        }
    }
    check(
        balance <= 0,
        409,
        "Sweep remaining recorded proceeds to the successor before closure.",
    )?;
    Ok(
        json!({"profile":"zweb.vault.closure/1","realm":old["realm"],"predecessor":old["id"],"successor":next["id"],
        "oldDigest":old["digest"],"newDigest":next["digest"],"ledgerDigest":hash(&json!(history)),
        "height":height,"remaining":"0","sweeps":sweeps}),
    )
}

fn validate_closure(db: &V, user: &str, f: &V) -> Result<()> {
    let next = find(&db[TABLE], "id", text(&f["id"])).ok_or_else(unavailable)?;
    let realm = text(&next["realm"]);
    let people = roster(governance(db, realm)?);
    check(
        has(&member(&people, user)?["roles"], "owner"),
        403,
        "Owner required.",
    )?;
    let old = vault(db, realm, text(&next["predecessor"]))?;
    let statement = closure(db, old, next, num(&f["statement"]["height"]))?;
    check(
        f["digest"] == next["digest"]
            && f["statement"] == statement
            && provisioned(next)
            && disbursement::observer().is_some_and(|key| key == next["closureObserver"])
            && verify_es256(
                &next["closureObserver"],
                canonical(&statement).as_bytes(),
                text(&f["signature"]),
            ),
        409,
        "Closure changed or unverified. Obtain a fresh signed statement.",
    )?;
    Ok(())
}

fn confirm_chain(f: &V) -> Result<()> {
    let statement = &f["statement"];
    let height = num(&statement["height"]);
    for tx in arr(&statement["sweeps"]) {
        let chain = zebra::confirmed_spend(text(tx))?;
        check(
            num(&chain["height"]) <= height - 9,
            409,
            "Recheck migration depth at observation.",
        )?;
    }
    let tip = zebra::chain_tip()?;
    check(
        (tip - 2..=tip).contains(&height),
        409,
        "Obtain a current closure observation.",
    )
}
fn view(db: &V, v: &V) -> V {
    let mut out = omit(v, &["proofs", "appointments"]);
    if matches!(text(&v["status"]), "active" | "pending") && !current(db, v) {
        out["status"] = json!("frozen");
        out["reason"] = json!("Signer appointment or constitution changed.")
    }
    if v["status"] == "active" && !has_closure(db, v) {
        out["status"] = json!("frozen");
        out["reason"] = json!("Missing predecessor closure. Verify prior custody independently.");
    }
    if let Some(old) = find(&db[TABLE], "id", text(&v["predecessor"])) {
        out["migrationReady"] = json!(ready(db, old, v));
    }
    out
}
pub fn summaries(db: &V, user: &str) -> Vec<V> {
    arr(&db[TABLE])
        .iter()
        .filter(|v| {
            governance(db, text(&v["realm"])).is_ok_and(|g| member(&roster(g), user).is_ok())
        })
        .map(|v| view(db, v))
        .collect()
}
fn status(db: &V, user: &str) -> V {
    let orgs=arr(&db["organizations"]).iter().filter_map(|b|{
        let g=governance(db,text(&b["realm"])).ok()?;
        let people=roster(g);
        let me=member(&people,user).ok()?;
        let members=people.iter().map(|p|json!({"id":p["id"],"name":p["name"],"roles":p["roles"]})).collect::<Vec<_>>();
        Some(json!({"realm":b["realm"],"name":g["name"],"owner":has(&me["roles"],"owner"),"members":members}))
    }).collect::<Vec<_>>();
    let mut vaults = summaries(db, user);
    let observer = disbursement::observer_ready();
    let tip = if observer && !vaults.is_empty() {
        crate::zebra::chain_tip().ok()
    } else {
        None
    };
    for next in vaults.iter_mut().filter(|v| v["migrationReady"] == true) {
        if let Ok(old) = vault(db, text(&next["realm"]), text(&next["predecessor"])) {
            let Some(policy) = find(&db[TABLE], "id", text(&next["id"])) else {
                continue;
            };
            match closure(db, old, policy, tip.unwrap_or(0)) {
                Ok(statement) => {
                    next["closureDigest"] = json!(hash(&statement));
                    next["closureStatement"] = statement;
                }
                Err(e) => next["closureBlock"] = json!(e.message),
            }
        }
    }
    let revenues = arr(&db["vaultRevenue"])
        .iter()
        .filter(|entry| vaults.iter().any(|v| v["id"] == entry["vault"]))
        .collect::<Vec<_>>();
    json!({"currentUser":user,"organizations":orgs,"vaults":vaults,"revenues":revenues,"payments":disbursement::payments(db,user),"observerReady":observer,"chainHeight":tip})
}
pub fn income(db: &mut V, beneficiary: &V, id: &str, receipt: &V) -> Result<()> {
    check(
        receipt["market"]["vault"] == beneficiary["receiver"]
            && beneficiary["receiver"].is_string()
            && receipt["market"]["id"] == id
            && receipt["market"]["kind"] == "purchase",
        409,
        "Settlement beneficiary mismatch.",
    )?;
    let vault = &beneficiary["id"];
    check(
        find(&db[TABLE], "id", text(vault))
            .is_some_and(|v| v["receiver"] == beneficiary["receiver"]),
        409,
        "Unknown original beneficiary.",
    )?;
    check(
        !arr(&db["vaultRevenue"]).iter().any(|e| {
            e["transaction"] == receipt["transaction"] || e["invoice"] == receipt["invoice"]
        }),
        409,
        "Duplicate settlement.",
    )?;
    push(
        &mut db["vaultRevenue"],
        json!({"vault":vault,"kind":"purchase","id":id,"invoice":receipt["invoice"],"transaction":receipt["transaction"],"amount":receipt["amount"],"at":now(),"confirmations":receipt["confirmations"]}),
    );
    Ok(())
}
// This independent public manifest prevents a tenant from registering another
// provider's advertised fingerprint. Only the receiver process can scan notes.
fn provisioned(f: &V) -> bool {
    let Some(path) = std::env::var_os("ZWEB_VAULT_REGISTRY_FILE").map(PathBuf::from) else {
        return false;
    };
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    if !path.is_absolute()
        || !meta.is_file()
        || meta.permissions().mode() & 0o022 != 0
        || meta.len() > 1048576
    {
        return false;
    }
    let Some(reg) = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<V>(&b).ok())
    else {
        return false;
    };
    let entry = &reg[text(&f["receiver"])];
    let sorted = |s: &V| {
        let mut ids = arr(s)
            .iter()
            .map(|x| text(x).to_string())
            .collect::<Vec<_>>();
        ids.sort();
        ids
    };
    entry["groupKey"] == f["groupKey"]
        && entry["realm"] == f["realm"]
        && entry["threshold"] == f["threshold"]
        && sorted(&entry["signers"]) == sorted(&f["signers"])
}
fn registration(db: &V, user: &str, f: &V) -> Result<V> {
    let realm = text(&f["realm"]);
    let g = governance(db, realm)?;
    check(
        has(&member(&roster(g), user)?["roles"], "owner"),
        403,
        "Owner required.",
    )?;
    let signers = &f["signers"];
    let n = arr(signers).len();
    let key = text(&f["groupKey"]);
    let name = text(&f["name"]);
    let max = text(&f["dailyLimit"]);
    require(
        f.as_object().is_some_and(|m| {
            m.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "realm"
                        | "name"
                        | "purpose"
                        | "receiver"
                        | "groupKey"
                        | "threshold"
                        | "dailyLimit"
                        | "signers"
                        | "predecessor"
                )
            })
        }) && !name.is_empty()
            && name.trim() == name
            && name.len() <= 128
            && !name.chars().any(char::is_control)
            && matches!(
                text(&f["purpose"]),
                "revenue" | "operating" | "reserves" | "payroll" | "agent" | "emergency"
            )
            && (2..=16).contains(&n)
            && (2..=n as i64).contains(&num(&f["threshold"]))
            && orchard::valid_vault(text(&f["receiver"]))
            && orchard::valid_vault(key)
            && !key.bytes().all(|b| b == b'0')
            && max
                .parse::<u64>()
                .is_ok_and(|v| (1..=2_100_000_000_000_000).contains(&v) && v.to_string() == max),
        "Invalid vault policy or amount.",
    )?;
    let roles = appointments(g, signers)?;
    if !f["predecessor"].is_null() {
        let old = vault(db, realm, text(&f["predecessor"]))?;
        check(
            view(db, old)["status"] == "frozen"
                && old["purpose"] == f["purpose"]
                && old["activatedAt"].is_string()
                && !arr(&db[TABLE]).iter().any(|v| {
                    v["predecessor"] == old["id"] && v["status"] == "pending" && current(db, v)
                }),
            409,
            "Freeze the prior vault of this purpose before replacement.",
        )?;
    }
    check(
        !arr(&db[TABLE])
            .iter()
            .any(|v| v["receiver"] == f["receiver"] || v["groupKey"] == f["groupKey"]),
        409,
        "Use fresh independent keys for each vault.",
    )?;
    check(
        provisioned(f),
        409,
        "The operator must provision this policy and receiving key first.",
    )?;
    Ok(merge(
        f,
        &json!({"profile":"zweb.vault/1","constitution":g["version"],"appointments":roles,"creator":user}),
    ))
}
fn update(db: &mut V, user: &str, op: &str, f: &V, proof: V, address: Option<&str>) -> Result<V> {
    let id = if op == "create" {
        let mut policy = registration(db, user, f)?;
        let id = uuid();
        policy["id"] = json!(id);
        policy["createdAt"] = json!(now());
        policy["address"] = json!(address.ok_or_else(unavailable)?);
        if policy["predecessor"].is_string() {
            let old = vault(db, text(&policy["realm"]), text(&policy["predecessor"]))?;
            check(
                old["address"] != policy["address"],
                409,
                "Use a new receiving address.",
            )?;
            policy["oldDigest"] = old["digest"].clone();
            policy["closureObserver"] = disbursement::observer()
                .ok_or_else(|| err(409, "Pin an independent observer before succession."))?;
        }
        if policy["predecessor"].is_string() {
            // Atomically cancel stale candidates so a temporary appointment
            // cannot later revive an older route alongside this one.
            for other in
                db[TABLE].as_array_mut().unwrap().iter_mut().filter(|p| {
                    p["predecessor"] == policy["predecessor"] && p["status"] == "pending"
                })
            {
                other["status"] = json!("frozen");
                other["reason"] = json!("Obsolete successor proposal.");
                other["frozenAt"] = json!(now());
            }
            let old = db[TABLE]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|p| p["id"] == policy["predecessor"])
                .ok_or_else(unavailable)?;
            if old["status"] == "active" {
                old["status"] = json!("frozen");
                old["reason"] = json!("Change of custody, succession proposed.");
                old["frozenAt"] = json!(now());
            }
        }
        let digest = hash(&policy);
        push(
            &mut db[TABLE],
            merge(
                &policy,
                &json!({"digest":digest,"status":"pending","approvals":[],"succession":[],"proofs":[proof]}),
            ),
        );
        id
    } else {
        let id = text(&f["id"]);
        let rows = arr(&db[TABLE]);
        let idx = rows
            .iter()
            .position(|v| v["id"] == id)
            .ok_or_else(unavailable)?;
        let mut v = rows[idx].clone();
        let g = governance(db, text(&v["realm"]))?;
        let people = roster(g);
        let actor = member(&people, user)?;
        check(f["digest"] == v["digest"], 409, "Stale policy.")?;
        if op == "close" {
            validate_closure(db, user, f)?;
            let prior = db[TABLE]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|p| p["id"] == v["predecessor"])
                .ok_or_else(unavailable)?;
            prior["status"] = json!("retired");
            prior["successor"] = json!(id);
            prior["retiredAt"] = json!(now());
            prior["closure"] = json!({"statement":f["statement"],"signature":f["signature"]});
            v["status"] = json!("active");
            v["activatedAt"] = json!(now());
        } else if op == "freeze" {
            check(
                has(&actor["roles"], "owner") || is_signer(db, &v, user),
                403,
                "Signer or owner required.",
            )?;
            check(
                matches!(text(&v["status"]), "active" | "pending"),
                409,
                "Already closed.",
            )?;
            let reason = text(&f["reason"]);
            require(
                !reason.trim().is_empty() && reason.len() <= 500,
                "Provide a reason.",
            )?;
            v["status"] = json!("frozen");
            v["reason"] = json!(reason);
            v["frozenAt"] = json!(now())
        } else {
            check(
                v["status"] == "pending" && current(db, &v) && provisioned(&v),
                409,
                "Vault cannot be activated. Review the current roster and policy.",
            )?;
            let old = if v["predecessor"].is_string() {
                let previous = vault(db, text(&v["realm"]), text(&v["predecessor"]))?;
                check(
                    view(db, previous)["status"] == "frozen",
                    409,
                    "Predecessor already replaced.",
                )?;
                Some(previous.clone())
            } else {
                None
            };
            let field = match op {
                "approve" if is_signer(db, &v, user) => "approvals",
                "succeed" if old.as_ref().is_some_and(|p| is_signer(db, p, user)) => "succession",
                _ => return Err(err(403, "Signer not authorized.")),
            };
            check(!has(&v[field], user), 409, "Already approved.")?;
            push(&mut v[field], json!(user));
            if old.is_none() && arr(&v["approvals"]).len() == arr(&v["signers"]).len() {
                v["status"] = json!("active");
                v["activatedAt"] = json!(now());
            }
        }
        push(&mut v["proofs"], proof);
        db[TABLE][idx] = v;
        id.to_owned()
    };
    Ok(json!({"vault":view(db,find(&db[TABLE],"id",&id).ok_or_else(unavailable)?)}))
}
pub fn handle(r: &Request) -> Result<V> {
    let op = r
        .path
        .strip_prefix("/api/treasury/")
        .ok_or_else(unavailable)?;
    if let Some(action) = op.strip_prefix("spend/") {
        return disbursement::handle(r, action);
    }
    let mut db = r.store.read()?;
    let user = r.check_user(&db)?;
    let uid = text(&user["id"]);
    if op == "status" {
        return Ok(status(&db, uid));
    }
    r.authorize(&mut db)?;
    let f = &r.input;
    if op == "close" {
        validate_closure(&db, uid, f)?;
        confirm_chain(f)?;
    }
    let address = if op == "create" {
        registration(&db, uid, f)?;
        Some(marketpay::probe(text(&f["receiver"]))?)
    } else {
        None
    };
    drop(db);
    r.store.update(|db| {
        let proof = r.authorize(db)?;
        update(db, uid, op, f, proof, address.as_deref())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn setup() -> (V, V, V) {
        let people = json!([{"id":"a","kind":"person","roles":["owner"],"controller":"owner"},{"id":"b","kind":"person","roles":["custodian"],"controller":"second"},{"id":"c","kind":"person","roles":["director"],"controller":"third"}]);
        let g = json!({"formed":true,"actors":people,"version":2});
        let db = json!({"organizations":[{"realm":"r","state":{"governance":g}}]});
        let old = json!({"id":"old","status":"frozen","activatedAt":now(),"realm":"r","purpose":"revenue","signers":["a","b"],"threshold":2,"digest":"d1",
            "appointments":appointments(&g,&json!(["a","b"])).unwrap(),"receiver":"rx1","groupKey":"g1","address":"a1"});
        let next = json!({"id":"next","realm":"r","purpose":"revenue","status":"pending","predecessor":"old","signers":["a","c"],"threshold":2,
            "appointments":appointments(&g,&json!(["a","c"])).unwrap(),"receiver":"rx2","groupKey":"g2","address":"a2","approvals":["a","c"],"succession":["a","b"],"oldDigest":"d1","digest":"d2","constitution":2});
        (db, old, next)
    }
    #[test]
    fn former_officers_and_legacy_successors_cannot_activate() {
        let (mut db, old, mut next) = setup();
        assert!(ready(&db, &old, &next));
        assert!(!ready(&db, &old, &merge(&next, &json!({"groupKey":"g1"}))));
        assert!(!ready(
            &db,
            &old,
            &merge(&next, &json!({"approvals":["a"]}))
        ));
        db["organizations"][0]["state"]["governance"]["epochs"]
            [canonical(&json!(["b", "custodian"]))] = json!(1);
        assert!(!ready(&db, &old, &next));
        next["status"] = json!("active");
        assert!(!active(&db, &next));
        assert_eq!(view(&db, &next)["status"], "frozen");
    }
    #[test]
    fn closure_requires_drain_and_reconciliation() {
        let (mut db, old, next) = setup();
        let receipt = closure(&db, &old, &next, 4_000_000).unwrap();
        assert_eq!(receipt["sweeps"], json!([]));
        db["marketOrders"] = json!([{"vault":"rx1","order":{"status":"pending"}}]);
        assert!(closure(&db, &old, &next, 4_000_000).is_err());
        db["marketOrders"] = json!([]);
        db["treasurySpends"] = json!([{"package":{"vault":"old"},"status":"exported"}]);
        assert!(closure(&db, &old, &next, 4_000_000).is_err());
        db["treasurySpends"][0]["status"] = json!("cancelled");
        assert_ne!(
            closure(&db, &old, &next, 4_000_000).unwrap()["ledgerDigest"],
            receipt["ledgerDigest"]
        );
        db["vaultRevenue"] = json!([{"vault":"old","amount":"1"}]);
        assert!(closure(&db, &old, &next, 4_000_000).is_err());
    }
}
