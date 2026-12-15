//! Realm-scoped custody registry. External key shares never enter this process.
use crate::{
    common::*,
    disbursement,
    governance::{actors_at, epoch},
    marketpay, orchard,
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
    v["status"] == "active" && current(db, v)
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
fn view(db: &V, v: &V) -> V {
    let mut out = omit(v, &["proofs", "appointments"]);
    if matches!(text(&v["status"]), "active" | "pending") && !current(db, v) {
        out["status"] = json!("frozen");
        out["reason"] = json!("Signer appointment or constitution changed.")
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
    let vaults = summaries(db, user);
    let revenues = arr(&db["vaultRevenue"])
        .iter()
        .filter(|entry| vaults.iter().any(|v| v["id"] == entry["vault"]))
        .collect::<Vec<_>>();
    let observer = disbursement::observer_ready();
    let tip = if observer && !vaults.is_empty() {
        crate::zebra::chain_tip().ok()
    } else {
        None
    };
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
            view(db, old)["status"] == "frozen" && old["purpose"] == f["purpose"],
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
        if op == "freeze" {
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
            let enough = old.as_ref().is_none_or(|p| {
                arr(&v["succession"])
                    .iter()
                    .filter(|s| is_signer(db, p, text(s)))
                    .count() as i64
                    >= num(&p["threshold"])
            });
            if enough && arr(&v["approvals"]).len() == arr(&v["signers"]).len() {
                if let Some(prior) = old {
                    let prev = db[TABLE]
                        .as_array_mut()
                        .unwrap()
                        .iter_mut()
                        .find(|p| p["id"] == prior["id"])
                        .ok_or_else(unavailable)?;
                    prev["status"] = json!("retired");
                    prev["successor"] = json!(id);
                }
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
