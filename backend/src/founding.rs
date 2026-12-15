//! Founding packets have no operational authority until the journal publishes
//! their unanimous genesis. The journal's reservation also fences withdrawal.
use crate::{
    common::*,
    formation::{participant, rules, valid_roster},
    journal, kernel,
};
const DAY: i64 = 86_400_000;

fn fields(input: &V) -> Result<V> {
    let mut terms = json!({});
    for (key, min, max) in [("name", 3, 90), ("mission", 3, 500), ("appendix", 0, 4000)] {
        let s = if key == "appendix" && input[key].is_null() {
            ""
        } else {
            input[key]
                .as_str()
                .ok_or_else(|| err(422, "Invalid agreement text."))?
        };
        require(
            s.trim().encode_utf16().count() >= min && s.encode_utf16().count() <= max,
            &format!("Expected {min}–{max} characters."),
        )?;
        terms[key] = json!(s.trim());
    }
    Ok(terms)
}
fn available(item: &V) -> bool {
    parse_time(&item["expiresAt"]) > millis()
}
fn enrolled(d: &V, id: &str) -> bool {
    find(&d["packet"]["participants"], "id", id).is_some()
}
fn receipt<'a>(db: &'a V, id: &str) -> Option<&'a V> {
    find(&db["organizations"], "realm", id)
        .map(|b| &b["events"][0]["digest"])
        .filter(|v| v.is_string())
}
fn status(db: &V, d: &V) -> &'static str {
    let id = text(&d["packet"]["id"]);
    if receipt(db, id).is_some() {
        "active"
    } else if find(&db["journalPending"], "realm", id)
        .is_some_and(|row| !row["book"].is_null() || num(&row["until"]) > millis())
    {
        "committing"
    } else {
        "draft"
    }
}
fn eligible(d: &V) -> bool {
    let p = &d["packet"];
    available(p)
        && valid_roster(p)
        && arr(&p["participants"])
            .iter()
            .all(|m| find(&d["consents"], "actor", text(&m["id"])).is_some())
}
fn present(db: &V, d: &V, seat: Option<&V>) -> V {
    let p = &d["packet"];
    let state = status(db, d);
    let actors: Vec<_> = arr(&d["consents"]).iter().map(|c| &c["actor"]).collect();
    let invites: Vec<_> = arr(&d["invitations"])
        .iter()
        .filter(|i| seat.is_none() && state != "active" && available(i))
        .collect();
    let mut output = merge(
        p,
        &json!({"packet":p,"digest":hash(p),"realm":p["id"],"status":state,
        "consents":actors,"invitations":invites,"canActivate":state=="committing"||(state=="draft"&&eligible(d))}),
    );
    if let Some(s) = seat {
        output["seat"] = s.clone()
    }
    if let Some(r) = receipt(db, text(&p["id"])) {
        output["receipt"] = r.clone()
    }
    output
}
fn locate(db: &V, id: &str, user: &V) -> Result<usize> {
    arr(&db["founding"])
        .iter()
        .position(|d| d["packet"]["id"] == id && enrolled(d, text(&user["id"])))
        .ok_or_else(|| err(404, "Agreement unavailable."))
}
fn resolve(db: &V, code: &V) -> Result<(usize, V)> {
    let raw = text(code);
    require(
        raw.len() == 43
            && raw
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
        "Invalid invitation.",
    )?;
    let digest = hash(code);
    for (i, d) in arr(&db["founding"]).iter().enumerate() {
        if let Some(inv) = find(&d["invitations"], "tokenHash", &digest) {
            if available(inv) && available(&d["packet"]) && status(db, d) == "draft" {
                return Ok((i, inv.clone()));
            }
        }
    }
    Err(err(404, "Invitation unavailable."))
}
fn revise(d: &mut V, changes: &V) {
    let mut p = merge(&d["packet"], changes);
    p["revision"] = json!(num(&p["revision"]) + 1);
    p["nonce"] = json!(token(32));
    p["expiresAt"] = json!(iso(millis() + 14 * DAY));
    p["rules"] = rules(&p["mission"]);
    d["packet"] = p;
    d["consents"] = json!([]);
}
fn shape(op: &str, input: &V) -> Result<()> {
    let allowed: &[&str] = match op {
        "list" => &[],
        "preview" => &["token"],
        "create" => &["name", "mission", "appendix", "collective"],
        "revise" => &["id", "digest", "name", "mission", "appendix"],
        "invite" => &["id", "digest", "seat"],
        "join" => &["token", "digest"],
        "remove" => &["id", "digest", "userId"],
        "revoke" => &["id", "digest", "tokenHash"],
        "consent" | "withdraw" | "activate" => &["id", "digest"],
        _ => return Err(err(404, "Unknown founding command.")),
    };
    require(
        input
            .as_object()
            .is_some_and(|obj| obj.keys().all(|k| allowed.contains(&k.as_str()))),
        "Unknown field.",
    )
}
fn identity(r: &Request, db: &V) -> Result<V> {
    let current = r.check_user(db)?;
    check(
        current["id"].is_string() && current["id"] == r.user["id"],
        401,
        "Sign in again.",
    )?;
    Ok(json!({"id":current["id"],"name":current["name"]}))
}
fn approve(r: &Request, db: &mut V, user: &V) -> Result<V> {
    let proof = r.authorize(db)?;
    check(
        proof["userId"] == user["id"]
            && proof["digest"] == hash(&json!(["web5.command.v1", r.path, r.input])),
        403,
        "Incorrect approval.",
    )?;
    Ok(proof)
}
fn fresh(input: &V, d: &V) -> Result<()> {
    check(
        input["digest"] == hash(&d["packet"]),
        409,
        "Agreement changed. Review the current revision.",
    )
}
fn activate(r: &Request) -> Result<V> {
    let id = text(&r.input["id"]);
    let db = r.store.read()?;
    let draft = &db["founding"][locate(&db, id, &identity(r, &db)?)?];
    fresh(&r.input, draft)?;
    if receipt(&db, id).is_some() {
        return Ok(present(&db, draft, None));
    }
    let result = journal::update(r, id, |db, previous, key| {
        let user = identity(r, db)?;
        let d = &db["founding"][locate(db, id, &user)?];
        fresh(&r.input, d)?;
        check(
            previous.is_null() && eligible(d),
            409,
            "All current founding signatures are required before expiry.",
        )?;
        let formation =
            json!({"packet":d["packet"],"digest":r.input["digest"],"consents":d["consents"]});
        let proof = approve(r, db, &user)?;
        kernel::create(
            key,
            &json!({"user":user,"realm":id,"name":formation["packet"]["name"],"proof":proof,"formation":formation}),
        )
    });
    // A retried staged write can finish the original genesis transaction.
    let after = r.store.read()?;
    if receipt(&after, id).is_none() {
        result?;
    }
    let d = &after["founding"][locate(&after, id, &identity(r, &after)?)?];
    fresh(&r.input, d)?;
    Ok(present(&after, d, None))
}
pub fn handle(r: &mut Request) -> Result<V> {
    let op = r.path.strip_prefix("/api/founding/").unwrap_or("");
    let input = &r.input;
    shape(op, input)?;
    if op == "activate" {
        return activate(r);
    }
    if op == "list" || op == "preview" {
        let db = r.store.read()?;
        let who = identity(r, &db)?;
        if op == "preview" {
            let (idx, invite) = resolve(&db, &input["token"])?;
            return Ok(present(&db, &db["founding"][idx], Some(&invite["seat"])));
        }
        let items: Vec<_> = arr(&db["founding"])
            .iter()
            .filter(|d| enrolled(d, text(&who["id"])))
            .map(|d| present(&db, d, None))
            .collect();
        return Ok(json!({"items":items}));
    }
    r.store.update(|db| {
        let who = identity(r, db)?;
        let proof = approve(r, db, &who)?;
        mutate(db, &who, &r.origin, op, input, &proof)
    })
}
fn mutate(db: &mut V, who: &V, origin: &str, op: &str, input: &V, proof: &V) -> Result<V> {
    let actor = &who["id"];
    let at = now();
    let history =
        |d: &V| json!({"op":op,"at":at,"actor":actor,"digest":hash(&d["packet"]),"proof":proof});
    if op == "create" {
        require(
            input["collective"].is_boolean(),
            "Select the governing bodies.",
        )?;
        let mut d = json!({"packet":{"id":uuid(),"creator":actor,"origin":origin,"revision":0,"collective":input["collective"],"participants":[participant(who,"board")?]},"invitations":[],"history":[]});
        revise(&mut d, &fields(input)?);
        d["history"] = json!([history(&d)]);
        let output = present(db, &d, None);
        push(&mut db["founding"], d);
        return Ok(output);
    }
    let (idx, invite) = if op == "join" {
        resolve(db, &input["token"])?
    } else {
        (locate(db, text(&input["id"]), who)?, V::Null)
    };
    let mut d = db["founding"][idx].clone();
    fresh(input, &d)?;
    check(
        status(db, &d) == "draft",
        409,
        "Agreement closed or activation pending.",
    )?;
    let p = &d["packet"];
    check(
        op == "revise" || op == "withdraw" || available(p),
        409,
        "Expired agreement. Revise it before signing.",
    )?;
    if matches!(op, "invite" | "remove" | "revoke" | "revise") {
        check(
            *actor == p["creator"],
            403,
            "Only the organizer can do this.",
        )?;
    }
    let participants = arr(&p["participants"]);
    let mut invites: Vec<_> = arr(&d["invitations"])
        .iter()
        .filter(|i| available(i))
        .cloned()
        .collect();
    let mut code = None;
    match op {
        "revise" => {
            revise(&mut d, &fields(input)?);
            invites.clear();
        }
        "invite" => {
            let seat = text(&input["seat"]);
            participant(who, seat)?;
            require(
                seat != "executive" || p["collective"] == true,
                "Choose the two-chamber option at creation.",
            )?;
            require(
                participants.len() + invites.len() < 64,
                "Founding seats are full.",
            )?;
            require(
                seat != "publisher"
                    || !participants
                        .iter()
                        .chain(invites.iter())
                        .any(|m| m["seat"] == seat),
                "Publisher already assigned.",
            )?;
            let raw = token(32);
            invites.push(
                json!({"seat":seat,"expiresAt":iso(millis()+DAY),"tokenHash":hash(&json!(raw))}),
            );
            code = Some(raw);
        }
        "revoke" => {
            let n = invites.len();
            invites.retain(|i| i["tokenHash"] != input["tokenHash"]);
            require(invites.len() != n, "Unknown invitation.")?;
        }
        "remove" => {
            require(
                enrolled(&d, text(&input["userId"])) && input["userId"] != *actor,
                "Select another participant.",
            )?;
            let remaining: Vec<_> = participants
                .iter()
                .filter(|m| m["id"] != input["userId"])
                .cloned()
                .collect();
            invites.clear();
            revise(&mut d, &json!({"participants":remaining}));
        }
        "join" => {
            require(!enrolled(&d, text(actor)), "Wallet already enrolled.")?;
            invites.retain(|i| *i != invite);
            let mut next = participants.to_vec();
            next.push(participant(who, text(&invite["seat"]))?);
            revise(&mut d, &json!({"participants":next}));
        }
        "withdraw" => {
            require(
                find(&d["consents"], "actor", text(actor)).is_some(),
                "No active signature.",
            )?;
            invites.clear();
            revise(&mut d, &json!({}));
        }
        "consent" => {
            require(
                valid_roster(p),
                "Complete all required founding seats first.",
            )?;
            require(
                !arr(&d["consents"])
                    .iter()
                    .any(|c| c["actor"] == *actor || c["proof"]["publicKey"] == proof["publicKey"]),
                "Already signed by this wallet or key.",
            )?;
            push(
                &mut d["consents"],
                json!({"actor":actor,"at":at,"proof":proof}),
            );
        }
        _ => return Err(err(404, "Unknown founding command.")),
    }
    d["invitations"] = V::Array(invites);
    let entry = history(&d);
    push(&mut d["history"], entry);
    // Retire expired, unstaged leases so late signers cannot publish over a withdrawal.
    if let Some(rows) = db["journalPending"].as_array_mut() {
        rows.retain(|row| row["realm"] != d["packet"]["id"])
    }
    let mut output = present(db, &d, None);
    db["founding"][idx] = d;
    if let Some(raw) = code {
        output["token"] = json!(raw)
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formation::joint_governance;
    fn actor(i: usize) -> V {
        json!({"id":b64(&sha256(format!("wallet-{i}").as_bytes())),"name":format!("Party {i}")})
    }
    fn ref_for(d: &V) -> V {
        json!({"id":d["id"],"digest":d["digest"]})
    }
    fn call(db: &mut V, i: usize, op: &str, input: &V) -> Result<V> {
        shape(op, input)?;
        let user = actor(i);
        let digest = hash(&json!([
            "web5.command.v1",
            format!("/api/founding/{op}"),
            input
        ]));
        let proof = crate::auth::tests::signed_approval(text(&user["id"]), &digest);
        mutate(db, &user, "https://example.org", op, input, &proof)
    }
    fn roster(db: &mut V, collective: bool) -> Result<V> {
        let mut d = call(
            db,
            0,
            "create",
            &json!({"name":"Civic","mission":"First mandate","collective":collective}),
        )?;
        for (i, seat) in [
            (1, "board"),
            (2, "publisher"),
            (3, "executive"),
            (4, "executive"),
        ] {
            if seat == "executive" && !collective {
                break;
            }
            let invite = call(db, 0, "invite", &merge(&ref_for(&d), &json!({"seat":seat})))?;
            let code = &invite["token"];
            assert_eq!(resolve(db, code)?.1["seat"], seat);
            assert!(!db.to_string().contains(text(code)));
            d = call(
                db,
                i,
                "join",
                &json!({"token":code,"digest":invite["digest"]}),
            )?;
            assert!(resolve(db, code).is_err());
        }
        Ok(d)
    }
    #[test]
    fn withdrawal_fences_activation_and_suppresses_stale_signatures() -> Result<()> {
        let mut db = json!({});
        let d = roster(&mut db, false)?;
        let first = ref_for(&d);
        call(&mut db, 0, "consent", &first)?;
        let changed = call(
            &mut db,
            0,
            "revise",
            &merge(
                &first,
                &json!({"name":"Civic","mission":"First mandate","appendix":"Addendum"}),
            ),
        )?;
        assert_eq!(changed["consents"], json!([]));
        assert!(call(&mut db, 1, "consent", &first).is_err());
        let proposal = ref_for(&changed);
        for i in 0..3 {
            call(&mut db, i, "consent", &proposal)?;
        }
        assert!(eligible(&db["founding"][0]));
        db["journalPending"] = json!([{"realm":d["id"],"until":millis()+90000}]);
        assert!(call(&mut db, 1, "withdraw", &proposal).is_err());
        db["journalPending"][0]["until"] = json!(0);
        let withdrawn = call(&mut db, 1, "withdraw", &proposal)?;
        assert_eq!(db["journalPending"], json!([]));
        assert_ne!(withdrawn["digest"], proposal["digest"]);
        assert_eq!(withdrawn["canActivate"], false);
        assert_eq!(withdrawn["consents"], json!([]));
        Ok(())
    }
    #[test]
    fn founding_binds_two_distinct_chambers_to_unanimous_consent() -> Result<()> {
        let mut db = json!({});
        let d = roster(&mut db, true)?;
        for i in 0..5 {
            call(&mut db, i, "consent", &ref_for(&d))?;
        }
        let mut f = db["founding"][0].clone();
        f["digest"] = d["digest"].clone();
        let check_packet = |f: &V| joint_governance(f, text(&d["id"]), "Civic", &actor(2), &now());
        let g = check_packet(&f)?;
        assert_eq!(arr(&g["collective"]["board"]).len(), 2);
        assert_eq!(arr(&g["collective"]["executives"]).len(), 2);
        assert_eq!(g["collective"]["delayHours"], 24);
        let key = gen_jwk();
        let pair = json!({"publicKey":public_jwk(&key),"privateKey":key});
        let digest = hash(&json!([
            "web5.command.v1",
            "/api/founding/activate",
            ref_for(&d)
        ]));
        let approval = crate::auth::tests::signed_approval(text(&actor(2)["id"]), &digest);
        let create = |f: &V| {
            kernel::create(
                &pair,
                &json!({"realm":d["id"],"user":actor(2),"name":"Civic",
            "proof":approval,"formation":{"packet":f["packet"],"digest":f["digest"],"consents":f["consents"]}}),
            )
        };
        kernel::replay(&create(&f)?)?;
        let mut altered = f.clone();
        altered["consents"][1]["proof"]["deviceSignature"] = json!(token(3309));
        assert!(create(&altered).is_err());
        let original = f["consents"][1]["proof"]["publicKey"].clone();
        f["consents"][1]["proof"]["publicKey"] = f["consents"][0]["proof"]["publicKey"].clone();
        assert!(check_packet(&f).is_err());
        f["consents"][1]["proof"]["publicKey"] = original;
        f["packet"]["appendix"] = json!("Substitution");
        f["digest"] = json!(hash(&f["packet"]));
        assert!(check_packet(&f).is_err());
        Ok(())
    }
}
