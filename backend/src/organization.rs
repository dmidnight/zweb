//! Wallet-facing organization boundary. Session identity, command approval,
//! grant redemption and predecessor checks share the journal transaction.
use crate::{common::*, governance::actors_at, journal, kernel};

const UNAVAILABLE: &str = "Workspace unavailable.";
const INVALID_TOKEN: &str = "Invitation is invalid, expired or already used.";
const INVITE_MS: i64 = 24 * 60 * 60 * 1000;

fn members(book: &V, at: &str) -> V {
    let roster = actors_at(&book["state"]["governance"], at);
    V::Array(
        arr(&roster)
            .iter()
            .filter(|a| a["kind"] == "person")
            .map(|a| json!({"id":a["id"],"name":a["name"],"roles":a["roles"]}))
            .collect(),
    )
}
fn owner(members: &V, id: &str) -> bool {
    find(members, "id", id).is_some_and(|p| has(&p["roles"], "owner"))
}
fn summary(book: &V, person: &V) -> V {
    json!({"realm":book["realm"],"name":book["state"]["governance"]["name"],"roles":person["roles"]})
}
fn pending(book: &V, people: &V, at: i64) -> V {
    V::Array(arr(&book["state"]["invitations"]).iter()
        .filter(|g| parse_time(&g["expiresAt"]) > at && owner(people, text(&g["issuer"])))
        .map(|g| json!({"digest":g["tokenHash"],"roles":g["roles"],"issuer":g["issuer"],"expiresAt":g["expiresAt"]})).collect())
}
fn details(book: &V, id: &str) -> Result<V> {
    let at = millis();
    let people = members(book, &iso(at));
    let actor = find(&people, "id", id).ok_or_else(|| err(404, UNAVAILABLE))?;
    let grants = if owner(&people, id) {
        pending(book, &people, at)
    } else {
        json!([])
    };
    Ok(merge(
        &summary(book, actor),
        &json!({"book":book,"members":people,"allowedRoles":kernel::allowed_roles(),"invitations":grants}),
    ))
}
fn id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}
fn invitation<'a>(books: &'a V, secret: &V, at: i64) -> Result<(&'a V, V)> {
    let raw = text(secret);
    check(
        raw.len() == 43 && raw.bytes().all(id_char),
        404,
        INVALID_TOKEN,
    )?;
    let digest = hash(secret);
    for book in arr(books) {
        if !arr(&book["state"]["invitations"])
            .iter()
            .any(|g| g["tokenHash"] == digest)
        {
            continue;
        }
        let people = members(book, &iso(at));
        if let Some(grant) = find(&pending(book, &people, at), "digest", &digest) {
            return Ok((book, grant.clone()));
        }
    }
    Err(err(404, INVALID_TOKEN))
}
fn identify(r: &Request, db: &V) -> Result<V> {
    let user = r.check_user(db)?;
    check(
        !text(&user["id"]).is_empty() && user["id"] == r.user["id"],
        401,
        "Sign in again.",
    )?;
    Ok(json!({"id":user["id"],"name":user["name"]}))
}
fn read(r: &Request, op: &str) -> Result<V> {
    let db = r.store.read()?;
    let user = identify(r, &db)?;
    let id = text(&user["id"]);
    let books = &db["organizations"];
    match op {
        "list" => {
            let at = now();
            let items: Vec<V> = arr(books)
                .iter()
                .filter_map(|b| find(&members(b, &at), "id", id).map(|p| summary(b, p)))
                .collect();
            Ok(json!({"items":items}))
        }
        "preview" => {
            let (book, g) = invitation(books, &r.input["token"], millis())?;
            Ok(
                json!({"realm":book["realm"],"name":book["state"]["governance"]["name"],"roles":g["roles"],"expiresAt":g["expiresAt"]}),
            )
        }
        _ => {
            let book = find(books, "realm", text(&r.input["realm"]))
                .ok_or_else(|| err(404, UNAVAILABLE))?;
            details(book, id)
        }
    }
}
fn validate_fields(op: &str, input: &V) -> Result<()> {
    // Every approved field must be reconstructible from the signed event.
    let fields: &[&str] = match op {
        "create" => &["name", "selfManaged"],
        "command" => &["realm", "head", "id", "cmd"],
        "join" => &["token"],
        "invite" => &["realm", "head", "roles"],
        "revoke" => &["realm", "head", "digest"],
        "remove" => &["realm", "head", "userId"],
        _ => return Err(err(404, "Unknown workspace operation.")),
    };
    require(
        input
            .as_object()
            .is_some_and(|obj| obj.keys().all(|k| fields.contains(&k.as_str()))),
        "Unknown command field.",
    )
}
fn validate_roles(roles: &V) -> Result<()> {
    let allowed = kernel::allowed_roles();
    let items = arr(roles);
    require(
        !items.is_empty()
            && items.len() <= arr(&allowed).len()
            && items
                .iter()
                .enumerate()
                .all(|(i, r)| r != "owner" && has(&allowed, text(r)) && !items[..i].contains(r)),
        "Choose distinct assignable roles.",
    )
}
fn create(input: &V, realm: &str, book: &V, key: &V, user: &V, proof: &V) -> Result<V> {
    let name = text(&input["name"]);
    require(
        name == name.trim() && (3..=90).contains(&name.encode_utf16().count()),
        "Choose a name of 3–90 characters without leading or trailing spaces.",
    )?;
    require(
        book.is_null() && input.get("selfManaged").is_none_or(|v| v == true),
        "Unsupported founding mode.",
    )?;
    kernel::create(
        key,
        &merge(input, &json!({"realm":realm,"user":user,"proof":proof})),
    )
}
// Exact retries may target the original head. Check actor and original head
// before allowing them to bypass the current-head check.
fn retry(book: &V, input: &V, user: &V) -> Result<bool> {
    let id = text(&input["id"]);
    require(
        (1..=128).contains(&id.len()) && id.bytes().all(id_char) && input["head"].is_string(),
        "Supply a request ID and current workspace head.",
    )?;
    let kind = text(&input["cmd"]["type"]);
    let allowed = kind.split_once('.').is_some_and(|(namespace, action)| {
        !namespace.is_empty()
            && namespace.bytes().all(|b| b.is_ascii_lowercase())
            && !matches!(namespace, "member" | "session" | "exchange")
            && kind != "resource.issue"
            && !action.is_empty()
            && action.bytes().all(id_char)
    });
    check(allowed, 403, "Command unavailable in this workspace.")?;
    if let Some(event) = arr(&book["events"]).iter().find(|e| e["body"]["id"] == id) {
        let prior = &event["body"];
        check(
            prior["actor"] == user["id"]
                && prior["previous"] == input["head"]
                && hash(&prior["command"]) == hash(&input["cmd"]),
            409,
            "Request ID conflict",
        )?;
        return Ok(true);
    }
    Ok(false)
}
pub fn handle(r: &mut Request) -> Result<V> {
    let op = r
        .path
        .strip_prefix("/api/org/")
        .ok_or_else(|| err(404, "Unknown workspace operation."))?;
    if matches!(op, "list" | "read" | "preview") {
        return read(r, op);
    }
    let input = &r.input;
    validate_fields(op, input)?;
    let realm = match op {
        "create" => uuid(),
        "join" => text(
            &invitation(&r.store.read()?["organizations"], &input["token"], millis())?.0["realm"],
        )
        .to_owned(),
        _ => text(&input["realm"]).to_owned(),
    };
    let mut secret = None;
    let committed = journal::update(r, &realm, |db, book, key| {
        let who = identify(r, db)?;
        let proof = r.authorize(db)?;
        check(
            proof["userId"] == who["id"],
            403,
            "Action requires passkey approval.",
        )?;
        if op == "create" {
            return create(input, &realm, book, key, &who, &proof);
        }
        let at = millis();
        let grant = if op == "join" {
            let (matched, g) = invitation(&db["organizations"], &input["token"], at)?;
            check(matched == book, 404, "Invitation unavailable.")?;
            g
        } else {
            V::Null
        };
        check(!book.is_null(), 404, UNAVAILABLE)?;
        let people = members(book, &iso(at));
        let uid = text(&who["id"]);
        let member = find(&people, "id", uid).is_some();
        if op == "join" {
            check(!member, 409, "You already belong to this workspace.")?;
        } else {
            check(member, 404, UNAVAILABLE)?;
        }
        if matches!(op, "invite" | "remove" | "revoke") {
            check(
                owner(&people, uid),
                403,
                "Only owners may manage membership.",
            )?;
        }
        let mut id = uuid();
        let cmd = match op {
            "invite" => {
                validate_roles(&input["roles"])?;
                let bearer = json!(token(32));
                let digest = hash(&bearer);
                secret = Some(bearer);
                json!({"type":"member.invite","roles":input["roles"],"tokenHash":digest,"expiresAt":iso(at+INVITE_MS)})
            }
            "join" => {
                json!({"type":"member.join","roles":grant["roles"],"tokenHash":grant["digest"]})
            }
            "revoke" => {
                check(
                    find(
                        &pending(book, &people, at),
                        "digest",
                        text(&input["digest"]),
                    )
                    .is_some(),
                    404,
                    "Invitation unavailable.",
                )?;
                json!({"type":"member.revoke","tokenHash":input["digest"]})
            }
            "remove" => {
                let target = find(&people, "id", text(&input["userId"]))
                    .ok_or_else(|| err(404, "Member unavailable."))?;
                check(
                    target["id"] != who["id"] && !has(&target["roles"], "owner"),
                    403,
                    "An owner cannot be removed here.",
                )?;
                json!({"type":"member.remove","userId":target["id"]})
            }
            _ => {
                if retry(book, input, &who)? {
                    return Ok(book.clone());
                }
                id = text(&input["id"]).to_owned();
                input["cmd"].clone()
            }
        };
        check(
            input.get("head").is_none_or(|h| h == &book["head"]),
            409,
            "Workspace changed. Refresh and review before continuing.",
        )?;
        kernel::execute(
            book,
            key,
            &json!({"user":who,"proof":proof,"id":id,"head":book["head"],"cmd":cmd}),
        )
    })?;
    let mut result = details(&committed, text(&r.user["id"]))?;
    if let Some(bearer) = secret {
        result["token"] = bearer
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rejected<T>(r: Result<T>, status: u16) {
        assert!(matches!(r,Err(e) if e.status==status))
    }
    #[test]
    fn retry_binds_actor_predecessor_and_exact_command() {
        let mut input = json!({"id":"op_1","head":"abc","cmd":{"type":"work.create","budget":12}});
        let book = json!({"events":[{"body":{"id":"op_1","actor":"a","previous":"abc","command":input["cmd"]}}]});
        let actor = json!({"id":"a"});
        assert!(matches!(retry(&book, &input, &actor), Ok(true)));
        rejected(retry(&book, &input, &json!({"id":"b"})), 409);
        input["head"] = json!("def");
        rejected(retry(&book, &input, &actor), 409);
        input["head"] = json!("abc");
        input["cmd"]["budget"] = json!(13);
        rejected(retry(&book, &input, &actor), 409);
        input["id"] = json!("op_2");
        assert!(matches!(retry(&book, &input, &actor), Ok(false)));
        for bad in [
            "member.invite",
            "session.select",
            "exchange.start",
            "resource.issue",
            "gov.found.other",
            "work.",
            "Work.create",
        ] {
            input["cmd"]["type"] = json!(bad);
            rejected(retry(&book, &input, &actor), 403);
        }
        input["id"] = json!("a b");
        rejected(retry(&book, &input, &actor), 422);
    }
    #[test]
    fn grants_require_current_owner_and_expire_at_deadline() {
        let secret = json!(token(32));
        let deadline = millis() + INVITE_MS;
        let mut books = json!([{"realm":"r","state":{"governance":{"name":"org","inquiries":[],"actors":[
           {"id":"u","kind":"person","roles":["owner"]},{"id":"p","kind":"person","roles":["member"]},{"id":"worker","kind":"agent","roles":["member"]}
        ]},"invitations":[{"tokenHash":hash(&secret),"issuer":"u","roles":["member"],"expiresAt":iso(deadline)}]}}]);
        assert!(invitation(&books, &secret, deadline - 1).is_ok());
        rejected(invitation(&books, &secret, deadline), 404);
        rejected(invitation(&books, &json!(token(32)), deadline - 1), 404);
        rejected(details(&books[0], "worker"), 404);
        let owner = details(&books[0], "u").ok().unwrap();
        assert_eq!(arr(&owner["members"]).len(), 2);
        assert_eq!(owner["invitations"][0]["digest"], hash(&secret));
        assert!(!owner.to_string().contains(text(&secret)));
        let member = details(&books[0], "p").ok().unwrap();
        assert_eq!(member["invitations"], json!([]));
        books[0]["state"]["governance"]["actors"][0]["roles"] = json!(["member"]);
        rejected(invitation(&books, &secret, deadline - 1), 404);
    }
    #[test]
    fn approvals_reject_unrepresented_fields_and_unsafe_roles() {
        assert!(validate_fields("join", &json!({"token":"x"})).is_ok());
        rejected(
            validate_fields("invite", &json!({"roles":["member"],"impersonate":"x"})),
            422,
        );
        rejected(validate_fields("unknown", &json!({})), 404);
        assert!(validate_roles(&json!(["member", "designer"])).is_ok());
        for roles in [
            json!(["owner"]),
            json!(["member", "member"]),
            json!([]),
            json!(["unknown"]),
        ] {
            rejected(validate_roles(&roles), 422)
        }
    }
}
