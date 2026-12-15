//! The signed event creates an intent. A lease alone never permits I/O.
use crate::common::*;
use reqwest::blocking::Client;
use std::{fs, io::Read, time::Duration};
use url::Url;

pub fn init(state: &mut V, _user: &V, options: &V) -> Result<()> {
    state["dispatch"] = json!({"realm":options["realm"],"routes":[],"outbox":[]});
    Ok(())
}
fn endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| err(422, "Invalid endpoint"))?;
    require(
        raw.len() < 1024
            && url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.as_str() == raw,
        "Use a canonical HTTPS endpoint without credentials or query parameters.",
    )?;
    Ok(url)
}
fn target<'a>(state: &'a V, kind: &V) -> Result<&'a V> {
    find(&state["dispatch"]["routes"], "kind", text(kind)).ok_or_else(|| {
        err(
            422,
            format!(
                "Register delivery route {} before approving this action.",
                text(kind)
            ),
        )
    })
}
pub fn validate_definition(state: &V, d: &V) -> Result<()> {
    for step in arr(&d["actions"]) {
        if !step["effect"].is_null() {
            require(
                step["kind"] == "person",
                "External delivery requires a human authorization step.",
            )?;
            target(state, &step["effect"])?;
        }
    }
    Ok(())
}
fn eligible(actor: &V, e: &V) -> bool {
    matches!(text(&actor["kind"]), "agent" | "system")
        && has(&actor["roles"], "runner")
        && actor["controller"] != e["controller"]
        && has(&actor["scope"]["caseIds"], text(&e["caseId"]))
        && arr(&actor["scope"]["actions"])
            .iter()
            .any(|a| text(a).starts_with("dispatch."))
}
fn missing() -> Error {
    err(422, "Unknown case or delivery.")
}
fn current(state: &V, e: &V, at: &str) -> Result<V> {
    let item = find(&state["cases"]["items"], "id", text(&e["caseId"])).ok_or_else(missing)?;
    let projected = crate::cases::project(item, at)?;
    find(&projected["effects"], "id", text(&e["effectId"]))
        .cloned()
        .ok_or_else(missing)
}
pub fn effects(state: &V, actor: &V, now: &str) -> Result<V> {
    let mut rows = vec![];
    for e in arr(&state["dispatch"]["outbox"]) {
        if !eligible(actor, e) {
            continue;
        }
        let reversal =
            e["status"] == "confirmed" && current(state, e, now)?["status"] == "reconciliation";
        if !reversal && !matches!(text(&e["status"]), "queued" | "leased" | "sent") {
            continue;
        }
        let leased = e["status"] == "leased" && text(&e["until"]) > now;
        let released = e["status"] == "sent" || reversal;
        if leased && actor["id"] != e["worker"]
            || released && !has(&actor["scope"]["actions"], "dispatch.receipt")
            || !released && current(state, e, now)?["status"] != "queued"
        {
            continue;
        }
        let status = if reversal {
            "reconciliation"
        } else if released {
            "sent"
        } else if leased {
            "leased"
        } else {
            "queued"
        };
        let mut row = json!({"status":status,"url":target(state,&e["kind"])?["url"]});
        for field in ["caseId", "effectId", "kind", "operation", "fence", "until"] {
            row[field] = e[field].clone();
        }
        if released {
            row["release"] = e["release"].clone();
            if actor["id"] == e["worker"] {
                row["payload"] = e["payload"].clone()
            }
        }
        rows.push(row)
    }
    Ok(V::Array(rows))
}
fn verify_receipt(receipt: &V, e: &V, route: &V) -> Result<()> {
    require(
        receipt["operation"] == e["operation"]
            && receipt["digest"] == hash(&e["payload"])
            && matches!(text(&receipt["outcome"]), "confirmed" | "cancelled")
            && (1..=256).contains(&text(&receipt["reference"]).encode_utf16().count())
            && receipt.as_object().is_some_and(|o| o.len() == 5),
        "Invalid provider receipt.",
    )?;
    require(
        verify_es256(
            &route["publicKey"],
            canonical(&omit(receipt, &["signature"])).as_bytes(),
            text(&receipt["signature"]),
        ),
        "Receipt signature mismatch.",
    )
}
fn same(e: &V, cmd: &V) -> bool {
    e["caseId"] == cmd["caseId"] && e["effectId"] == cmd["effectId"]
}
pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<bool> {
    let op = text(&cmd["type"]);
    if op == "case.effect" {
        require(
            cmd["outcome"] == "cancel"
                && arr(&state["dispatch"]["outbox"])
                    .iter()
                    .any(|e| same(e, cmd) && matches!(text(&e["status"]), "queued" | "leased")),
            "External outcomes require a signed provider receipt.",
        )?;
    }
    if !op.starts_with("dispatch.") {
        return Ok(false);
    }
    let actor = &ctx["actor"];
    let at = text(&ctx["now"]);
    if op == "dispatch.route" {
        require(
            actor["kind"] == "person" && has(&actor["roles"], "owner"),
            "Owner approval required.",
        )?;
        let kind = text(&cmd["kind"]);
        require(
            kind.len() <= 64
                && kind.starts_with(|c: char| c.is_ascii_lowercase())
                && kind
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && target(state, &cmd["kind"]).is_err(),
            "Choose a unique lowercase route ID.",
        )?;
        endpoint(text(&cmd["url"]))?;
        let key = &cmd["publicKey"];
        require(
            key.as_object().is_some_and(|o| o.len() == 4)
                && key["kty"] == "EC"
                && key["crv"] == "P-256"
                && p256::PublicKey::from_jwk_str(&canonical(key)).is_ok(),
            "Use a public P-256 JWK with kty, crv, x and y only.",
        )?;
        push(
            &mut state["dispatch"]["routes"],
            json!({"kind":kind,"url":cmd["url"],"publicKey":key,"actor":actor["id"],"at":at}),
        );
        return Ok(true);
    }
    let index = arr(&state["dispatch"]["outbox"])
        .iter()
        .position(|e| same(e, cmd))
        .ok_or_else(missing)?;
    let mut e = state["dispatch"]["outbox"][index].clone();
    require(
        eligible(actor, &e) && has(&actor["scope"]["actions"], op),
        "Independent delivery worker and explicit case grant required.",
    )?;
    let projected = current(state, &e, at)?;
    let item_idx = arr(&state["cases"]["items"])
        .iter()
        .position(|i| i["id"] == e["caseId"])
        .ok_or_else(missing)?;
    let item = &state["cases"]["items"][item_idx];
    let effect_idx = arr(&item["effects"])
        .iter()
        .position(|f| f["id"] == e["effectId"])
        .ok_or_else(missing)?;
    if op == "dispatch.receipt" {
        let superseded = projected["superseded"] == true;
        let r = &cmd["receipt"];
        require(
            (e["status"] == "sent"
                || e["status"] == "confirmed" && superseded && r["outcome"] == "cancelled")
                && cmd["fence"] == e["fence"],
            "No matching send attempt.",
        )?;
        verify_receipt(r, &e, target(state, &e["kind"])?)?;
        e["status"] = r["outcome"].clone();
        push(&mut e["receipts"], r.clone());
        e["closedAt"] = json!(at);
        let effect = &mut state["cases"]["items"][item_idx]["effects"][effect_idx];
        effect["status"] = if superseded && e["status"] == "confirmed" {
            json!("reconciliation")
        } else {
            e["status"].clone()
        };
        effect["updatedAt"] = json!(at);
        push(&mut effect["receipts"], ctx["id"].clone());
    } else {
        require(
            projected["status"] == "queued",
            "Delivery blocked by a correction or expiry.",
        )?;
        let source = find(&item["history"], "id", text(&e["effectId"])).ok_or_else(missing)?;
        require(
            find(&ctx["actors"], "id", text(&source["actor"])).is_some_and(|a| {
                has(&a["roles"], text(&source["role"])) && a["controller"] == e["controller"]
            }),
            "The authorizing office has changed.",
        )?;
        require(
            e["policy"] == ctx["policy"],
            "Authority changed. Cancel this intent and renew authorization.",
        )?;
        if op == "dispatch.claim" {
            require(
                e["status"] == "queued" || e["status"] == "leased" && text(&e["until"]) <= at,
                "Delivery unavailable.",
            )?;
            e = merge(
                &e,
                &json!({"worker":actor["id"],"status":"leased","until":iso(parse_time(&ctx["now"])+60000),"fence":num(&e["fence"])+1}),
            );
        } else {
            require(
                op == "dispatch.release"
                    && e["status"] == "leased"
                    && text(&e["until"]) > at
                    && cmd["fence"] == e["fence"]
                    && e["worker"] == actor["id"],
                "Invalid or expired delivery fence.",
            )?;
            e["status"] = json!("sent");
            e["release"] = ctx["id"].clone();
            e["releasedAt"] = json!(at);
            e["payload"] = json!({"operation":e["operation"],"kind":e["kind"],"caseId":item["id"],"action":source["action"],"outcome":source["outcome"],"evidence":source["evidence"],"fence":e["fence"],"release":ctx["id"]});
            let effect = &mut state["cases"]["items"][item_idx]["effects"][effect_idx];
            effect["status"] = json!("uncertain");
            effect["updatedAt"] = json!(at);
        }
    }
    state["dispatch"]["outbox"][index] = e;
    Ok(true)
}
pub fn after_apply(state: &mut V, _cmd: &V, ctx: &V) -> Result<()> {
    if state["dispatch"].is_null() {
        return Ok(());
    }
    let mut outbox = state["dispatch"]["outbox"].clone();
    for item in arr(&state["cases"]["items"]) {
        for effect in arr(&item["effects"]) {
            if let Some(i) = arr(&outbox)
                .iter()
                .position(|e| e["effectId"] == effect["id"] && e["caseId"] == item["id"])
            {
                if matches!(text(&outbox[i]["status"]), "queued" | "leased")
                    && effect["status"] == "cancelled"
                {
                    outbox[i]["status"] = json!("cancelled")
                }
                continue;
            }
            if effect["id"] != ctx["id"] || effect["status"] != "queued" {
                continue;
            }
            let route = target(state, &effect["kind"])?;
            let source = find(&item["history"], "id", text(&effect["id"])).ok_or_else(missing)?;
            let operation = hash(
                &json!({"realm":state["dispatch"]["realm"],"caseId":item["id"],"lock":item["lock"],"source":source,"target":route}),
            );
            push(
                &mut outbox,
                json!({"operation":operation,"caseId":item["id"],"effectId":effect["id"],"controller":effect["controller"],"policy":ctx["policy"],"kind":effect["kind"],"fence":0,"status":"queued","until":null}),
            );
        }
    }
    state["dispatch"]["outbox"] = outbox;
    Ok(())
}

fn read_file(path: &V, secret: bool) -> Result<Vec<u8>> {
    let mut file = fs::File::open(text(path))
        .map_err(|_| err(422, "Cannot open dispatch configuration or key."))?;
    let meta = file
        .metadata()
        .map_err(|_| err(422, "Cannot inspect key."))?;
    require(
        meta.is_file() && meta.len() < 1024 * 1024,
        "Expected a regular file under 1 MiB.",
    )?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        require(
            meta.permissions().mode() & 0o077 == 0,
            "Use owner-only key file permissions.",
        )?;
    }
    let mut bytes = vec![];
    file.read_to_end(&mut bytes)
        .map_err(|_| err(422, "Cannot read file."))?;
    Ok(bytes)
}
fn settings(path: &V, secret: bool) -> Result<V> {
    serde_json::from_slice(&read_file(path, secret)?)
        .map_err(|_| err(422, "Expected JSON configuration."))
}
fn provider(config: &V) -> Result<Client> {
    let mut identity = read_file(&config["cert"], false)?;
    identity.push(b'\n');
    identity.extend(read_file(&config["key"], true)?);
    let identity = reqwest::Identity::from_pem(&identity)
        .map_err(|_| err(422, "Invalid client certificate or key."))?;
    let roots = reqwest::Certificate::from_pem_bundle(&read_file(&config["ca"], false)?)
        .map_err(|_| err(422, "Invalid provider CA."))?;
    require(!roots.is_empty(), "Provider CA required.")?;
    let mut builder = Client::builder()
        .identity(identity)
        .tls_built_in_root_certs(false)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15));
    for ca in roots {
        builder = builder.add_root_certificate(ca);
    }
    builder
        .build()
        .map_err(|_| err(422, "Cannot initialize provider TLS."))
}
fn deliver(client: &Client, mut dest: Url, row: &V, send: bool) -> Result<V> {
    let key = text(&row["operation"]);
    let request = if send {
        client.post(dest).json(&row["payload"])
    } else {
        dest.query_pairs_mut().append_pair("operation", key);
        client.get(dest)
    };
    let response = request
        .header("Idempotency-Key", key)
        .send()
        .map_err(|_| err(502, "Transport failed. Reconcile before any new action."))?;
    check(
        response.status() == 200,
        502,
        "No terminal receipt. Run status lookup later.",
    )?;
    let mut data = Vec::new();
    response
        .take(16385)
        .read_to_end(&mut data)
        .map_err(|_| err(502, "Incomplete provider response."))?;
    check(data.len() <= 16384, 502, "Oversized provider response.")?;
    serde_json::from_slice(&data).map_err(|_| err(502, "Expected signed JSON receipt."))
}

fn dispatch(
    mut api: impl FnMut(&str, &V) -> Result<V>,
    deliver: impl FnOnce(&V, bool) -> Result<V>,
    dest: &str,
    case_id: &str,
    effect_id: &str,
) -> Result<V> {
    let mut snapshot = api("effects", &json!({}))?;
    let select = |s: &V| {
        arr(&s["effects"])
            .iter()
            .find(|e| e["caseId"] == case_id && e["effectId"] == effect_id && e["url"] == dest)
            .cloned()
            .ok_or_else(|| {
                err(
                    403,
                    "No matching authorized effect for the pinned endpoint.",
                )
            })
    };
    let mut act = |s: &mut V, kind: &str, fields: V| -> Result<String> {
        let id = uuid();
        let cmd = merge(
            &json!({"type":format!("dispatch.{kind}"),"caseId":case_id,"effectId":effect_id}),
            &fields,
        );
        *s = api("command", &json!({"id":id,"head":s["head"],"cmd":cmd}))?;
        Ok(id)
    };
    if select(&snapshot)?["status"] == "queued" {
        act(&mut snapshot, "claim", json!({}))?;
    }
    let mut row = select(&snapshot)?;
    let send = row["status"] == "leased";
    if send {
        let release = act(&mut snapshot, "release", json!({"fence":row["fence"]}))?;
        row = select(&snapshot)?;
        require(
            row["release"] == release
                && row["status"] == "sent"
                && row["payload"]["operation"] == row["operation"]
                && row["payload"]["release"] == release
                && parse_time(&row["until"]) > millis(),
            "Interrupted release. Reconcile the operation.",
        )?;
    }
    // A restart can observe a committed release but cannot acquire it again.
    // Only its original successful command response permits the POST.
    require(
        matches!(text(&row["status"]), "sent" | "reconciliation"),
        "Delivery unavailable.",
    )?;
    let receipt = deliver(&row, send)?;
    act(
        &mut snapshot,
        "receipt",
        json!({"fence":row["fence"],"receipt":receipt}),
    )?;
    Ok(json!({"operation":row["operation"],"outcome":receipt["outcome"]}))
}
pub fn cli(args: &[String]) -> Result<V> {
    require(
        matches!(args.len(), 1 | 3),
        "Usage: web5 dispatch config.json [case-id effect-id]",
    )?;
    let config = settings(&json!(args[0]), false)?;
    let origin = text(&config["origin"]);
    let url = Url::parse(origin).map_err(|_| err(422, "Invalid authority origin."))?;
    require(
        url.origin().ascii_serialization() == origin
            && (url.scheme() == "https"
                || url.scheme() == "http" && url.host_str() == Some("localhost")),
        "Pin a single HTTPS service origin or HTTP localhost.",
    )?;
    let key = settings(&config["keyFile"], true)?;
    let dest = text(&config["endpoint"]);
    let url = endpoint(dest)?;
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| err(500, "Failed to build workload client."))?;
    let api = |op: &str, fields: &V| -> Result<V> {
        let path = format!("/api/machine/{op}");
        let body = merge(fields, &json!({"realm":config["realm"]}));
        let signed = crate::machine::sign_request(text(&key["privateKey"]), origin, &path, &body)?;
        let response = client
            .post(format!("{origin}{path}"))
            .header("Origin", origin)
            .json(&signed)
            .send()
            .map_err(|_| err(502, "Authority request failed."))?;
        check(
            response.status().is_success(),
            response.status().as_u16(),
            "Signed workload request failed. Check the grant, head and lease.",
        )?;
        let result: V = response
            .json()
            .map_err(|_| err(502, "Malformed authority response."))?;
        require(
            result["realm"] == config["realm"] && result["head"].is_string(),
            "Unexpected workload response.",
        )?;
        Ok(result)
    };
    if args.len() == 1 {
        let response = api("effects", &json!({}))?;
        return Ok(V::Array(arr(&response["effects"]).iter().filter(|r|r["url"]==dest).map(|r|
            json!({"caseId":r["caseId"],"effectId":r["effectId"],"status":r["status"],"operation":r["operation"]})).collect()));
    }
    let tls = provider(&config)?;
    dispatch(
        api,
        |entry, send| deliver(&tls, url, entry, send),
        dest,
        &args[1],
        &args[2],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const DEST: &str = "https://provider.invalid/v1/deliver";
    fn setup() -> (V, V, V) {
        let key = gen_jwk();
        let mut state = json!({"cases":{"items":[{"id":"c","lock":"pin","definition":{"actions":[{"id":"approve"}]},"facts":{},
            "history":[{"id":"e","actor":"owner","role":"owner","action":"approve","outcome":"accept","evidence":"terms"}],
            "effects":[{"id":"e","controller":"owner","kind":"deliver","status":"queued","receipts":[]}]}]}});
        init(&mut state, &V::Null, &json!({"realm":"r"})).unwrap();
        let actor = json!({"id":"owner","controller":"owner","kind":"person","roles":["owner"]});
        let mut ctx =
            json!({"id":"e","now":now(),"policy":"policy","actor":actor,"actors":[actor]});
        let cmd = json!({"type":"dispatch.route","kind":"deliver","url":DEST,"publicKey":public_jwk(&key)});
        apply(&mut state, &cmd, &ctx).unwrap();
        assert!(apply(&mut state, &cmd, &ctx).is_err());
        after_apply(&mut state, &V::Null, &ctx).unwrap();
        ctx["actor"] = json!({"id":"worker","controller":"other","kind":"system","roles":["runner"],
            "scope":{"caseIds":["c"],"actions":["dispatch.claim","dispatch.release","dispatch.receipt"]}});
        (state, ctx, key)
    }
    #[test]
    fn release_requires_scope_policy_and_fence() {
        let (mut state, mut ctx, _) = setup();
        let mut cmd = json!({"type":"dispatch.claim","caseId":"c","effectId":"e"});
        apply(&mut state, &cmd, &ctx).unwrap();
        cmd["type"] = json!("dispatch.release");
        cmd["fence"] = json!(0);
        assert!(apply(&mut state, &cmd, &ctx).is_err());
        cmd["fence"] = json!(1);
        ctx["policy"] = json!("new");
        assert!(apply(&mut state, &cmd, &ctx).is_err());
        ctx["policy"] = json!("policy");
        ctx["actor"]["scope"]["caseIds"] = json!([]);
        assert!(apply(&mut state, &cmd, &ctx).is_err());
        assert_eq!(effects(&state, &ctx["actor"], &now()).unwrap(), json!([]));
        assert!(endpoint("https://user@example.com/").is_err());
        assert!(endpoint("http://example.com/").is_err());
    }
    #[test]
    fn restart_is_lookup_only_and_receipts_are_authenticated() {
        let (mut state, mut ctx, key) = setup();
        let mut api = |op: &str, fields: &V| -> Result<V> {
            if op == "command" {
                ctx["id"] = fields["id"].clone();
                apply(&mut state, &fields["cmd"], &ctx)?;
            }
            Ok(json!({"effects":effects(&state,&ctx["actor"],&now())?,"head":"ok"}))
        };
        let timeout = dispatch(
            &mut api,
            |_, send| {
                assert!(send);
                Err(err(502, "timed out"))
            },
            DEST,
            "c",
            "e",
        );
        assert!(timeout.is_err());
        for tamper in [true, false] {
            let result = dispatch(
                &mut api,
                |row, send| {
                    assert!(!send);
                    let mut r = json!({"operation":row["operation"],"digest":hash(&row["payload"]),"outcome":"confirmed","reference":"ref"});
                    r["signature"] = json!(sign_es256(&key, canonical(&r).as_bytes())?);
                    if tamper {
                        r["reference"] = json!("changed")
                    }
                    Ok(r)
                },
                DEST,
                "c",
                "e",
            );
            assert_eq!(result.is_err(), tamper);
        }
        assert_eq!(
            state["cases"]["items"][0]["effects"][0]["status"],
            "confirmed"
        );
    }
}
