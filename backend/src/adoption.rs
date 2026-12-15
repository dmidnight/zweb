//! Immutable source extracts, signed cutover, and permanent writer exclusion.
//! Historical obligations never authorize execution or cause payment.
use crate::common::*;

pub fn init(state: &mut V, _user: &V, options: &V) -> Result<()> {
    state["adoption"] = json!({"batches":[],"realm":options["realm"],"exit":null});
    Ok(())
}
pub fn guard(state: &V, cmd: &V, _ctx: &V) -> Result<()> {
    let x = &state["adoption"]["exit"];
    require(
        x["status"] != "sealed",
        "Writer permanently fenced by signed exit.",
    )?;
    require(
        x.is_null() || matches!(text(&cmd["type"]), "adopt.cancel" | "adopt.seal"),
        "Writer paused pending exit approval.",
    )
}
fn person(a: &V, role: &str, at: &V) -> bool {
    a["kind"] == "person"
        && has(&a["roles"], role)
        && a["revoked"] != true
        && a["suspended"] != true
        && a["active"] != false
        && !text(&a["controller"]).is_empty()
        && (a["validFrom"].is_null() || text(&a["validFrom"]) <= text(at))
        && (a["validUntil"].is_null() || text(&a["validUntil"]) > text(at))
}
fn authorized(ctx: &V, role: &str) -> Result<()> {
    require(
        person(&ctx["actor"], role, &ctx["now"]),
        &format!("Requires an active human {role}."),
    )
}
fn current(ctx: &V, stamp: &V, role: &str) -> bool {
    arr(&ctx["actors"]).iter().any(|a| {
        a["id"] == stamp["by"]
            && a["controller"] == stamp["controller"]
            && person(a, role, &ctx["now"])
    })
}
fn pin(v: &V) -> bool {
    text(v).strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn verify(receipt: &V, key: &V, expected: &V) -> Result<()> {
    require(
        pin(expected)
            && expected == &hash(key)
            && key["kty"] == "EC"
            && key["crv"] == "P-256"
            && key.get("d").is_none(),
        "Wrong source signing key.",
    )?;
    require(
        verify_es256(
            key,
            canonical(&receipt["body"]).as_bytes(),
            text(&receipt["signature"]),
        ),
        "Invalid source signature.",
    )
}
fn stamp(ctx: &V) -> V {
    json!({"id":ctx["id"],"by":ctx["actor"]["id"],"controller":ctx["actor"]["controller"],"at":ctx["now"]})
}
fn ready(state: &V) -> Result<()> {
    require(
        !arr(&state["work"]["missions"]).iter().any(|m| {
            num(&m["reserved"]) != 0
                || arr(&m["tasks"])
                    .iter()
                    .any(|t| !t["lease"].is_null() || t["status"] == "uncertain")
        }),
        "Reconcile outstanding worker leases and reservations before exit.",
    )?;
    require(
        !arr(&state["cases"]["items"]).iter().any(|c| {
            arr(&c["effects"])
                .iter()
                .any(|e| !matches!(text(&e["status"]), "confirmed" | "cancelled"))
        }),
        "Resolve in-flight effects before exit.",
    )?;
    let r = &state["resources"];
    require(
        !arr(&r["accounts"]).iter().any(|a| num(&a["held"]) > 0)
            && !arr(&r["orders"])
                .iter()
                .any(|o| !matches!(text(&o["status"]), "settled" | "cancelled"))
            && !arr(&r["receipts"])
                .iter()
                .any(|r| matches!(text(&r["status"]), "pending" | "disputed")),
        "Resolve outstanding treasury orders, disputes and holds before exit.",
    )?;
    require(
        !arr(&state["adoption"]["batches"])
            .iter()
            .any(|b| matches!(text(&b["status"]), "staged" | "fenced")),
        "Resolve staged sources before exit.",
    )
}
fn manifest(state: &V) -> V {
    V::Array(
        arr(&state["adoption"]["batches"])
            .iter()
            .filter(|b| b["status"] == "active")
            .map(|b| json!({"source":b["source"],"digest":hash(b)}))
            .collect(),
    )
}
fn fields(o: &V, allowed: &str) -> Result<()> {
    require(
        o.as_object()
            .is_some_and(|m| m.keys().all(|k| allowed.split_whitespace().any(|f| f == k))),
        "Unrecognized fields. Do not include credentials, grants, or access tokens.",
    )
}
fn stable(v: &V, min: usize, max: usize) -> bool {
    let s = text(v);
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn identifier(v: &V) -> Result<()> {
    require(
        stable(v, 1, 64),
        "Use a stable identifier of up to 64 letters, digits, dashes or underscores.",
    )
}
fn label(v: &V, max: usize) -> Result<&str> {
    let s = text(v);
    require(
        !s.trim().is_empty() && s.encode_utf16().count() <= max,
        "Missing or oversized text field.",
    )?;
    Ok(s.trim())
}
fn date(v: &V) -> Result<()> {
    require(
        iso(parse_time(v)) == text(v),
        "Use UTC timestamps with milliseconds.",
    )
}
fn cents(v: &V) -> bool {
    v.as_i64()
        .is_some_and(|n| (0..=10_000_000_000).contains(&n))
}
fn definition<'a>(state: &'a V, process: &V) -> Result<&'a V> {
    find(&state["designer"]["definitions"], "object", text(process))
        .ok_or_else(|| err(422, "Select a published process."))
}
fn inspect(input: &V, state: &V, ctx: &V) -> Result<V> {
    fields(input, "source process cutoff controls rows")?;
    identifier(&input["source"])?;
    identifier(&input["process"])?;
    date(&input["cutoff"])?;
    let def = definition(state, &input["process"])?;
    require(
        text(&input["cutoff"]) <= text(&ctx["now"]),
        "Select a published process and an elapsed source cutoff.",
    )?;
    let controls = &input["controls"];
    fields(controls, "objects pendingCents")?;
    require(
        controls["objects"].as_u64().is_some_and(|v| v > 0) && cents(&controls["pendingCents"]),
        "Invalid source controls.",
    )?;
    let rows = arr(&input["rows"]);
    require(
        (1..=100).contains(&rows.len()),
        "Provide 1–100 source rows.",
    )?;
    let mut objects: Vec<V> = vec![];
    let mut deliveries: Vec<V> = vec![];
    let mut issues: Vec<String> = vec![];
    for r in rows {
        fields(
            r,
            "key version observed title history appeal hold deadline obligation",
        )?;
        identifier(&r["key"])?;
        require(
            r["version"]
                .as_u64()
                .is_some_and(|n| (1..=9_007_199_254_740_991).contains(&n)),
            "Invalid source version.",
        )?;
        date(&r["observed"])?;
        date(&r["deadline"])?;
        require(
            text(&r["observed"]) <= text(&input["cutoff"]),
            "Record is newer than the snapshot.",
        )?;
        label(&r["title"], 140)?;
        label(&r["history"], 500)?;
        require(
            r["hold"].is_boolean() && r["appeal"].is_boolean(),
            "Provide hold and appeal flags.",
        )?;
        let debt = r
            .get("obligation")
            .ok_or_else(|| err(422, "Missing obligation."))?;
        if !debt.is_null() {
            fields(debt, "id provider cents")?;
            identifier(&debt["id"])?;
            identifier(&debt["provider"])?;
            require(
                cents(&debt["cents"]) && num(&debt["cents"]) > 0,
                "Obligation requires a positive number of USD cents.",
            )?;
        }
        let prior = objects.iter().position(|o| o["key"] == r["key"]);
        let last = prior.map(|i| &objects[i]);
        let prev = deliveries
            .iter()
            .find(|d| d["key"] == r["key"] && d["version"] == r["version"]);
        let digest = hash(r);
        let reason = if let Some(d) = prev {
            if d["digest"] != digest {
                Some("conflicting source version")
            } else {
                None
            }
        } else if num(&r["version"]) != last.map_or(0, |o| num(&o["version"])) + 1
            || last.is_some_and(|o| text(&r["observed"]) < text(&o["observed"]))
        {
            Some("out-of-order update or missing version")
        } else if last.is_some_and(|o| !o["obligation"].is_null() && &o["obligation"] != debt) {
            Some("unresolved obligation changed")
        } else if !debt.is_null()
            && objects
                .iter()
                .any(|o| o["obligation"]["id"] == debt["id"] && o["key"] != r["key"])
        {
            Some("operation already belongs to another case")
        } else {
            None
        };
        let status = if let Some(problem) = reason {
            issues.push(format!("{} · {problem}", text(&r["key"])));
            "quarantined"
        } else if prev.is_some() {
            "duplicate"
        } else {
            if let Some(idx) = prior {
                objects[idx] = r.clone()
            } else {
                objects.push(r.clone())
            }
            "admitted"
        };
        deliveries
            .push(json!({"key":r["key"],"version":r["version"],"digest":digest,"status":status}));
    }
    let pending: i64 = objects.iter().map(|o| num(&o["obligation"]["cents"])).sum();
    if num(&controls["objects"]) != objects.len() as i64 {
        issues.push("Object count differs from source control.".into())
    }
    if num(&controls["pendingCents"]) != pending {
        issues.push("Unsettled balance differs from source control.".into())
    }
    Ok(
        json!({"source":input["source"],"process":input["process"],"cutoff":input["cutoff"],"objects":objects,
 "deliveries":deliveries,"controls":controls,"issues":issues,"pendingCents":pending,"snapshot":hash(input),"lock":hash(def)}),
    )
}
fn unused_source(state: &V, source: &V) -> Result<()> {
    require(
        !arr(&state["adoption"]["batches"])
            .iter()
            .any(|b| &b["source"] == source && b["status"] != "discarded"),
        "Source already staged or active. Use its existing handover.",
    )
}
fn receive(state: &mut V, cmd: &V, ctx: &V) -> Result<()> {
    authorized(ctx, "owner")?;
    let receipt = &cmd["receipt"];
    let last = &receipt["body"];
    let mut key = &receipt["publicKey"];
    let mut expected = &cmd["pin"];
    if !receipt["keyHistory"].is_null() {
        let (root, chain) = arr(&receipt["keyHistory"])
            .split_first()
            .ok_or_else(|| err(422, "Missing transfer root."))?;
        key = &root["publicKey"];
        require(
            &root["kid"] == expected && hash(key) == *expected,
            "Invalid transfer root.",
        )?;
        for next in chain {
            let transition = &next["transition"];
            verify(transition, key, expected)?;
            key = &next["publicKey"];
            let rotation = json!({"type":"web5.rotate.v1","purpose":"journal","previousKid":expected,"kid":next["kid"],"publicKey":key});
            require(
                transition["body"] == rotation && next["kid"] == hash(key),
                "Invalid rotation chain.",
            )?;
            expected = &next["kid"];
        }
        require(expected == &last["signingKid"], "Wrong final generation.")?;
    }
    verify(receipt, key, expected)?;
    let sealed = &last["command"];
    let realm = &state["adoption"]["realm"];
    require(
        pin(&cmd["head"]) && cmd["head"] == hash(last),
        "Final cutoff differs from trusted receipt.",
    )?;
    date(&last["time"])?;
    require(
        sealed["type"] == "adopt.seal"
            && &sealed["destination"] == realm
            && &last["realm"] != realm
            && text(&last["time"]) <= text(&ctx["now"]),
        "A signed final cutoff addressed to this realm is required.",
    )?;
    let src = &cmd["batch"];
    let digest = hash(src);
    require(
        src["status"] == "active"
            && arr(&sealed["manifest"])
                .iter()
                .any(|m| m["source"] == src["source"] && m["digest"] == digest),
        "Batch does not match final signed manifest.",
    )?;
    // Even a valid foreign signature is not authority to install arbitrary
    // records. Reconcile the final values and prior provider receipts locally.
    require(
        src["receipts"].is_array()
            && src["links"].is_array()
            && src["issues"]
                .as_array()
                .is_some_and(|issues| issues.is_empty())
            && pin(&src["snapshot"])
            && !text(&src["admitted"]["writerGeneration"]).is_empty(),
        "Invalid admitted source shape.",
    )?;
    let mut latest = src["objects"].clone();
    for row in latest
        .as_array_mut()
        .ok_or_else(|| err(422, "Missing transferred objects."))?
    {
        require(
            row.is_object() && row["version"].as_u64().is_some_and(|n| n > 0),
            "Invalid transferred object.",
        )?;
        row["version"] = json!(1);
    }
    let summary = inspect(
        &json!({"source":src["source"],"process":src["process"],"cutoff":src["cutoff"],
      "controls":src["controls"],"rows":latest}),
        state,
        ctx,
    )?;
    require(
        arr(&summary["issues"]).is_empty()
            && arr(&summary["objects"]).len() == arr(&src["objects"]).len()
            && summary["pendingCents"] == src["pendingCents"],
        "Unreconciled transfer controls.",
    )?;
    let mut recorded = std::collections::HashSet::new();
    for prior in arr(&src["receipts"]) {
        let id = text(&prior["key"]);
        let record = find(&src["objects"], "key", id)
            .ok_or_else(|| err(422, "Unknown transferred disposition."))?;
        require(
            recorded.insert(id)
                && !record["obligation"].is_null()
                && record["obligation"]["provider"] == prior["provider"]
                && matches!(text(&prior["outcome"]), "cancelled" | "confirmed"),
            "Conflicting transferred disposition.",
        )?;
    }
    unused_source(state, &src["source"])?;
    let def = definition(state, &src["process"])?;
    require(
        src["lock"] == hash(def) && src["process"] != "process-change",
        "Publish and validate the matching destination definition first.",
    )?;
    let batch = merge(
        src,
        &json!({"id":ctx["id"],"revision":1,"status":"staged","links":[],
 "migrated":{"realm":last["realm"],"generation":src["admitted"]["writerGeneration"],"links":src["links"],"head":cmd["head"]},
 "staged":stamp(ctx),"admitted":null,"stopped":null,"sourcePin":cmd["pin"]}),
    );
    push(&mut state["adoption"]["batches"], batch);
    Ok(())
}

fn transition(state: &mut V, cmd: &V, ctx: &V, op: &str) -> Result<()> {
    let role = match op {
        "stage" | "discard" | "open" => "owner",
        "admit" => "publisher",
        "stop" | "settle" => "reconciler",
        _ => return Err(err(422, "Unknown handover action.")),
    };
    authorized(ctx, role)?;
    let a = &state["adoption"];
    let actor = &ctx["actor"];
    let sign = stamp(ctx);
    if op == "stage" {
        require(
            pin(&cmd["sourcePin"]),
            "Pin the source public key fingerprint.",
        )?;
        require(
            cmd["snapshot"]["process"] != "process-change",
            "Use a published business process.",
        )?;
        let p = inspect(&cmd["snapshot"], state, ctx)?;
        unused_source(state, &p["source"])?;
        let batch = merge(
            &p,
            &json!({"id":ctx["id"],"staged":sign,"status":"staged","revision":1,"links":[],"receipts":[],"sourcePin":cmd["sourcePin"]}),
        );
        push(&mut state["adoption"]["batches"], batch);
        return Ok(());
    }
    let idx = arr(&a["batches"])
        .iter()
        .position(|b| b["id"] == cmd["batchId"])
        .ok_or_else(|| err(422, "Unknown source."))?;
    let mut b = a["batches"][idx].clone();
    require(
        b["revision"] == cmd["revision"] && b["snapshot"] == cmd["snapshotHash"],
        "Refresh the handover and review the pinned snapshot.",
    )?;
    match op {
        "discard" => {
            require(
                b["status"] == "staged",
                "Only a staging copy can be discarded.",
            )?;
            b["status"] = json!("discarded");
            b["discarded"] = sign;
        }
        "stop" | "admit" => {
            require(
                arr(&b["issues"]).is_empty()
                    && b["lock"] == hash(definition(state, &b["process"])?),
                "Resolve discrepancies and restage the current definition.",
            )?;
            require(
                b["staged"]["controller"] != actor["controller"]
                    && current(ctx, &b["staged"], "owner"),
                "Requires a current independent source owner.",
            )?;
            if op == "stop" {
                require(
                    b["status"] == "staged" && cmd["cutoff"] == b["cutoff"],
                    "Verify the exact final source cutoff.",
                )?;
                require(
                    cmd["sourcePin"] == b["sourcePin"],
                    "Independently verify the source signing fingerprint.",
                )?;
                if b["migrated"].is_null() {
                    let r = &cmd["receipt"];
                    verify(r, &r["publicKey"], &b["sourcePin"])?;
                    require(
                        r["body"]
                            == json!({"type":"web5.source-stop/1","destination":a["realm"],"source":b["source"],"snapshot":b["snapshot"],"cutoff":b["cutoff"],"stopped":true}),
                        "Source-stop receipt does not bind this snapshot and destination.",
                    )?;
                }
                b["stopped"] = merge(
                    &sign,
                    &json!({"reference":label(&cmd["reference"],140)?,"cutoff":b["cutoff"]}),
                );
                b["status"] = json!("fenced");
            } else {
                require(
                    b["status"] == "fenced"
                        && current(ctx, &b["stopped"], "reconciler")
                        && actor["controller"] != b["stopped"]["controller"],
                    "An independent source-stop receipt is required.",
                )?;
                require(
                    cmd["stopId"] == b["stopped"]["id"],
                    "Review the final source-stop receipt.",
                )?;
                b["admitted"] = merge(&sign, &json!({"writerGeneration":ctx["id"]}));
                b["status"] = json!("active");
            }
        }
        "open" | "settle" => {
            require(
                b["status"] == "active" && cmd["generation"] == b["admitted"]["writerGeneration"],
                "Requires current writer authority.",
            )?;
            let key = text(&cmd["key"]);
            let record = find(&b["objects"], "key", key)
                .ok_or_else(|| err(422, "Unknown source record."))?;
            if op == "open" {
                require(
                    find(&b["links"], "key", key).is_none(),
                    "Already linked to a review case.",
                )?;
                require(
                    hash(definition(state, &b["process"])?) == b["lock"],
                    "Pinned definition unavailable. Reconcile version before resuming.",
                )?;
                let case_id = format!("legacy-{}", &hash(&json!([b["source"], key]))[7..31]);
                let open = json!({"type":"case.open","process":b["process"],"caseId":case_id,"title":format!("Review · {}",text(&record["title"]))});
                crate::cases::apply(&mut state["cases"], &open, ctx)?;
                push(
                    &mut b["links"],
                    merge(&sign, &json!({"key":key,"caseId":case_id})),
                );
            } else {
                require(
                    !record["obligation"].is_null()
                        && record["obligation"]["provider"] == cmd["provider"],
                    "Provider reference must match.",
                )?;
                require(
                    find(&b["receipts"], "key", key).is_none(),
                    "This operation was already reconciled.",
                )?;
                require(
                    matches!(text(&cmd["outcome"]), "confirmed" | "cancelled"),
                    "Select the provider outcome.",
                )?;
                push(
                    &mut b["receipts"],
                    merge(
                        &sign,
                        &json!({"key":key,"provider":cmd["provider"],"outcome":cmd["outcome"],"reference":label(&cmd["reference"],140)?}),
                    ),
                );
            }
        }
        _ => return Err(err(422, "Unknown handover action.")),
    }
    b["revision"] = json!(num(&b["revision"]) + 1);
    state["adoption"]["batches"][idx] = b;
    Ok(())
}
pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<bool> {
    let Some(op) = text(&cmd["type"]).strip_prefix("adopt.") else {
        return Ok(false);
    };
    guard(state, cmd, ctx)?;
    let a = &state["adoption"];
    require(
        !text(&a["realm"]).is_empty(),
        "Handover is unavailable for this workspace.",
    )?;
    let x = &a["exit"];
    let actor = &ctx["actor"];
    match op {
        "exit" => {
            authorized(ctx, "owner")?;
            require(
                stable(&cmd["destination"], 8, 128) && cmd["destination"] != a["realm"],
                "Choose a different receiving realm.",
            )?;
            require(
                arr(&ctx["actors"]).iter().any(|v| {
                    person(v, "reconciler", &ctx["now"]) && v["controller"] != actor["controller"]
                }),
                "Enroll an independent reconciler first.",
            )?;
            ready(state)?;
            state["adoption"]["exit"] = merge(
                &stamp(ctx),
                &json!({"status":"paused","destination":cmd["destination"],"manifest":manifest(state)}),
            );
        }
        "cancel" => {
            authorized(ctx, "owner")?;
            require(
                x["status"] == "paused" && x["id"] == cmd["proposal"],
                "Current owner and paused transfer required.",
            )?;
            state["adoption"]["exit"] = V::Null;
        }
        "seal" => {
            authorized(ctx, "reconciler")?;
            require(
                x["status"] == "paused" && actor["controller"] != x["controller"],
                "Independent reconciler required.",
            )?;
            require(
                current(ctx, x, "owner"),
                "Founding approval no longer current.",
            )?;
            require(
                cmd["proposal"] == x["id"]
                    && cmd["destination"] == x["destination"]
                    && cmd["manifest"] == x["manifest"]
                    && cmd["manifest"] == manifest(state),
                "Review the exact transfer packet.",
            )?;
            ready(state)?;
            state["adoption"]["exit"] = merge(
                x,
                &json!({"status":"sealed","witness":actor["id"],"sealedAt":ctx["now"],"sealId":ctx["id"]}),
            );
        }
        "receive" => receive(state, cmd, ctx)?,
        _ => transition(state, cmd, ctx, op)?,
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context(role: &str, id: &str) -> V {
        let actors: Vec<V> = ["owner", "reconciler", "publisher"]
            .iter()
            .map(|name| json!({"kind":"person","id":name,"controller":name,"roles":[name]}))
            .collect();
        let actor = actors.iter().find(|a| a["id"] == role).unwrap();
        json!({"actors":actors,"actor":actor,"now":"2026-01-03T12:00:00.000Z","id":id})
    }
    fn workspace(realm: &str) -> V {
        let mut state = json!({"designer":{"definitions":[{"object":"review"}]},"cases":{"items":[]},"work":{"missions":[]}});
        init(&mut state, &V::Null, &json!({"realm":realm})).unwrap();
        state
    }
    fn snapshot() -> V {
        let record = json!({"key":"case7","version":1,"observed":"2026-01-02T00:00:00.000Z","deadline":"2026-01-04T00:00:00.000Z",
    "title":"Appeal","history":"Approval missing","appeal":true,"hold":true,"obligation":{"id":"refund","provider":"bank","cents":8400}});
        json!({"source":"archive","cutoff":"2026-01-03T00:00:00.000Z","process":"review","controls":{"objects":1,"pendingCents":8400},"rows":[record,record]})
    }
    fn signed(key: &V, body: &V) -> V {
        json!({"publicKey":public_jwk(key),"body":body,"signature":sign_es256(key,canonical(body).as_bytes()).unwrap()})
    }
    #[test]
    fn stage_preserves_gaps_and_refuses_unknown_fields() {
        let state = workspace("source-journal");
        let ctx = context("owner", "1");
        let mut s = snapshot();
        let packet = inspect(&s, &state, &ctx).unwrap();
        // Original JS inspect() canonical digest, including the duplicate delivery.
        assert_eq!(
            hash(&packet),
            "sha256:d7f88c089fa7fa810e8753b865e6056750c6744e4338d84a0a5df1e4d98b6eed"
        );
        assert_eq!(packet["pendingCents"], 8400);
        assert_eq!(packet["deliveries"][1]["status"], "duplicate");
        assert_eq!(packet["objects"][0]["deadline"], s["rows"][0]["deadline"]);
        s["rows"][1]["version"] = json!(3);
        let bad = inspect(&s, &state, &ctx).unwrap();
        assert_eq!(bad["deliveries"][1]["status"], "quarantined");
        assert_eq!(arr(&bad["issues"]).len(), 1);
        s["rows"][0]["credential"] = json!("forbidden");
        assert!(inspect(&s, &state, &ctx).is_err())
    }
    #[test]
    fn exit_blocks_unresolved_work_and_changes() {
        let mut state = workspace("source-journal");
        let cmd = json!({"type":"adopt.exit","destination":"approved-target"});
        let ctx = context("owner", "a");
        state["resources"] = json!({"accounts":[{"held":1}]});
        assert!(apply(&mut state, &cmd, &ctx).is_err());
        state["resources"] = V::Null;
        state["work"]["missions"] = json!([{"tasks":[{"lease":{"holder":"operator"}}]}]);
        assert!(apply(&mut state, &cmd, &ctx).is_err());
        state["work"]["missions"] = json!([]);
        apply(&mut state, &cmd, &ctx).unwrap();
        assert!(guard(&state, &json!({"type":"member.join"}), &ctx).is_err());
        apply(
            &mut state,
            &json!({"type":"adopt.cancel","proposal":"a"}),
            &ctx,
        )
        .unwrap();
        guard(&state, &json!({"type":"member.join"}), &ctx).unwrap()
    }
    #[test]
    fn independent_cutover_and_pinned_destination() {
        let mut state = workspace("source-journal");
        let key = gen_jwk();
        let pin = hash(&public_jwk(&key));
        let data = snapshot();
        let digest = hash(&data);
        let stop_body = json!({"type":"web5.source-stop/1","destination":"source-journal","source":"archive","snapshot":digest,"cutoff":data["cutoff"],"stopped":true});
        let stage = json!({"type":"adopt.stage","snapshot":data,"sourcePin":pin});
        apply(&mut state, &stage, &context("owner", "1")).unwrap();
        let mut stop = json!({"type":"adopt.stop","batchId":"1","revision":1,"snapshotHash":digest,"sourcePin":pin,"cutoff":data["cutoff"],"reference":"signed cutoff","receipt":signed(&gen_jwk(),&stop_body)});
        let receiver = context("reconciler", "2");
        assert!(apply(&mut state, &stop, &receiver).is_err());
        stop["receipt"] = signed(&key, &stop_body);
        apply(&mut state, &stop, &receiver).unwrap();
        let admit = json!({"type":"adopt.admit","batchId":"1","revision":2,"snapshotHash":digest,"stopId":"2"});
        apply(&mut state, &admit, &context("publisher", "3")).unwrap();
        let exit = json!({"type":"adopt.exit","destination":"approved-target"});
        apply(&mut state, &exit, &context("owner", "4")).unwrap();
        let seal = json!({"type":"adopt.seal","destination":"approved-target","proposal":"4","manifest":manifest(&state)});
        assert!(apply(&mut state, &seal, &context("owner", "5")).is_err());
        apply(&mut state, &seal, &context("reconciler", "6")).unwrap();
        assert!(guard(&state, &json!({"type":"adopt.cancel"}), &receiver).is_err());
        let body = json!({"time":receiver["now"],"command":seal,"realm":"source-journal"});
        let request = json!({"type":"adopt.receive","batch":state["adoption"]["batches"][0],"pin":pin,"head":hash(&body),"receipt":signed(&key,&body)});
        let owner = context("owner", "7");
        assert!(apply(&mut workspace("another-target"), &request, &owner).is_err());
        let mut dest = workspace("approved-target");
        apply(&mut dest, &request, &owner).unwrap();
        assert!(apply(&mut dest, &request, &owner).is_err());
        let b = &dest["adoption"]["batches"][0];
        assert!(b["admitted"].is_null());
        assert_eq!(b["status"], "staged");
        assert_eq!(b["pendingCents"], 8400);
        assert_eq!(b["objects"][0]["appeal"], true);
        let next = gen_jwk();
        let public = public_jwk(&next);
        let kid = hash(&public);
        let transition = signed(
            &key,
            &json!({"type":"web5.rotate.v1","purpose":"journal","previousKid":pin,"kid":kid,"publicKey":public}),
        );
        let mut rotated = request.clone();
        let latest = merge(&body, &json!({"signingKid":kid}));
        rotated["head"] = json!(hash(&latest));
        rotated["receipt"] = signed(&next, &latest);
        rotated["receipt"]["keyHistory"] = json!([
          {"kid":pin,"publicKey":public_jwk(&key)},
          {"kid":kid,"publicKey":public,"transition":transition}
        ]);
        apply(&mut workspace("approved-target"), &rotated, &owner).unwrap();
        rotated["receipt"]["keyHistory"][1]["transition"]["signature"] = json!("broken");
        assert!(apply(&mut workspace("approved-target"), &rotated, &owner).is_err());
    }
}
