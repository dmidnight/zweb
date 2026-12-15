//! Treasury authorization, observation, settlement and custody succession.
//! An instruction is a journal decision. External custody requires a receipt.
use crate::common::*;
use crate::governance::{actors_at, epoch};
use std::collections::HashSet;

const HOUR: i64 = 3_600_000;
const MAX: i64 = 1_000_000_000_000;

fn field(v: &V) -> Result<&str> {
    let s = text(v);
    require(
        !s.trim().is_empty() && s.encode_utf16().count() <= 500,
        "Provide evidence or a reference (up to 500 characters).",
    )?;
    Ok(s.trim())
}
fn qty(v: &V, min: i64, max: i64) -> Result<i64> {
    v.as_i64()
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| err(422, "Quantity must be an integer within the allowed range."))
}
fn end(cmd: &V, t: i64) -> Result<String> {
    let e = parse_time(&cmd["endsAt"]);
    require(
        t < e && e <= t + 366 * 24 * HOUR,
        "Choose an end within one year.",
    )?;
    Ok(iso(e))
}
fn stamp(ctx: &V) -> V {
    json!({"id":ctx["id"],"actor":ctx["actor"]["id"],"at":ctx["now"]})
}
fn proof(ctx: &V) -> V {
    merge(
        &stamp(ctx),
        &json!({"controller":ctx["actor"]["controller"]}),
    )
}
fn incident(a: &mut V, ctx: &V, reason: &str, claim: V) {
    let i = merge(
        &proof(ctx),
        &json!({"id":format!("{}:{}",text(&ctx["id"]),arr(&a["incidents"]).len()),"reason":reason,"claim":claim,"sourceSequence":a["sequence"],"resolution":null}),
    );
    push(&mut a["incidents"], i)
}
fn role(p: &V, r: &str) -> bool {
    has(&p["roles"], r)
}
fn person<'a>(ctx: &'a V, id: &V) -> &'a V {
    arr(&ctx["actors"])
        .iter()
        .find(|p| p["id"] == *id)
        .unwrap_or(&V::Null)
}
fn frozen(a: &V) -> bool {
    arr(&a["incidents"])
        .iter()
        .any(|i| i["resolution"].is_null())
}
fn blocked(a: &V) -> bool {
    arr(&a["cutoffs"])
        .iter()
        .any(|c| c["confirmed"].is_null() || c["mandate"] == a["mandate"]["digest"])
}
fn cutoff(a: &mut V, ctx: &V) {
    let m = &a["mandate"];
    if arr(&a["cutoffs"])
        .iter()
        .any(|c| c["mandate"] == m["digest"])
    {
        return;
    }
    let row = json!({"mandate":m["digest"],"custodian":m["custodian"],"controller":m["control"],"emergency":m["emergency"],
 "method":m["method"],"freezeRoute":m["freezeRoute"],"at":ctx["now"],"deadline":iso(parse_time(&ctx["now"])+num(&m["hours"])*HOUR)});
    push(&mut a["cutoffs"], row)
}
pub fn init(state: &mut V, _user: &V, _options: &V) -> Result<()> {
    state["resources"] = json!({"accounts":[],"orders":[],"journal":[],"receipts":[]});
    Ok(())
}
pub fn after_apply(state: &mut V, _cmd: &V, ctx: &V) -> Result<()> {
    if arr(&state["resources"]["accounts"]).is_empty() {
        return Ok(());
    }
    let g = state["governance"].clone();
    let people = actors_at(&g, text(&ctx["now"]));
    for a in state["resources"]["accounts"]
        .as_array_mut()
        .ok_or_else(|| err(422, "Malformed allocation journal."))?
    {
        let m = &a["mandate"];
        if !arr(&people).iter().any(|p| {
            p["id"] == m["custodian"] && p["controller"] == m["control"] && role(p, "custodian")
        }) || epoch(&g, text(&m["custodian"]), "custodian") != num(&m["epoch"])
        {
            cutoff(a, ctx)
        }
    }
    Ok(())
}
fn mandate(a: &mut V, g: &V, c: &V, x: &V) -> Result<()> {
    let actor = &x["actor"];
    require(
        role(actor, "owner"),
        "Only an owner can designate controls.",
    )?;
    let cust = person(x, &c["custodian"]);
    let emergency = person(x, &c["emergency"]);
    let mut sources = vec![c["source"].clone()];
    if !text(&c["second"]).is_empty() {
        sources.push(c["second"].clone())
    }
    let mut controllers = Vec::new();
    for id in &sources {
        let p = person(x, id);
        require(
            role(p, "oracle") && !text(&p["controller"]).is_empty(),
            "Select eligible sources.",
        )?;
        controllers.push(p["controller"].clone())
    }
    require(
        cust["kind"] == "person"
            && role(cust, "custodian")
            && emergency["kind"] == "person"
            && role(emergency, "reconciler"),
        "Select eligible officers and sources.",
    )?;
    let mut distinct = HashSet::new();
    for v in controllers.iter().chain([
        &actor["controller"],
        &cust["controller"],
        &emergency["controller"],
    ]) {
        require(
            distinct.insert(text(v)),
            "Controls require separate controllers.",
        )?
    }
    let ep = epoch(g, text(&cust["id"]), "custodian");
    if !a["mandate"].is_null()
        && (a["mandate"]["custodian"] != cust["id"] || a["mandate"]["epoch"] != ep)
    {
        cutoff(a, x)
    }
    let m = merge(
        &proof(x),
        &json!({"accountId":a["id"],"unit":a["unit"],"sources":sources,"controllers":controllers,
 "scope":field(&c["scope"])?,"custodian":cust["id"],"control":cust["controller"],"emergency":emergency["id"],
 "epoch":ep,"method":field(&c["method"])?,"freezeRoute":field(&c["freezeRoute"])?,"hours":qty(&c["hours"],1,720)?,
 "freshness":qty(&c["freshness"],1,168)?,"evidence":field(&c["evidence"])?,"version":arr(&a["history"]).len()+1}),
    );
    let signed = merge(&m, &json!({"digest":hash(&m)}));
    a["mandate"] = signed.clone();
    push(&mut a["history"], signed);
    a["provider"] = c["source"].clone();
    Ok(())
}
fn observe(a: &mut V, c: &V, x: &V) -> Result<()> {
    let m = a["mandate"].clone();
    let p = &x["actor"];
    require(
        role(p, "oracle")
            && arr(&m["sources"])
                .iter()
                .enumerate()
                .any(|(i, id)| *id == p["id"] && m["controllers"][i] == p["controller"]),
        "Only a designated oracle may sign this statement.",
    )?;
    let seq = qty(&c["sequence"], 1, MAX)?;
    let row = merge(
        &proof(x),
        &json!({"amount":qty(&c["amount"],0,MAX)?,"sequence":seq,
 "upstream":field(&c["upstream"])?.to_lowercase(),"evidence":field(&c["evidence"])?,"mandate":m["digest"],"policy":x["policy"],"consumed":a["consumed"]}),
    );
    if let Some(old) = arr(&a["reports"])
        .iter()
        .find(|r| r["actor"] == p["id"] && r["mandate"] == m["digest"] && r["sequence"] == seq)
    {
        if ["amount", "upstream", "evidence"]
            .iter()
            .any(|k| old[*k] != row[*k])
        {
            incident(a, x, "Conflicting observation", row)
        }
        return Ok(());
    }
    require(
        seq == num(&a["sequence"]) + 1,
        "Sequence changed. Refresh and review.",
    )?;
    push(&mut a["reports"], row.clone());
    let reports: Vec<V> = arr(&a["reports"])
        .iter()
        .filter(|r| r["sequence"] == seq && r["mandate"] == m["digest"])
        .cloned()
        .collect();
    if reports.len() < arr(&m["sources"]).len() {
        return Ok(());
    }
    a["sequence"] = json!(seq);
    if ["upstream", "evidence"].iter().any(|k| {
        reports
            .iter()
            .map(|r| text(&r[*k]))
            .collect::<HashSet<_>>()
            .len()
            != reports.len()
    }) || reports.iter().any(|r| {
        ["amount", "consumed", "policy"]
            .iter()
            .any(|k| r[*k] != row[*k])
    }) {
        incident(
            a,
            x,
            "Independent backing reports disagree or share a source",
            json!(reports),
        );
        return Ok(());
    }
    let expiry = iso(parse_time(&reports[0]["at"]) + HOUR * num(&m["freshness"]));
    push(
        &mut a["observations"],
        merge(&row, &json!({"reports":reports,"expires":expiry})),
    );
    if num(&row["amount"]) < num(&a["held"]) {
        incident(a, x, "Backing below outstanding commitments", row)
    }
    Ok(())
}
fn latest(a: &V, x: &V) -> Result<V> {
    let t = parse_time(&x["now"]);
    let r = arr(&a["observations"])
        .last()
        .filter(|r| parse_time(&r["at"]) <= t && t < parse_time(&r["expires"]))
        .ok_or_else(|| err(422, "Record a current provider statement first."))?;
    require(
        r["mandate"] == a["mandate"]["digest"]
            && arr(&r["reports"]).iter().all(|report| {
                let source = person(x, &report["actor"]);
                role(source, "oracle")
                    && source["controller"] == report["controller"]
                    && source["controller"] != x["actor"]["controller"]
            }),
        "The approved sources must remain independent and enrolled.",
    )?;
    Ok(r.clone())
}
fn current(a: &V, r: &V, x: &V) -> bool {
    r["policy"] == x["policy"]
        && r["sequence"] == a["sequence"]
        && !arr(&a["reports"]).iter().any(|p| {
            p["mandate"] == a["mandate"]["digest"] && num(&p["sequence"]) > num(&r["sequence"])
        })
}
fn backing(a: &V, r: &V) -> i64 {
    num(&r["amount"]) - num(&a["held"]) - (num(&a["consumed"]) - num(&r["consumed"])).max(0)
}
fn post(
    s: &mut V,
    a: &mut V,
    o: &V,
    x: &V,
    from: &str,
    to: &str,
    amount: i64,
    why: &str,
    reference: &V,
) -> Result<()> {
    if amount == 0 {
        return Ok(());
    }
    require(
        amount > 0 && num(&a[from]) >= amount,
        "Insufficient capacity.",
    )?;
    a[from] = json!(num(&a[from]) - amount);
    a[to] = json!(num(&a[to]) + amount);
    let period = if why == "close" || o["period"].is_null() {
        &a["period"]
    } else {
        &o["period"]
    };
    push(
        &mut s["journal"],
        merge(
            &stamp(x),
            &json!({"period":period,"unit":a["unit"],"accountId":a["id"],"operation":o["id"],"amount":amount,"from":from,"to":to,"why":why,"reference":reference}),
        ),
    );
    Ok(())
}
fn release(a: &V, o: &V) -> &'static str {
    if a["closed"] == true || o["period"] != a["period"] {
        "retired"
    } else {
        "available"
    }
}
fn dispute(s: &mut V, a: &mut V, x: &V, i: usize, reason: &str) {
    let row = &mut s["receipts"][i];
    row["status"] = json!("disputed");
    incident(
        a,
        x,
        reason,
        json!({"reference":row["reference"],"digest":row["digest"]}),
    )
}
fn refund(s: &mut V, a: &mut V, o: &V, x: &V, i: usize) -> Result<()> {
    let row = s["receipts"][i].clone();
    let Some(j) = arr(&s["receipts"])
        .iter()
        .position(|f| f["orderId"] == o["id"] && f["reference"] == row["fill"])
    else {
        return Ok(());
    };
    let f = &s["receipts"][j];
    let amount = num(&row["amount"]);
    if f["kind"] == "refund"
        || f["status"] != "posted"
        || amount > num(&f["amount"]) - num(&f["refunded"])
    {
        dispute(s, a, x, i, "Refund exceeds the original fill");
        return Ok(());
    }
    let total = num(&f["refunded"]) + amount;
    post(
        s,
        a,
        o,
        x,
        "consumed",
        "retired",
        amount,
        "refund",
        &row["reference"],
    )?;
    s["receipts"][i]["status"] = json!("posted");
    s["receipts"][j]["refunded"] = json!(total);
    Ok(())
}
fn receipt(s: &mut V, a: &mut V, o: &mut V, c: &V, x: &V) -> Result<()> {
    let p = &x["actor"];
    let ctl = &p["controller"];
    let m = &a["mandate"];
    require(
        !o["dispatch"].is_null()
            && role(p, "reconciler")
            && !arr(&m["controllers"]).contains(ctl)
            && ![
                &m["control"],
                &o["controller"],
                &o["dispatch"]["controller"],
                &o["beneficiary"],
            ]
            .contains(&ctl),
        "Independent reconciliation required.",
    )?;
    let kind = text(&c["kind"]);
    require(
        matches!(kind, "partial" | "final" | "refund"),
        "Unknown receipt type.",
    )?;
    let amount = qty(&c["amount"], 0, MAX)?;
    let fee = if c["fee"].is_null() {
        0
    } else {
        qty(&c["fee"], 0, MAX)?
    };
    let reference = field(&c["reference"])?;
    let fill = if kind == "refund" {
        json!(field(&c["fill"])?)
    } else {
        V::Null
    };
    let claim = json!({"accountId":a["id"],"orderId":o["id"],"reference":reference,"amount":amount,"fee":fee,"kind":kind,"fill":fill,"evidence":field(&c["evidence"])?});
    let digest = hash(&claim);
    if let Some(old) = arr(&s["receipts"])
        .iter()
        .find(|r| r["accountId"] == a["id"] && r["reference"] == reference)
    {
        if old["digest"] != digest {
            incident(a, x, "Conflicting provider receipt", claim)
        }
        return Ok(());
    }
    let i = arr(&s["receipts"]).len();
    push(
        &mut s["receipts"],
        merge(
            &merge(&stamp(x), &claim),
            &json!({"digest":digest,"status":"pending","refunded":0}),
        ),
    );
    if kind == "refund" {
        require(
            amount > 0 && fee == 0 && fill != reference,
            "Invalid refund.",
        )?;
        return refund(s, a, o, x, i);
    }
    let held = num(&o["held"]);
    if o["status"] != "sent" || amount + fee > held {
        dispute(s, a, x, i, "Unexpected settlement");
        return Ok(());
    }
    post(
        s,
        a,
        o,
        x,
        "held",
        "consumed",
        amount + fee,
        "settle",
        &json!(reference),
    )?;
    o["held"] = json!(held - amount - fee);
    s["receipts"][i]["status"] = json!("posted");
    if kind == "final" {
        post(
            s,
            a,
            o,
            x,
            "held",
            release(a, o),
            num(&o["held"]),
            "release",
            &json!(reference),
        )?;
        o["held"] = json!(0);
        o["status"] = json!("settled")
    }
    for j in 0..i {
        let r = &s["receipts"][j];
        if r["orderId"] == o["id"] && r["status"] == "pending" && r["fill"] == reference {
            refund(s, a, o, x, j)?
        }
    }
    Ok(())
}
fn transition(s: &mut V, a: &mut V, g: &V, c: &V, x: &V, kind: &str) -> Result<()> {
    let p = &x["actor"];
    let ctl = &p["controller"];
    require(
        kind == "observe" || p["kind"] == "person",
        "Only enrolled members may act.",
    )?;
    let time = parse_time(&x["now"]);
    let m = a["mandate"].clone();
    let owner = role(p, "owner");
    match kind {
        "register" | "mandate" => return mandate(a, g, c, x),
        "observe" => return observe(a, c, x),
        "renew" => {
            require(
                owner && a["closed"] == true && !blocked(a) && !frozen(a),
                "Close and reconcile the current allocation first.",
            )?;
            let limit = qty(&c["issued"], 1, MAX)?;
            let r = latest(a, x)?;
            require(
                current(a, &r, x)
                    && num(&r["sequence"]) > num(&a["closedSequence"])
                    && !arr(&m["controllers"]).contains(ctl),
                "New independent backing required after period close.",
            )?;
            require(
                limit <= backing(a, &r),
                "Insufficient backing after carryover.",
            )?;
            require(
                num(&a["issued"]) + limit <= 9_007_199_254_740_991,
                "Allocation overflow.",
            )?;
            a["period"] = json!(num(&a["period"]) + 1);
            a["endsAt"] = json!(end(c, time)?);
            a["issued"] = json!(num(&a["issued"]) + limit);
            a["available"] = json!(num(&a["available"]) + limit);
            a["closed"] = json!(false);
            push(
                &mut s["journal"],
                merge(
                    &proof(x),
                    &json!({"period":a["period"],"unit":a["unit"],"accountId":a["id"],"operation":null,"amount":limit,"from":"issued","to":"available","why":"renew","reference":r["id"],"evidence":field(&c["evidence"])?}),
                ),
            );
            return Ok(());
        }
        "confirm" => {
            let row = a["cutoffs"]
                .as_array_mut()
                .ok_or_else(|| err(422, "Malformed allocation journal."))?
                .iter_mut()
                .find(|row| row["mandate"] == c["digest"] && row["confirmed"].is_null())
                .ok_or_else(|| err(422, "Independent review required."))?;
            require(
                role(p, "reconciler")
                    && ![&m["control"], &row["controller"], &m["controller"]].contains(&ctl),
                "Independent review required.",
            )?;
            require(
                row["mandate"] != m["digest"],
                "Appoint a replacement first.",
            )?;
            if time >= parse_time(&row["deadline"]) {
                field(&c["escalation"])?;
            }
            row["confirmed"] = merge(
                &proof(x),
                &json!({"evidence":field(&c["evidence"])?,"escalation":c["escalation"]}),
            );
            return Ok(());
        }
        "resolve" => {
            require(
                role(p, "reconciler")
                    && ctl != &m["control"]
                    && ctl != &m["controller"]
                    && !arr(&m["controllers"]).contains(ctl),
                "An independent reconciler is required.",
            )?;
            let r = latest(a, x)?;
            let i = arr(&a["incidents"])
                .iter()
                .find(|i| i["id"] == c["incidentId"] && i["resolution"].is_null())
                .ok_or_else(|| err(422, "Unknown incident."))?;
            require(
                i["controller"] != *ctl,
                "Use another independent reconciler.",
            )?;
            require(
                parse_time(&r["at"]) >= parse_time(&i["at"])
                    && num(&r["amount"]) >= num(&a["held"])
                    && num(&r["sequence"]) > num(&i["sourceSequence"]),
                "Record a newer statement covering all holds.",
            )?;
            let value = merge(
                &stamp(x),
                &json!({"statement":r["id"],"evidence":field(&c["evidence"])?}),
            );
            let idx = arr(&a["incidents"])
                .iter()
                .position(|i| i["id"] == c["incidentId"])
                .ok_or_else(|| err(422, "Malformed allocation journal."))?;
            a["incidents"][idx]["resolution"] = value;
            return Ok(());
        }
        _ => {}
    }
    let order_idx = arr(&s["orders"])
        .iter()
        .position(|o| o["accountId"] == a["id"] && o["id"] == c["orderId"]);
    let mut o = order_idx.map(|i| s["orders"][i].clone()).unwrap_or(V::Null);
    if kind == "close" {
        require(
            owner && a["closed"] == false && !frozen(a),
            "An owner must close an open account.",
        )?;
        post(
            s,
            a,
            &o,
            x,
            "available",
            "retired",
            num(&a["available"]),
            "close",
            &V::Null,
        )?;
        a["closed"] = json!(true);
        a["closedSequence"] = a["sequence"].clone();
        return Ok(());
    }
    let policy = hash(&json!([x["policy"], m["digest"], a["period"]]));
    if matches!(kind, "request" | "approve" | "dispatch") {
        require(time < parse_time(&a["endsAt"]), "Allocation period ended.")?;
        require(
            !blocked(a),
            "Reconcile all external custody cutovers first.",
        )?;
        require(
            role(person(x, &m["custodian"]), "custodian")
                && role(person(x, &m["emergency"]), "reconciler"),
            "Refresh the custody mandate.",
        )?;
        require(
            a["closed"] == false && !frozen(a),
            "The account is closed or under review.",
        )?;
    }
    if kind == "request" {
        require(role(p, "buyer"), "A buyer must request the allocation.")?;
        let recipient = person(x, &c["recipient"]);
        require(
            !text(&recipient["controller"]).is_empty(),
            "Choose an enrolled recipient.",
        )?;
        let maximum = qty(&c["maximum"], 1, MAX)?;
        require(
            maximum <= num(&a["available"]),
            "Maximum exceeds the available allocation.",
        )?;
        let request = merge(
            &proof(x),
            &json!({"purpose":field(&c["purpose"])?,"recipient":recipient["id"],"maximum":maximum,"accountId":a["id"],"beneficiary":recipient["controller"],"evidence":field(&c["evidence"])?,"policy":policy,"period":a["period"],"unit":a["unit"],"scope":m["scope"],"deadline":a["endsAt"]}),
        );
        s["orders"].as_array_mut().ok_or_else(|| err(422, "Malformed allocation journal."))?.insert(0,merge(&request,&json!({"status":"requested","digest":hash(&request),"held":0,"approval":null,"dispatch":null})));
        return Ok(());
    }
    let i = order_idx.ok_or_else(|| err(422, "Unknown request."))?;
    match kind {
        "cancel" => {
            require(
                (role(p, "buyer") && o["actor"] == p["id"]) || role(p, "director"),
                "A director or the requesting buyer can cancel.",
            )?;
            require(
                matches!(text(&o["status"]), "requested" | "held"),
                "A dispatched request requires reconciliation.",
            )?;
            post(
                s,
                a,
                &o,
                x,
                "held",
                release(a, &o),
                num(&o["held"]),
                "cancel",
                &V::Null,
            )?;
            o["status"] = json!("cancelled");
            o["held"] = json!(0)
        }
        "approve" | "dispatch" => {
            require(
                o["policy"] == policy,
                "Stale authority. Cancel the old commitment.",
            )?;
            let r = latest(a, x)?;
            require(
                current(a, &r, x),
                "Current independent statements required.",
            )?;
            let conflict = |v: &V| o["controller"] == *v || o["beneficiary"] == *v;
            require(!conflict(&m["control"]), "Conflicted custodian.")?;
            if kind == "approve" {
                require(
                    o["status"] == "requested" && o["digest"] == c["digest"],
                    "Request changed.",
                )?;
                require(
                    role(p, "director") && !conflict(ctl) && *ctl != m["control"],
                    "An independent director must approve.",
                )?;
                require(
                    arr(&r["reports"])
                        .iter()
                        .all(|row| !conflict(&row["controller"])),
                    "The provider must be independent of buyer and recipient.",
                )?;
                require(
                    num(&o["maximum"]) <= backing(a, &r),
                    "Insufficient verified backing.",
                )?;
                let approval = merge(
                    &proof(x),
                    &json!({"request":o["digest"],"policy":policy,"statement":r["id"]}),
                );
                o["approval"] = merge(&approval, &json!({"digest":hash(&approval)}));
                post(
                    s,
                    a,
                    &o,
                    x,
                    "available",
                    "held",
                    num(&o["maximum"]),
                    "reserve",
                    &r["id"],
                )?;
                o["held"] = o["maximum"].clone();
                o["status"] = json!("held")
            } else {
                let ap = &o["approval"];
                require(
                    o["status"] == "held" && c["digest"] == ap["digest"],
                    "No matching approval.",
                )?;
                let approver = person(x, &ap["actor"]);
                let buyer = person(x, &o["actor"]);
                require(
                    role(approver, "director")
                        && approver["controller"] == ap["controller"]
                        && role(buyer, "buyer")
                        && buyer["controller"] == o["controller"]
                        && person(x, &o["recipient"])["controller"] == o["beneficiary"]
                        && r["id"] == ap["statement"]
                        && ap["policy"] == policy,
                    "Authority or statement changed. Cancel the hold and submit a new request.",
                )?;
                require(
                    role(p, "custodian")
                        && p["id"] == m["custodian"]
                        && !conflict(ctl)
                        && *ctl != ap["controller"],
                    "An independent authorized custodian must dispatch.",
                )?;
                o["status"] = json!("sent");
                o["dispatch"] = merge(
                    &proof(x),
                    &json!({"operation":hash(&json!({"order":o["id"],"digest":c["digest"]}))}),
                )
            }
        }
        "receipt" => receipt(s, a, &mut o, c, x)?,
        _ => return Err(err(422, "Unknown resource operation.")),
    }
    s["orders"][i] = o;
    Ok(())
}

pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<bool> {
    let Some(kind) = text(&cmd["type"]).strip_prefix("resource.") else {
        return Ok(false);
    };
    let mut copy = json!({"resources":state["resources"],"governance":state["governance"]});
    if copy["resources"].is_null() {
        init(&mut copy, &V::Null, &V::Null)?
    }
    after_apply(&mut copy, cmd, ctx)?;
    let mut s = copy["resources"].take();
    let (idx, mut a) = if kind == "register" {
        let name = field(&cmd["name"])?;
        require(
            !arr(&s["accounts"])
                .iter()
                .any(|a| text(&a["name"]).to_lowercase() == name.to_lowercase()),
            "Account name already in use.",
        )?;
        require(
            matches!(text(&cmd["unit"]), "USD" | "seconds" | "byte-hours"),
            "Unsupported unit.",
        )?;
        let issued = qty(&cmd["issued"], 1, MAX)?;
        (
            None,
            json!({"id":ctx["id"],"name":name,"unit":cmd["unit"],"issued":issued,"available":issued,"held":0,"consumed":0,"retired":0,"provider":cmd["source"],"period":1,"closed":false,"observations":[],"sequence":0,"incidents":[],"endsAt":end(cmd,parse_time(&ctx["now"]))?,"cutoffs":[],"reports":[],"history":[]}),
        )
    } else {
        let i = arr(&s["accounts"])
            .iter()
            .position(|a| a["id"] == cmd["accountId"])
            .ok_or_else(|| err(422, "Select an account."))?;
        (Some(i), s["accounts"][i].clone())
    };
    transition(&mut s, &mut a, &copy["governance"], cmd, ctx, kind)?;
    require(
        num(&a["issued"])
            == ["available", "held", "consumed", "retired"]
                .iter()
                .map(|k| num(&a[*k]))
                .sum::<i64>(),
        "Unbalanced allocation.",
    )?;
    require(
        num(&a["held"])
            == arr(&s["orders"])
                .iter()
                .filter(|o| o["accountId"] == a["id"])
                .map(|o| num(&o["held"]))
                .sum::<i64>(),
        "Unbalanced holds.",
    )?;
    if let Some(i) = idx {
        s["accounts"][i] = a
    } else {
        push(&mut s["accounts"], a)
    }
    state["resources"] = s;
    Ok(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn setup() -> V {
        let people:Vec<V>=["owner","oracle","custodian","buyer","director","reconciler","member","alternate"].iter().map(|id|json!({"id":id,"controller":id,"roles":[if *id=="alternate"{"oracle"}else{*id}],"kind":"person"})).collect();
        let mut state = json!({"governance":{"actors":people,"epochs":{},"inquiries":[]}});
        init(&mut state, &V::Null, &V::Null).unwrap();
        state
    }
    fn send(s: &mut V, n: u32, role: &str, op: &str, data: V, policy: &str) -> Result<bool> {
        let actors = &s["governance"]["actors"];
        let x = json!({"id":n.to_string(),"now":"2026-01-05T00:00:00.000Z","policy":policy,"actors":actors,"actor":find(actors,"id",role).unwrap()});
        apply(
            s,
            &merge(
                &data,
                &json!({"type":format!("resource.{op}"),"accountId":"1"}),
            ),
            &x,
        )
    }
    fn controls() -> V {
        json!({"unit":"seconds","issued":100,"endsAt":"2026-01-10T00:00:00.000Z","name":"Pool","source":"oracle","custodian":"custodian","emergency":"reconciler","scope":"builds","hours":2,"method":"remove","freezeRoute":"call","freshness":6,"evidence":"controls"})
    }
    fn reserved() -> V {
        let mut s = setup();
        send(&mut s, 1, "owner", "register", controls(), "k").unwrap();
        send(
            &mut s,
            2,
            "oracle",
            "observe",
            json!({"amount":100,"evidence":"statement","upstream":"provider","sequence":1}),
            "k",
        )
        .unwrap();
        send(
            &mut s,
            3,
            "buyer",
            "request",
            json!({"maximum":70,"recipient":"member","purpose":"build","evidence":"order"}),
            "k",
        )
        .unwrap();
        let digest = s["resources"]["orders"][0]["digest"].clone();
        assert_eq!(
            digest,
            "sha256:1db44e1ddd1dab6da106ef0c73cc4d3fc3a3666198528eddcd25ce70e885cef9"
        );
        send(
            &mut s,
            4,
            "director",
            "approve",
            json!({"orderId":"3","digest":digest}),
            "k",
        )
        .unwrap();
        s
    }
    #[test]
    fn receipts_match_original_signed_shape() {
        let mut s = reserved();
        let digest = s["resources"]["orders"][0]["approval"]["digest"].clone();
        send(
            &mut s,
            5,
            "custodian",
            "dispatch",
            json!({"orderId":"3","digest":digest}),
            "k",
        )
        .unwrap();
        send(&mut s,6,"reconciler","receipt",json!({"orderId":"3","reference":"return","kind":"refund","amount":10,"fill":"first","evidence":"credit"}),"k").unwrap();
        let claim = json!({"orderId":"3","reference":"first","kind":"final","amount":50,"fee":2,"evidence":"receipt"});
        send(&mut s, 7, "reconciler", "receipt", claim.clone(), "k").unwrap();
        // Canonical digest from the original JS reducer for this exact command transcript.
        let expected = "sha256:074fa832d0595dd111a0791979d07b0007a7dc6a015315033ae2dd47e8c614ce";
        assert_eq!(hash(&s["resources"]), expected);
        send(&mut s, 8, "reconciler", "receipt", claim.clone(), "k").unwrap();
        assert_eq!(hash(&s["resources"]), expected);
        send(
            &mut s,
            9,
            "reconciler",
            "receipt",
            merge(&claim, &json!({"amount":51})),
            "k",
        )
        .unwrap();
        let a = &s["resources"]["accounts"][0];
        assert!(frozen(a));
        assert_eq!(a["consumed"], 42);
    }
    #[test]
    fn turnover_fences_authority_and_keeps_exposure() {
        let mut s = reserved();
        let prior = s.clone();
        let digest = s["resources"]["orders"][0]["approval"]["digest"].clone();
        assert!(send(
            &mut s,
            5,
            "custodian",
            "dispatch",
            json!({"orderId":"3","digest":digest}),
            "new policy"
        )
        .is_err());
        assert_eq!(s, prior);
        s["governance"]["actors"].as_array_mut().unwrap().remove(2);
        let x = json!({"now":"2026-01-05T00:00:00.000Z"});
        after_apply(&mut s, &V::Null, &x).unwrap();
        after_apply(&mut s, &V::Null, &x).unwrap();
        let a = &s["resources"]["accounts"][0];
        assert!(blocked(a));
        assert_eq!(a["held"], 70);
        assert_eq!(arr(&a["cutoffs"]).len(), 1);
        assert_eq!(a["cutoffs"][0]["deadline"], "2026-01-05T02:00:00.000Z");
    }
    #[test]
    fn conflicting_reports_preserve_the_dispute() {
        let mut s = setup();
        send(
            &mut s,
            1,
            "owner",
            "register",
            merge(&controls(), &json!({"second":"alternate"})),
            "k",
        )
        .unwrap();
        for (n, p) in [(2, "oracle"), (3, "alternate")] {
            send(
                &mut s,
                n,
                p,
                "observe",
                json!({"amount":100,"evidence":p,"upstream":"provider","sequence":1}),
                "k",
            )
            .unwrap();
        }
        let a = &s["resources"]["accounts"][0];
        assert!(frozen(a));
        assert_eq!(arr(&a["reports"]).len(), 2);
        assert!(arr(&a["observations"]).is_empty());
    }

    #[test]
    fn renewal_never_reuses_prior_period_capacity() {
        let mut s = reserved();
        let digest = s["resources"]["orders"][0]["approval"]["digest"].clone();
        send(
            &mut s,
            5,
            "custodian",
            "dispatch",
            json!({"orderId":"3","digest":digest}),
            "k",
        )
        .unwrap();
        send(&mut s, 6, "owner", "close", json!({}), "k").unwrap();
        let renewal =
            json!({"issued":30,"endsAt":"2026-01-31T00:00:00.000Z","evidence":"contract"});
        assert!(send(&mut s, 7, "owner", "renew", renewal.clone(), "k").is_err());
        send(
            &mut s,
            8,
            "oracle",
            "observe",
            json!({"amount":100,"evidence":"new statement","upstream":"provider","sequence":2}),
            "k",
        )
        .unwrap();
        assert!(send(
            &mut s,
            9,
            "owner",
            "renew",
            merge(&renewal, &json!({"issued":31})),
            "k"
        )
        .is_err());
        send(&mut s, 10, "owner", "renew", renewal, "k").unwrap();
        send(&mut s,11,"reconciler","receipt",json!({"orderId":"3","kind":"final","amount":20,"reference":"provider 1","evidence":"statement"}),"k").unwrap();
        let a = &s["resources"]["accounts"][0];
        assert_eq!(a["available"], 30);
        assert_eq!(a["retired"], 80);
        assert_eq!(a["consumed"], 20);
        assert_eq!(a["issued"], 130);
        assert_eq!(a["held"], 0);
    }
    #[test]
    fn independent_review_requires_fresh_backing_after_a_conflict() {
        let mut s = reserved();
        send(
            &mut s,
            5,
            "oracle",
            "observe",
            json!({"amount":80,"evidence":"statement","upstream":"provider","sequence":1}),
            "k",
        )
        .unwrap();
        let dispute = json!({"incidentId":"5:0","evidence":"review"});
        assert!(send(&mut s, 6, "reconciler", "resolve", dispute.clone(), "k").is_err());
        send(
            &mut s,
            7,
            "oracle",
            "observe",
            json!({"amount":100,"evidence":"renewal","upstream":"provider","sequence":2}),
            "k",
        )
        .unwrap();
        send(&mut s, 8, "reconciler", "resolve", dispute, "k").unwrap();
        assert!(!frozen(&s["resources"]["accounts"][0]));
        let digest = s["resources"]["orders"][0]["approval"]["digest"].clone();
        assert!(send(
            &mut s,
            9,
            "custodian",
            "dispatch",
            json!({"orderId":"3","digest":digest}),
            "k"
        )
        .is_err());
        send(
            &mut s,
            10,
            "director",
            "cancel",
            json!({"orderId":"3"}),
            "k",
        )
        .unwrap();
        assert_eq!(s["resources"]["accounts"][0]["available"], 100);
    }
}
