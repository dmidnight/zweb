//! Constitutional decisions operate on the preceding charter, role epochs
//! and signed event time. Missing voters are never treated as vacancies.
use crate::common::*;
use std::collections::HashSet;
const H: i64 = 3600000;
const DUTIES: [&str; 4] = ["board", "owner", "steward", "director"];
fn control(r: &str) -> bool {
    restricted(r) || r == "member"
}
fn restricted(r: &str) -> bool {
    DUTIES.contains(&r) || matches!(r, "executive" | "publisher" | "registrar")
}
fn field(x: &V, name: &str, max: usize) -> Result<String> {
    let s = text(x).trim();
    require(
        (3..=max).contains(&s.encode_utf16().count()),
        &format!("{name} must contain 3–{max} characters."),
    )?;
    Ok(s.to_owned())
}
fn number(x: &V, name: &str, min: i64, max: i64) -> Result<i64> {
    require(
        x.is_i64() && (min..=max).contains(&num(x)),
        &format!("{name} must be an integer between {min} and {max}."),
    )?;
    Ok(num(x))
}
fn charter(c: &V, seats: usize) -> Result<V> {
    require(
        c.as_object().is_some_and(|o| o.len() == 6),
        "Unknown charter field.",
    )?;
    Ok(
        json!({"mission":field(&c["mission"],"Mission",500)?,"quorum":number(&c["quorum"],"Quorum",51,100)?,
 "threshold":number(&c["threshold"],"Approval threshold",51,100)?,"minControllers":number(&c["minControllers"],"Independent controllers",2,seats as i64)?,
 "noticeHours":number(&c["noticeHours"],"Notice hours",1,336)?,"actingHours":number(&c["actingHours"],"Acting hours",1,720)?}),
    )
}
fn ids_valid(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn person<'a>(g: &'a V, id: &V) -> Result<&'a V> {
    find(&g["actors"], "id", text(id))
        .filter(|a| a["kind"] == "person" && !text(&a["controller"]).is_empty())
        .ok_or_else(|| err(422, "A human with an enrolled controller is required."))
}
fn role(a: &V, r: &str) -> bool {
    has(&a["roles"], r)
}
fn board(g: &V) -> impl Iterator<Item = &V> {
    arr(&g["actors"])
        .iter()
        .filter(|a| a["kind"] == "person" && role(a, "board"))
}
fn same(a: &V, b: &V) -> bool {
    a["controller"] == b["controller"]
}
fn distinct(g: &V, ids: &V) -> Result<usize> {
    Ok(arr(ids)
        .iter()
        .map(|id| person(g, id).map(|a| text(&a["controller"])))
        .collect::<Result<HashSet<_>>>()?
        .len())
}
fn plus(at: &V, hours: i64) -> String {
    iso(parse_time(at) + H * hours)
}
fn epoch_key(actor: &str, r: &str) -> String {
    canonical(&json!([actor, r]))
}
pub fn epoch(g: &V, actor: &str, r: &str) -> i64 {
    num(&g["epochs"][epoch_key(actor, r)])
}
fn set_role(g: &mut V, id: &V, r: &str, add: bool) -> Result<()> {
    let key = epoch_key(text(id), r);
    g["epochs"][key] = json!(epoch(g, text(id), r) + 1);
    let idx = position(&g["actors"], "id", id)?;
    let roles = &mut g["actors"][idx]["roles"];
    if add {
        push(roles, json!(r))
    } else {
        roles.as_array_mut().unwrap().retain(|x| x != r)
    }
    Ok(())
}
fn position(v: &V, k: &str, id: &V) -> Result<usize> {
    arr(v)
        .iter()
        .position(|x| &x[k] == id)
        .ok_or_else(|| err(422, "No matching governance case."))
}
fn prepend(a: &mut V, v: V) {
    if a.is_null() {
        *a = json!([])
    }
    a.as_array_mut().unwrap().insert(0, v)
}
fn stale(g: &mut V, groups: &[&str], pred: impl Fn(&V) -> bool) {
    for k in groups {
        if let Some(items) = g.get_mut(*k).and_then(V::as_array_mut) {
            for i in items {
                if matches!(text(&i["status"]), "open" | "challenged") && pred(i) {
                    i["status"] = json!("stale")
                }
            }
        }
    }
}
fn formation(g: &V, nonce: &V) -> V {
    let mut founders = board(g).map(|a| text(&a["id"])).collect::<Vec<_>>();
    founders.sort();
    let roster=arr(&g["actors"]).iter().map(|a|json!({"id":a["id"],"roles":a["roles"],"kind":a["kind"],"controller":a["controller"]})).collect::<Vec<_>>();
    let mut packet = json!({"profile":"local-formation/1","name":g["name"],"charter":g["charter"],"founders":founders,"nonce":nonce,"roster":roster});
    if !g["collective"].is_null() {
        packet["collective"] = g["collective"].clone()
    }
    json!({"founders":founders,"packet":packet,"consents":[],"digest":hash(&packet)})
}
pub fn initial(actors: &V, options: &V) -> Result<V> {
    let formed = options["formed"] != false;
    let mut g = json!({"actors":actors,"name":options["name"].as_str().unwrap_or("Civic Works"),"formed":formed,
 "charter":{"mission":"Coordinate people and agents around measurable goals with accountable, evidence-backed decisions.","threshold":66,"quorum":66,"minControllers":2,"noticeHours":24,"actingHours":168},
 "version":if formed{1}else{0},"proposals":[],"inquiries":[],"history":[],"epochs":{},"roster":0,"cutovers":[]});
    if ["alex", "pat", "eli", "june"]
        .iter()
        .all(|i| find(actors, "id", i).is_some())
    {
        let seats = board(&g)
            .enumerate()
            .map(|(i, a)| json!({"actor":a["id"],"weight":if i==0{2}else{1}}))
            .collect::<Vec<_>>();
        g["collective"] = json!({"version":1,"delayHours":24,"board":seats,"executives":[{"actor":"eli","weight":2},{"actor":"june","weight":1}]});
        for a in g["actors"].as_array_mut().unwrap() {
            if matches!(text(&a["id"]), "eli" | "june") && !role(a, "executive") {
                push(&mut a["roles"], json!("executive"))
            }
        }
    }
    g["formation"] = formation(&g, &json!(options["nonce"].as_str().unwrap_or("initial")));
    if formed {
        g["history"] = json!([{"version":1,"actor":"system","at":options["now"].as_str().unwrap_or("1970-01-01T00:00:00.000Z"),"charter":g["charter"],"digest":g["formation"]["digest"],"seeded":true}])
    }
    Ok(g)
}
pub fn actors_at(g: &V, now: &str) -> V {
    let t = parse_time(&json!(now));
    let mut actors = g["actors"].clone();
    if let Some(list) = actors.as_array_mut() {
        for actor in list {
            let id = actor["id"].clone();
            if let Some(roles) = actor["roles"].as_array_mut() {
                roles.retain(|r| {
                    !arr(&g["inquiries"]).iter().any(|i| {
                        i["status"] == "covered"
                            && i["to"] == id
                            && &i["role"] == r
                            && !(parse_time(&i["coveredAt"]) <= t && t < parse_time(&i["until"]))
                    })
                })
            }
        }
    }
    actors
}
fn found(g: &mut V, c: &V, ctx: &V, ev: &V) -> Result<()> {
    let f = &g["formation"];
    let who = text(&ev["actor"]);
    require(
        has(&f["founders"], who),
        "Only a founding director can ratify the packet.",
    )?;
    if c["type"] == "gov.found" {
        let name = field(
            c.get("name").unwrap_or(&g["name"]),
            "Organization name",
            160,
        )?;
        let next = charter(
            c.get("charter").unwrap_or(&g["charter"]),
            g["collective"]["executives"]
                .as_array()
                .map_or(arr(&f["founders"]).len(), Vec::len),
        )?;
        g["name"] = json!(name);
        g["charter"] = next;
        g["formation"] = formation(g, &ctx["id"]);
        return Ok(());
    }
    require(
        !f["digest"].is_null() && f["digest"] == c["digest"],
        "Review the latest founding packet before signing.",
    )?;
    let signed = find(&f["consents"], "actor", who).is_some();
    let record = merge(ev, &json!({"digest":f["digest"]}));
    match text(&c["type"]) {
        "gov.consent" => {
            require(!signed, "This founder has already signed.")?;
            push(&mut g["formation"]["consents"], record)
        }
        "gov.withdraw" => {
            require(signed, "There is no active consent to withdraw.")?;
            g["formation"] = formation(g, &ctx["id"])
        }
        "gov.constitute" => {
            require(
                distinct(g, &f["founders"])? >= num(&g["charter"]["minControllers"]) as usize,
                "Founders lack independent control.",
            )?;
            require(
                arr(&f["founders"]).iter().all(|id| {
                    arr(&f["consents"])
                        .iter()
                        .any(|s| &s["actor"] == id && s["digest"] == f["digest"])
                }),
                "All founders must sign this exact packet.",
            )?;
            require(
                arr(&g["actors"])
                    .iter()
                    .any(|a| a["kind"] == "person" && role(a, "publisher")),
                "No human publisher is enrolled.",
            )?;
            let entry = merge(&record, &json!({"version":1,"charter":g["charter"]}));
            g["formed"] = json!(true);
            g["version"] = json!(1);
            push(&mut g["history"], entry)
        }
        _ => return Err(err(422, "Ratify the founding packet first.")),
    }
    Ok(())
}
fn seats(g: &V) -> &V {
    g["collective"].get("board").unwrap_or(&g["boardSeats"])
}
fn seat_mut<'a>(g: &'a mut V, id: &V, r: &str) -> Result<&'a mut V> {
    let body = if r == "board" { "board" } else { "executives" };
    let v = if g["collective"].is_null() {
        &mut g["boardSeats"]
    } else {
        &mut g["collective"][body]
    };
    let i = position(v, "actor", id)?;
    Ok(&mut v[i])
}
fn qualified(g: &V, id: &V) -> bool {
    let Ok(a) = person(g, id) else { return false };
    !arr(&g["actors"]).iter().any(|b| {
        same(a, b)
            && (find(seats(g), "actor", text(&b["id"])).is_some()
                || ["reviewers", "voters"]
                    .iter()
                    .any(|k| has(&g["continuity"][*k], text(&b["id"])))
                || arr(&b["roles"]).iter().any(|r| restricted(text(r))))
    })
}
fn targets(g: &V) -> V {
    let mut lost = Vec::new();
    let (mut weight, mut total, mut count) = (0, 0, 0);
    for s in arr(seats(g)) {
        let w = num(&s["weight"]);
        total += w;
        if s["vacant"] == true {
            lost.push(s)
        } else {
            weight += w;
            count += 1
        }
    }
    lost.sort_by_key(|s| std::cmp::Reverse(num(&s["weight"])));
    let c = &g["charter"];
    let min = (num(&c["threshold"]).max(num(&c["quorum"])) * total + 99) / 100;
    let mut ids = json!([]);
    for s in lost {
        if weight >= min && count >= num(&c["minControllers"]) {
            break;
        }
        count += 1;
        weight += num(&s["weight"]);
        push(&mut ids, s["actor"].clone())
    }
    ids
}
fn record_move(g: &mut V, item: &V, ev: &V, mode: &str) {
    g["roster"] = json!(num(&g["roster"]) + 1);
    let entry = merge(
        ev,
        &json!({"id":item["id"],"role":item["role"],"from":item["from"],"to":item["to"],"mode":mode,"roster":g["roster"]}),
    );
    push(&mut g["cutovers"], entry)
}
fn vacant_move(g: &mut V, item: &V, ev: &V, mode: &str, end: Option<V>) -> Result<()> {
    let from = &item["from"];
    let to = &item["to"];
    let seat = seat_mut(g, from, "board")?;
    if let Some(end) = end {
        require(
            seat["vacant"] != true,
            "Only an occupied board seat can be vacated.",
        )?;
        let holder = person(g, from)?;
        require(
            role(holder, "board"),
            "Only an occupied board seat can be vacated.",
        )?;
        let duties = DUTIES
            .into_iter()
            .filter(|r| role(holder, r))
            .collect::<Vec<_>>();
        let seat = seat_mut(g, from, "board")?;
        *seat = merge(seat, &json!({"vacant":true,"duties":duties,"end":end}));
        for r in duties {
            set_role(g, from, r, false)?
        }
    } else {
        require(
            seat["vacant"] == true,
            "Vacancy or candidate is no longer eligible.",
        )?;
        let duties = seat["duties"].clone();
        require(
            qualified(g, to),
            "Vacancy or candidate is no longer eligible.",
        )?;
        for r in arr(&duties) {
            set_role(g, to, text(r), true)?
        }
        let seat = seat_mut(g, from, "board")?;
        *seat = omit(seat, &["vacant", "duties", "end"]);
        seat["actor"] = to.clone()
    }
    record_move(g, item, ev, mode);
    stale(
        g,
        &["proposals", "inquiries", "recoveries", "endings"],
        |_| true,
    );
    Ok(())
}
fn recovery(g: &mut V, c: &V, ctx: &V, a: &V, ev: &V) -> Result<()> {
    let who = text(&a["id"]);
    let t = text(&c["type"]);
    let at = &ctx["now"];
    let id = c.get("id").unwrap_or(&ctx["id"]);
    require(
        g["joint"] == true && !arr(seats(g)).is_empty(),
        "No protected board is enrolled.",
    )?;
    let evidence = || {
        require(
            text(&c["evidence"]).encode_utf16().count() <= 160
                && text(&c["evidence"]).trim().encode_utf16().count() >= 3,
            "Provide an independent evidence reference.",
        )?;
        Ok::<_, Error>(merge(ev, &json!({"evidence":text(&c["evidence"]).trim()})))
    };
    if t == "gov.resign" {
        let item = json!({"id":ctx["id"],"role":"board","from":who,"to":null});
        return vacant_move(
            g,
            &item,
            ev,
            "resign",
            Some(merge(
                &evidence()?,
                &json!({"id":ctx["id"],"reason":"resign"}),
            )),
        );
    }
    let policy = &g["continuity"];
    let reviewers = &policy["reviewers"];
    let voters = &policy["voters"];
    let delay = num(&policy["delayHours"]);
    require(
        arr(reviewers).len() >= 2
            && arr(voters).len() >= 2
            && (1..=336).contains(&delay)
            && policy["delayHours"].is_i64(),
        "No authorized recovery route. Affected powers remain frozen.",
    )?;
    let group = V::Array([arr(reviewers), arr(voters)].concat());
    require(
        distinct(g, &group)? == arr(&group).len()
            && arr(&group).iter().all(|i| {
                person(g, i).is_ok_and(|p| !arr(&p["roles"]).iter().any(|r| restricted(text(r))))
            }),
        "Recovery authorities unavailable or conflicted.",
    )?;
    let ending = matches!(
        t,
        "gov.endSeat" | "gov.confirmEnd" | "gov.disputeEnd" | "gov.closeSeat"
    );
    let k = if ending { "endings" } else { "recoveries" };
    let mut auth =
        json!({"board":seats(g),"version":g["version"],"roster":g["roster"],"continuity":policy});
    let targets = targets(g);
    let n = arr(&targets).len();
    if !ending {
        require(
            n > 0,
            "Structural quorum loss is required. Refusal and absence do not end an appointment.",
        )?;
        auth["charter"] = g["charter"].clone()
    }
    let eligible = |ids: &V| {
        arr(ids).len() == n
            && arr(ids).iter().all(|id| qualified(g, id))
            && distinct(g, ids).is_ok_and(|d| d == n)
    };
    let authority = hash(&auth);
    let idx = position(&g[k], "id", id);
    if matches!(t, "gov.endSeat" | "gov.recover") {
        require(ids_valid(text(id)) && idx.is_err(), "Use a unique case ID.")?;
        let mut packet = json!({"id":id,"authority":authority,"at":at,"readyAt":plus(at,delay),"expiresAt":plus(at,delay+168)});
        if ending {
            require(
                has(reviewers, who)
                    && arr(seats(g))
                        .iter()
                        .any(|s| s["actor"] == c["from"] && s["vacant"] != true),
                "Designated reviewer and occupied board seat required.",
            )?;
            require(matches!(text(&c["reason"]),"death"|"term-end"),"Verified death or appointment end required. Absence and voting behavior are insufficient.")?;
            packet["from"] = c["from"].clone();
            packet["reason"] = c["reason"].clone()
        } else {
            require(
                has(reviewers, who),
                "A designated reviewer must certify vacancies.",
            )?;
            require(
                eligible(&c["successors"]),
                "Choose exactly enough independent successors.",
            )?;
            packet["targets"] = targets;
            packet["successors"] = c["successors"].clone()
        }
        let mut item = merge(
            &packet,
            &json!({"digest":hash(&packet),"certificates":[evidence()?],"status":"open"}),
        );
        if !ending {
            item["votes"] = json!([]);
            item["acceptances"] = json!([])
        }
        prepend(&mut g[k], item);
        return Ok(());
    }
    let i = idx?;
    let mut p = g[k][i].clone();
    require(
        p["status"] == "open"
            && p["digest"] == c["digest"]
            && p["authority"] == authority
            && parse_time(at) < parse_time(&p["expiresAt"])
            && (ending || eligible(&p["successors"])),
        "Stale, challenged or expired recovery.",
    )?;
    match t {
        "gov.confirmEnd" | "gov.certify" => {
            let next = evidence()?;
            require(
                has(reviewers, who)
                    && !arr(&p["certificates"])
                        .iter()
                        .any(|s| s["actor"] == who || s["evidence"] == next["evidence"]),
                "Two independent reviewers and sources required.",
            )?;
            push(&mut p["certificates"], next)
        }
        "gov.disputeEnd" | "gov.contest" => {
            p["status"] = json!("disputed");
            p["challenge"] = evidence()?
        }
        "gov.closeSeat" => {
            require(
                role(a, "publisher")
                    && arr(&p["certificates"]).len() >= 2
                    && parse_time(at) >= parse_time(&p["readyAt"]),
                "Require independent publication after review and notice.",
            )?;
            vacant_move(
                g,
                &json!({"id":id,"role":"board","from":p["from"],"to":null}),
                ev,
                text(&p["reason"]),
                Some(merge(ev, &json!({"id":id,"reason":p["reason"]}))),
            )?;
            p["status"] = json!("activated");
            p["activation"] = ev.clone()
        }
        "gov.support" => {
            require(
                has(voters, who) && !has(&p["votes"], who),
                "Only designated recovery voters may approve once.",
            )?;
            push(&mut p["votes"], json!(who))
        }
        "gov.acceptSeat" => {
            require(
                has(&p["successors"], who) && !has(&p["acceptances"], who),
                "Only nominated successors may accept once.",
            )?;
            push(&mut p["acceptances"], json!(who))
        }
        "gov.restoreBoard" => {
            require(
                role(a, "publisher")
                    && arr(&group)
                        .iter()
                        .chain(arr(&p["successors"]))
                        .all(|i| person(g, i).is_ok_and(|x| !same(x, a))),
                "Independent publisher required.",
            )?;
            require(
                parse_time(at) >= parse_time(&p["readyAt"])
                    && arr(&p["certificates"]).len() >= 2
                    && arr(&p["votes"]).len() * 3 >= arr(voters).len() * 2
                    && arr(&p["acceptances"]).len() == n,
                "Wait for notice, certifications, two-thirds approval and all acceptances.",
            )?;
            for (from, to) in arr(&targets).iter().zip(arr(&p["successors"])) {
                vacant_move(
                    g,
                    &json!({"id":id,"role":"board","from":from,"to":to}),
                    ev,
                    "recovery",
                    None,
                )?
            }
            p["status"] = json!("activated");
            p["activation"] = ev.clone()
        }
        _ => return Err(err(422, "Unsupported recovery action.")),
    }
    g[k][i] = p;
    Ok(())
}
fn independent(g: &V, a: &V, p: &V) -> bool {
    ["from", "to"]
        .iter()
        .all(|k| p[*k].is_null() || person(g, &p[*k]).is_ok_and(|b| !same(a, b)))
}
fn pair(g: &V, c: &V) -> Result<V> {
    let from = person(g, &c["from"])?;
    let to = person(g, &c["to"])?;
    let r = text(&c["role"]);
    let mut packet = json!({"from":c["from"],"to":c["to"],"role":r});
    if g["joint"] == true {
        require(
            !matches!(r, "owner" | "director" | "steward" | "registrar" | "member"),
            "Transfer linked duties through their primary office.",
        )?;
        if matches!(r, "board" | "publisher") {
            require(
                qualified(g, &c["to"]),
                "Choose a member outside protected offices.",
            )?
        }
        if r == "board"
            && arr(seats(g))
                .iter()
                .any(|s| s["actor"] == c["from"] && s["vacant"] == true)
        {
            require(
                arr(&targets(g)).is_empty(),
                "Only the preauthorized quorum route can restore vacant seats.",
            )?;
            packet["vacant"] = json!(true);
            return Ok(packet);
        }
    }
    if g["collective"].is_object() {
        require(
            r != "executive",
            "Replace executive seats through a slate decision.",
        )?;
        if matches!(r, "board" | "publisher") {
            require(
                !arr(&g["actors"])
                    .iter()
                    .any(|a| same(a, to) && role(a, "executive")),
                "Executives cannot hold an oversight or publication seat.",
            )?;
            require(
                !role(to, if r == "board" { "publisher" } else { "board" }),
                "The publisher must be outside the board.",
            )?
        }
    }
    require(
        !same(from, to),
        "Choose two independently controlled people.",
    )?;
    require(
        role(from, r) && !role(to, r),
        "This duty is unavailable for transfer.",
    )?;
    if matches!(r, "director" | "publisher") {
        let other = if r == "director" {
            "publisher"
        } else {
            "director"
        };
        require(
            !arr(&g["actors"])
                .iter()
                .any(|a| role(a, other) && same(a, to)),
            "The director and publisher must remain independently controlled.",
        )?
    }
    require(
        !arr(&g["inquiries"]).iter().any(|i| {
            i["status"] == "covered"
                && i["role"] == r
                && [&c["from"], &c["to"]]
                    .iter()
                    .any(|id| i["from"] == **id || i["to"] == **id)
        }),
        "Resolve acting coverage first.",
    )?;
    Ok(packet)
}
fn cutover(g: &mut V, p: &V, ev: &V, mode: &str) -> Result<()> {
    let (from, to) = if mode == "restore" {
        (&p["to"], &p["from"])
    } else {
        (&p["from"], &p["to"])
    };
    let r = text(&p["role"]);
    let joint = g["joint"] == true;
    if joint && p["vacant"] == true {
        return vacant_move(g, p, ev, "elected", None);
    }
    require(
        role(person(g, from)?, r) && !role(person(g, to)?, r),
        "The appointment has changed.",
    )?;
    let linked: &[&str] = match r {
        "board" if joint => &["owner", "steward", "director"],
        "publisher" if joint => &["registrar"],
        _ => &[],
    };
    for duty in linked.iter().copied().chain([r]) {
        if role(person(g, from)?, duty) {
            set_role(g, from, duty, false)?;
            set_role(g, to, duty, true)?
        }
    }
    if (joint && r == "board")
        || (g["collective"].is_object() && matches!(r, "board" | "executive"))
    {
        seat_mut(g, from, r)?["actor"] = to.clone()
    }
    record_move(g, &merge(p, &json!({"from":from,"to":to})), ev, mode);
    stale(g, &["proposals", "inquiries"], |i| {
        i["id"] != p["id"]
            && (r == "board"
                || i["chambers"].is_object() && matches!(r, "executive" | "publisher")
                || i["role"] == r
                    && [from, to]
                        .iter()
                        .any(|id| i["from"] == **id || i["to"] == **id))
    });
    Ok(())
}
fn snapshot(g: &V) -> Result<V> {
    let mut electorate = json!({});
    for (body, r) in [("board", "board"), ("executives", "executive")] {
        let mut seats = json!([]);
        for s in arr(&g["collective"][body]) {
            let id = &s["actor"];
            if s["vacant"] == true {
                push(
                    &mut seats,
                    json!({"actor":id,"weight":s["weight"],"vacant":true,"controller":null}),
                );
                continue;
            }
            let a = person(g, id)?;
            require(role(a, r), "The electorate changed.")?;
            push(
                &mut seats,
                json!({"actor":id,"weight":number(&s["weight"],"Seat weight",1,10000)?,"controller":a["controller"],"epoch":epoch(g,text(id),r)}),
            )
        }
        electorate[body] = seats;
    }
    require(
        !arr(&electorate["board"])
            .iter()
            .any(|a| arr(&electorate["executives"]).iter().any(|e| same(a, e))),
        "The two bodies must be independent.",
    )?;
    Ok(electorate)
}
fn validate_slate(g: &V, s: &V) -> Result<()> {
    require(
        s.is_array() && arr(s).len() == arr(&g["collective"]["executives"]).len(),
        "Every seat must have a replacement.",
    )?;
    require(
        distinct(g, s)? == arr(s).len(),
        "Each replacement must be independently controlled.",
    )?;
    for id in arr(s) {
        let nominee = person(g, id)?;
        if g["joint"] == true {
            require(
                qualified(g, id),
                "Choose nominees outside protected offices.",
            )?
        }
        require(
            !arr(&g["actors"]).iter().any(|a| {
                same(a, nominee)
                    && ["publisher", "board", "executive"]
                        .iter()
                        .any(|r| role(a, r))
            }),
            "Select incoming officers outside the current board, publisher and executive seats.",
        )?
    }
    Ok(())
}
fn propose(g: &mut V, c: &V, id: &V, ev: &V) -> Result<()> {
    if g["joint"] == true {
        require(
            arr(&targets(g)).is_empty(),
            "Ordinary authority frozen until quorum is restored.",
        )?
    }
    let kind = text(&c["kind"]);
    let paired = kind == "paired";
    let collective = paired || kind == "slate";
    let mut p = json!({"id":id,"kind":kind,"title":field(&c["title"],"Title",160)?,"version":g["version"],"author":ev["actor"],"at":ev["at"],"rules":g["charter"]});
    if collective {
        require(
            g["collective"].is_object(),
            "No collective decision profile is enrolled.",
        )?;
        require(
            arr(&targets(g)).is_empty(),
            "Quorum unavailable. Restore vacant seats first.",
        )?;
        let electorate = snapshot(g)?;
        let chambers = if paired {
            electorate.clone()
        } else {
            omit(&electorate, &["executives"])
        };
        let mut eligible = json!([]);
        let mut min = usize::MAX;
        for body in ["board", "executives"] {
            if chambers[body].is_null() {
                continue;
            }
            let ids = V::Array(
                arr(&chambers[body])
                    .iter()
                    .map(|s| s["actor"].clone())
                    .collect(),
            );
            min = min.min(distinct(g, &ids)?);
            for seat in arr(&chambers[body]) {
                if seat["vacant"] != true {
                    push(&mut eligible, seat["actor"].clone())
                }
            }
        }
        if paired {
            p["charter"] = charter(&c["charter"], min)?;
            p["delayHours"] = json!(number(&c["delayHours"], "Delay hours", 1, 168)?)
        } else {
            validate_slate(g, &c["successors"])?;
            p["successors"] = c["successors"].clone()
        }
        p = merge(
            &p,
            &json!({"source":g["formation"]["digest"],"predecessor":g["collective"],"expiresAt":plus(&ev["at"],720),"electorate":electorate,"chambers":chambers,"eligible":eligible}),
        );
    } else {
        require(
            !(g["collective"].is_object() && kind == "amend"),
            "Amend the charter and change procedure together.",
        )?;
        match kind {
            "amend" => {
                let ids = V::Array(board(g).map(|a| a["id"].clone()).collect());
                p["charter"] = charter(&c["charter"], distinct(g, &ids)?)?
            }
            "transfer" => p = merge(&p, &pair(g, c)?),
            _ => return Err(err(422, "Choose amendment or transfer.")),
        }
        let mut ids = board(g)
            .filter(|a| independent(g, a, &p))
            .map(|a| text(&a["id"]))
            .collect::<Vec<_>>();
        ids.sort();
        p["eligible"] = json!(ids);
        require(
            distinct(g, &p["eligible"])? >= num(&g["charter"]["minControllers"]) as usize,
            "Insufficient independent directors after recusals.",
        )?
    }
    p = merge(
        &p,
        &json!({"digest":hash(&p),"votes":[],"accepted":paired,"status":"open"}),
    );
    if collective {
        p["acceptances"] = json!([]);
        p["readyAt"] = V::Null
    }
    prepend(&mut g["proposals"], p);
    Ok(())
}
fn tally(g: &V, p: &V) -> V {
    let mut results = json!({});
    let mut passed = p["dispute"].is_null();
    for body in ["board", "executives"] {
        let simple = p["chambers"].is_null();
        let seats = if simple {
            &p["eligible"]
        } else {
            &p["chambers"][body]
        };
        if seats.is_null() {
            continue;
        }
        let (mut yes, mut no, mut abstain, mut total) = (0, 0, 0, 0);
        let mut approvals = HashSet::new();
        for s in arr(seats) {
            let (id, w, controller) = if simple {
                (
                    text(s),
                    1,
                    person(g, s)
                        .map(|a| text(&a["controller"]))
                        .unwrap_or(text(s)),
                )
            } else {
                (text(&s["actor"]), num(&s["weight"]), text(&s["controller"]))
            };
            total += w;
            if let Some(v) = find(&p["votes"], "actor", id) {
                match text(&v["choice"]) {
                    "yes" => {
                        yes += w;
                        approvals.insert(controller);
                    }
                    "no" => no += w,
                    "abstain" => abstain += w,
                    _ => {}
                }
            }
        }
        let threshold = |k: &str| (total * num(&p["rules"][k]) + 99) / 100;
        let needed = threshold("threshold");
        let quorum = threshold("quorum");
        let distinct = approvals.len() as i64;
        let ok = yes > no
            && yes >= needed
            && yes + no + abstain >= quorum
            && distinct >= num(&p["rules"]["minControllers"]);
        passed &= ok;
        let mut result = json!({"yes":yes,"no":no,"abstain":abstain,"needed":needed,"quorum":quorum,"distinct":distinct,"passed":ok});
        if simple {
            return result;
        }
        result["total"] = json!(total);
        results[body] = result;
    }
    json!({"chambers":results,"passed":passed})
}
fn decide(g: &mut V, p: &mut V, c: &V, a: &V, ev: &V) -> Result<()> {
    require(
        p["status"] == "open" && p["version"] == g["version"],
        "Proposal is no longer open.",
    )?;
    let collective = p["chambers"].is_object();
    let who = text(&a["id"]);
    let t = text(&c["type"]);
    if t == "gov.accept" && !collective {
        return accept(p, a, ev);
    }
    require(
        c["digest"] == p["digest"],
        "Review the current proposal digest.",
    )?;
    let record = merge(ev, &json!({"digest":p["digest"]}));
    let at = &ev["at"];
    if collective {
        require(
            parse_time(at) < parse_time(&p["expiresAt"]),
            "The proposal expired. Reopen with a new snapshot.",
        )?;
        require(
            snapshot(g)? == p["electorate"] && g["collective"] == p["predecessor"],
            "The electorate changed. Open a fresh proposal.",
        )?
    }
    match t {
        "gov.vote" => {
            require(
                (collective || role(a, "board")) && has(&p["eligible"], who),
                "This actor cannot vote on this proposal.",
            )?;
            require(
                matches!(text(&c["choice"]), "yes" | "no" | "abstain"),
                "Unknown ballot choice.",
            )?;
            require(
                find(&p["votes"], "actor", who).is_none(),
                "Only one ballot per eligible office.",
            )?;
            push(
                &mut p["votes"],
                merge(&record, &json!({"choice":c["choice"]})),
            );
            if tally(g, p)["passed"] == true {
                if collective && p["readyAt"].is_null() {
                    p["readyAt"] = json!(plus(at, num(&p["predecessor"]["delayHours"])))
                }
            } else if arr(&p["eligible"]).len() == arr(&p["votes"]).len() {
                p["status"] = json!("rejected")
            }
            return Ok(());
        }
        "gov.accept" if collective => {
            require(
                has(&p["successors"], who) && find(&p["acceptances"], "actor", who).is_none(),
                "Only an incoming officer can accept once.",
            )?;
            push(&mut p["acceptances"], record);
            p["accepted"] = json!(arr(&p["acceptances"]).len() == arr(&p["successors"]).len());
            return Ok(());
        }
        "gov.dispute" if collective => {
            if p["kind"] == "slate" {
                require(
                    arr(&p["successors"])
                        .iter()
                        .chain(
                            arr(&p["predecessor"]["executives"])
                                .iter()
                                .map(|s| &s["actor"]),
                        )
                        .all(|i| person(g, i).is_ok_and(|b| !same(a, b))),
                    "Only an independent party may dispute the slate electorate.",
                )?
            }
            p["dispute"] = merge(
                &record,
                &json!({"evidence":field(&c["evidence"],"Electorate dispute evidence",160)?}),
            );
            p["status"] = json!("disputed");
            return Ok(());
        }
        "gov.activate" => {}
        _ => return Err(err(422, "Unknown proposal action.")),
    }
    let authority = if !collective && p["role"] == "publisher" {
        "director"
    } else {
        "publisher"
    };
    require(
        role(a, authority)
            && !same(a, person(g, &p["author"])?)
            && independent(g, a, p)
            && (!collective
                || arr(&p["eligible"])
                    .iter()
                    .chain(arr(&p["successors"]))
                    .all(|id| person(g, id).is_ok_and(|b| !same(a, b)))),
        &format!("An independent {authority} must authorize activation."),
    )?;
    let result = tally(g, p);
    if collective {
        require(
            result["passed"] == true && !p["readyAt"].is_null(),
            "All required constituencies must approve independently.",
        )?;
        require(
            parse_time(at) >= parse_time(&p["readyAt"]),
            "The predecessor waiting period is still active.",
        )?;
        require(
            p["accepted"] == true,
            "The entire incoming slate must accept.",
        )?
    } else {
        require(
            result["passed"] == true,
            "The current charter requires more qualifying votes.",
        )?
    }
    match text(&p["kind"]) {
        "paired" | "amend" => {
            g["version"] = json!(num(&g["version"]) + 1);
            g["charter"] = p["charter"].clone();
            let mut entry = merge(
                &record,
                &json!({"version":g["version"],"charter":g["charter"]}),
            );
            if collective {
                g["collective"]["version"] = json!(num(&g["collective"]["version"]) + 1);
                g["collective"]["delayHours"] = p["delayHours"].clone();
                entry["collective"] = g["collective"].clone()
            }
            push(&mut g["history"], entry);
            stale(g, &["proposals", "inquiries"], |_| true)
        }
        "slate" => {
            validate_slate(g, &p["successors"])?;
            for (old, new) in arr(&p["predecessor"]["executives"])
                .iter()
                .zip(arr(&p["successors"]))
            {
                cutover(
                    g,
                    &json!({"id":p["id"],"role":"executive","from":old["actor"],"to":new}),
                    ev,
                    "slate",
                )?
            }
        }
        _ => {
            require(
                p["accepted"] == true,
                "The incoming holder must accept the appointment.",
            )?;
            pair(g, p)?;
            cutover(g, p, ev, "transfer")?
        }
    }
    p["status"] = json!("activated");
    p["activation"] = if collective {
        merge(&record, &json!({"result":result}))
    } else {
        ev.clone()
    };
    Ok(())
}
fn on_leave(g: &V, p: &V, at: &V) -> bool {
    arr(&g["leave"]).iter().any(|l| {
        l["approval"].is_object()
            && l["actor"] == p["from"]
            && l["role"] == p["role"]
            && num(&l["epoch"]) == epoch(g, text(&p["from"]), text(&p["role"]))
            && parse_time(&l["until"]) > parse_time(at)
    })
}
fn inquire(g: &mut V, c: &V, id: &V, ev: &V) -> Result<()> {
    let change = pair(g, c)?;
    require(
        !control(text(&change["role"])),
        "Control offices require a board decision.",
    )?;
    require(
        !arr(&g["inquiries"]).iter().any(|i| {
            i["role"] == change["role"]
                && i["from"] == change["from"]
                && matches!(text(&i["status"]), "open" | "challenged" | "covered")
        }),
        "An inquiry already exists for this duty.",
    )?;
    require(
        board(g)
            .filter(|a| independent(g, a, &change))
            .map(|a| text(&a["controller"]))
            .collect::<HashSet<_>>()
            .len()
            >= 2,
        "Coverage requires two independent board members outside the handover.",
    )?;
    require(
        arr(&g["actors"])
            .iter()
            .any(|a| a["kind"] == "person" && role(a, "director") && independent(g, a, &change)),
        "An independent director must be available.",
    )?;
    require(
        g["requireHealth"] != true || !on_leave(g, &change, &ev["at"]),
        "Leave is active for that duty.",
    )?;
    let packet = merge(
        &change,
        &json!({"id":id,"author":ev["actor"],"version":g["version"],"at":ev["at"],"reason":field(&c["reason"],"Reason",160)?,"rules":g["charter"]}),
    );
    let item = merge(
        &packet,
        &json!({"digest":hash(&packet),"status":"open","notices":[],"attestations":[],"outages":[],"accepted":false,"until":null,"due":null}),
    );
    prepend(&mut g["inquiries"], item);
    Ok(())
}
fn last_notice(i: &V) -> i64 {
    arr(&i["notices"])
        .iter()
        .map(|n| parse_time(&n["at"]))
        .max()
        .unwrap_or(0)
}
fn deadline(i: &V) -> V {
    if arr(&i["notices"]).len() < 2 {
        return V::Null;
    }
    let mut last = last_notice(i);
    let mut due = last + num(&i["rules"]["noticeHours"]) * H;
    let mut spans = arr(&i["outages"]).to_vec();
    spans.sort_by_key(|s| parse_time(&s["start"]));
    for s in spans {
        let start = last.max(parse_time(&s["start"]));
        let end = parse_time(&s["end"]);
        if start < due && end > start {
            due += end - start;
            last = end
        }
    }
    json!(iso(due))
}
fn health_complete(i: &V) -> bool {
    if i["due"].is_null() {
        return false;
    }
    let mut cursor = last_notice(i);
    let mut spans = [arr(&i["health"]), arr(&i["outages"])].concat();
    spans.sort_by_key(|s| parse_time(&s["start"]));
    for s in spans {
        if parse_time(&s["start"]) > cursor {
            break;
        }
        cursor = cursor.max(parse_time(&s["end"]))
    }
    cursor >= parse_time(&i["due"])
}
fn accept(p: &mut V, a: &V, ev: &V) -> Result<()> {
    require(
        p["status"] == "open" && p["to"] == a["id"] && p["accepted"] != true,
        "Only the proposed incoming holder can accept once.",
    )?;
    p["accepted"] = json!(true);
    p["acceptance"] = ev.clone();
    Ok(())
}
fn inquiry(g: &mut V, i: &mut V, c: &V, a: &V, ev: &V) -> Result<()> {
    let t = text(&c["type"]);
    let at = &ev["at"];
    let time = parse_time(at);
    let director = role(a, "director") && independent(g, a, i);
    let witness = role(a, "board") && independent(g, a, i);
    let health = g["requireHealth"] == true;
    let evidence = |name: &str, required: bool| -> Result<V> {
        let x = if !required && text(&c["evidence"]).is_empty() {
            V::Null
        } else {
            json!(field(&c["evidence"], name, 160)?)
        };
        Ok(merge(ev, &json!({"evidence":x})))
    };
    if t == "gov.accept" {
        return accept(i, a, ev);
    }
    if t == "gov.restore" {
        require(i["status"] == "covered", "There is no acting appointment.")?;
        require(
            director,
            "An independent director must confirm restoration.",
        )?;
        let record = evidence("Restoration evidence", health)?;
        cutover(g, i, ev, "restore")?;
        i["status"] = json!("restored");
        i["restoration"] = record;
        return Ok(());
    }
    require(
        (i["status"] == "open" || (i["status"] == "challenged" && t == "gov.respond"))
            && i["version"] == g["version"],
        "The inquiry is no longer open.",
    )?;
    if health && matches!(t, "gov.attest" | "gov.cover") {
        require(!on_leave(g, i, at), "Leave is active.")?;
        require(
            health_complete(i),
            "Healthy service and clock evidence is missing.",
        )?;
        require(
            arr(&i["health"])
                .iter()
                .all(|x| person(g, &x["actor"]).is_ok_and(|b| role(b, "director"))),
            "Re-certify changed service authority.",
        )?;
        if t == "gov.cover" {
            require(
                arr(&i["attestations"])
                    .iter()
                    .filter(|x| {
                        time - parse_time(&x["at"]) < 24 * H
                            && x["actor"] != a["id"]
                            && person(g, &x["actor"]).is_ok_and(|b| role(b, "board"))
                    })
                    .count()
                    >= 2,
                "Two fresh findings within 24 hours are required.",
            )?
        }
    }
    let due = !i["due"].is_null() && time >= parse_time(&i["due"]);
    match t {
        "gov.health" | "gov.outage" => {
            let healthy = t == "gov.health";
            if healthy {
                require(
                    health && director && !i["due"].is_null(),
                    "A director must verify service after notice.",
                )?
            } else {
                require(
                    director,
                    "An independent director must certify this incident.",
                )?
            }
            let start = parse_time(&c["start"]);
            let end = parse_time(&c["end"]);
            require(
                start >= parse_time(&i["at"]) && end > start && end <= time,
                "Certify an elapsed service interval.",
            )?;
            let record = merge(
                &evidence(
                    if healthy {
                        "Service evidence"
                    } else {
                        "Incident evidence"
                    },
                    true,
                )?,
                &json!({"start":c["start"],"end":c["end"]}),
            );
            if healthy {
                push(&mut i["health"], record)
            } else {
                push(&mut i["outages"], record);
                i["due"] = deadline(i);
                let end = parse_time(&i["due"]);
                i["attestations"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|x| parse_time(&x["at"]) >= end)
            }
        }
        "gov.respond" => {
            require(i["from"] == a["id"], "Only the incumbent can respond.")?;
            i["response"] = evidence("Response evidence", false)?;
            i["status"] = json!("responded")
        }
        "gov.challenge" => {
            i["challenge"] = evidence("Challenge", false)?;
            i["status"] = json!("challenged")
        }
        "gov.notice" => {
            require(
                director || witness,
                "An independent director or board member must record delivery.",
            )?;
            require(
                matches!(text(&c["channel"]), "mail" | "phone"),
                "Choose phone or mail.",
            )?;
            let rec = merge(
                &evidence("Delivery evidence", true)?,
                &json!({"channel":c["channel"]}),
            );
            require(
                !arr(&i["notices"]).iter().any(|n| {
                    n["channel"] == c["channel"]
                        || n["evidence"] == rec["evidence"]
                        || person(g, &n["actor"]).is_ok_and(|b| same(a, b))
                }),
                "Use a separate channel, actor and receipt for each notice.",
            )?;
            push(&mut i["notices"], rec);
            i["due"] = deadline(i)
        }
        "gov.attest" => {
            require(
                witness,
                "Only independent board members can corroborate unavailability.",
            )?;
            require(
                due,
                "Complete both notices and wait for the response window.",
            )?;
            let rec = evidence("Independent evidence", true)?;
            require(
                !arr(&i["attestations"]).iter().any(|x| {
                    x["evidence"] == rec["evidence"]
                        || person(g, &x["actor"]).is_ok_and(|b| same(a, b))
                            && (!health || time - parse_time(&x["at"]) < 24 * H)
                }),
                "An independent finding with a different evidence source is required.",
            )?;
            require(
                !arr(&i["notices"])
                    .iter()
                    .any(|n| n["evidence"] == rec["evidence"]),
                "A notice receipt cannot serve as evidence of inability.",
            )?;
            push(&mut i["attestations"], rec)
        }
        "gov.cover" => {
            require(
                director,
                "An independent director must approve this appointment.",
            )?;
            require(due, "The response window must elapse first.")?;
            require(
                i["accepted"] == true,
                "The proposed deputy must accept first.",
            )?;
            require(
                arr(&i["attestations"])
                    .iter()
                    .filter_map(|x| person(g, &x["actor"]).ok())
                    .filter(|b| !same(a, b) && role(b, "board"))
                    .map(|b| text(&b["controller"]))
                    .collect::<HashSet<_>>()
                    .len()
                    >= 2,
                "Two independent findings are required.",
            )?;
            pair(g, i)?;
            let record = evidence("Qualification evidence", health)?;
            cutover(g, i, ev, "acting")?;
            *i = merge(
                i,
                &json!({"status":"covered","coveredAt":at,"until":plus(at,num(&i["rules"]["actingHours"])),"appointment":record}),
            )
        }
        _ => return Err(err(422, "Unknown succession command.")),
    }
    Ok(())
}
pub fn apply(g: &mut V, c: &V, ctx: &V) -> Result<()> {
    let a = person(g, &ctx["actor"]["id"])?.clone();
    let at = &ctx["now"];
    let ev = json!({"actor":a["id"],"at":at});
    require(
        DateTime::parse_from_rfc3339(text(at)).is_ok(),
        "A valid clock is required.",
    )?;
    if g["formed"] != true {
        return found(g, c, ctx, &ev);
    }
    let t = text(&c["type"]);
    let id = c.get("id").unwrap_or(&ctx["id"]);
    match t {
        "gov.endSeat" | "gov.confirmEnd" | "gov.disputeEnd" | "gov.closeSeat" | "gov.resign"
        | "gov.recover" | "gov.certify" | "gov.support" | "gov.acceptSeat" | "gov.contest"
        | "gov.restoreBoard" => return recovery(g, c, ctx, &a, &ev),
        "gov.leave" => {
            let r = text(&c["role"]);
            require(
                g["requireHealth"] == true && role(&a, r) && !control(r),
                "Choose a current operating duty.",
            )?;
            let duration = parse_time(&c["until"]) - parse_time(at);
            require(
                duration > 0 && duration <= 366 * 24 * H,
                "Use a future date within one year.",
            )?;
            let leave = merge(
                &ev,
                &json!({"id":ctx["id"],"epoch":epoch(g,text(&a["id"]),r),"roster":g["roster"],"version":g["version"],"role":r,"until":c["until"],"evidence":field(&c["evidence"],"Leave evidence",160)?}),
            );
            push(&mut g["leave"], leave);
            return Ok(());
        }
        "gov.approveLeave" => {
            let idx = position(&g["leave"], "id", &c["id"])?;
            let l = g["leave"][idx].clone();
            require(
                l["approval"].is_null()
                    && l["version"] == g["version"]
                    && l["roster"] == g["roster"]
                    && parse_time(&l["until"]) > parse_time(at),
                "Review the current duty and leave terms.",
            )?;
            require(
                role(&a, "director") && !same(&a, person(g, &l["actor"])?),
                "Only an independent director can approve leave.",
            )?;
            g["leave"][idx]["approval"] = ev;
            for i in g["inquiries"].as_array_mut().unwrap() {
                if i["from"] == l["actor"]
                    && i["role"] == l["role"]
                    && matches!(text(&i["status"]), "open" | "challenged")
                {
                    i["status"] = json!("leave")
                }
            }
            return Ok(());
        }
        _ => {}
    }
    let pi = position(&g["proposals"], "id", id);
    let ii = position(&g["inquiries"], "id", id);
    if matches!(t, "gov.inquire" | "gov.propose") {
        require(
            ids_valid(text(id)) && pi.is_err() && ii.is_err(),
            "Use a unique case ID.",
        )?;
        return if t == "gov.inquire" {
            inquire(g, c, id, &ev)
        } else {
            propose(g, c, id, &ev)
        };
    }
    if let Ok(idx) = pi {
        let mut p = g["proposals"][idx].clone();
        decide(g, &mut p, c, &a, &ev)?;
        g["proposals"][idx] = p
    } else {
        let idx = ii?;
        let mut i = g["inquiries"][idx].clone();
        inquiry(g, &mut i, c, &a, &ev)?;
        g["inquiries"][idx] = i
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn genesis_digest_and_expired_acting_grant() {
        let people = json!([{
            "id":"founder", "controller":"founder", "name":"Founding Officer",
            "kind":"person", "roles":["member","board","owner"]
        }]);
        let mut g = initial(
            &people,
            &json!({
                "formed":true, "name":"Office", "nonce":"abc",
                "now":"2026-01-01T00:00:00.000Z"
            }),
        )
        .unwrap();
        assert_eq!(
            hash(&g),
            "sha256:179c42d93718ca2a04836ca18b37e2605aa9b4af961483edb17f1e4addbf0831"
        );
        g["actors"][0]["roles"] = json!(["member", "board", "owner", "examiner"]);
        g["inquiries"] = json!([{
            "status":"covered","to":"founder","role":"examiner",
            "coveredAt":"2026-01-01T01:00:00.000Z","until":"2026-01-02T01:00:00.000Z"
        }]);
        assert!(!role(
            &actors_at(&g, "2026-01-01T00:59:59.999Z")[0],
            "examiner"
        ));
        assert!(role(
            &actors_at(&g, "2026-01-01T01:00:00.000Z")[0],
            "examiner"
        ));
        let expired = actors_at(&g, "2026-01-02T01:00:00.000Z");
        assert_eq!(expired, people);
    }
    // Frozen transition vectors from the previous implementation's 15 governance
    // and succession journeys. Each accepted command must reproduce its exact
    // state digest. Missing result means rejection and transaction rollback.
    #[test]
    fn constitutional_transition_vectors() {
        let mut state = V::Null;
        let mut count = 0;
        for line in include_str!("governance_vectors.jsonl").lines() {
            count += 1;
            let v: V = serde_json::from_str(line).unwrap();
            if let Some(seed) = v.get("before") {
                state = seed.clone()
            }
            let mut next = state.clone();
            let result = apply(
                &mut next,
                &v["c"],
                &json!({"id":v["id"],"actor":{"id":v["actor"]},"now":v["now"]}),
            );
            if v["result"].is_null() {
                assert!(result.is_err(), "Unexpected success at {count}: {}", v["c"])
            } else {
                result.unwrap_or_else(|e| panic!("Rejected at {count}: {} {e:?}", v["c"]));
                assert_eq!(hash(&next), v["result"], "Mismatch at {count}: {}", v["c"]);
                state = next;
            }
        }
        assert_eq!(count, 175)
    }
}
