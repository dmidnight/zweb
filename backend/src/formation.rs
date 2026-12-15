// Joint genesis is replayed from the exact consent packet. The service validates
// each WebAuthn assertion at submission, before any proof enters this packet.
use crate::common::*;
use std::collections::HashSet;

pub fn participant(user: &V, seat: &str) -> Result<V> {
    let mut roles = vec![
        "member",
        "designer",
        "reviewer",
        "applicant",
        "officer",
        "examiner",
        "analyst",
        "developer",
        "auditor",
        "appeals",
        "reconciler",
        "buyer",
    ];
    match seat {
        "board" => roles.extend(["board", "steward", "owner", "director"]),
        "executive" => roles.push("executive"),
        "publisher" => roles.extend(["publisher", "registrar"]),
        "reviewer" | "voter" => (),
        _ => return Err(err(422, "Unrecognized founding seat.")),
    }
    require(
        !text(&user["id"]).is_empty() && !text(&user["name"]).trim().is_empty(),
        "Missing founder identity.",
    )?;
    Ok(json!({"id":user["id"],"name":user["name"],"seat":seat,"roles":roles,"weight":1}))
}

pub fn rules(mission: &V) -> V {
    let procedure: V = serde_json::from_str(include_str!("../../examples/process-change.json"))
        .expect("embedded change procedure");
    json!({"charter":{"quorum":66,"threshold":66,"minControllers":2,"noticeHours":24,"actingHours":168,"mission":mission},
    "procedure":hash(&procedure),"delayHours":24,"policy":"web5.joint/1","continuityDelayHours":24,"requiresHealthEvidence":true})
}

pub fn valid_roster(p: &V) -> bool {
    let count = |seat: &str| {
        arr(&p["participants"])
            .iter()
            .filter(|m| m["seat"] == seat)
            .count()
    };
    count("board") >= 2
        && count("publisher") == 1
        && (if p["collective"] == true {
            count("executive") >= 2
        } else {
            count("executive") == 0
        })
        && ((count("reviewer") == 0 && count("voter") == 0)
            || (count("reviewer") >= 2 && count("voter") >= 2))
}

pub fn joint_governance(formation: &V, realm: &str, name: &str, user: &V, now: &str) -> Result<V> {
    let p = &formation["packet"];
    let digest = &formation["digest"];
    let consents = arr(&formation["consents"]);
    let members = arr(&p["participants"]);
    require(
        p["id"] == realm
            && p["name"] == name
            && *digest == hash(p)
            && p["rules"] == rules(&p["mission"]),
        "Incorrect formation packet.",
    )?;
    require(
        valid_roster(p)
            && members.len() <= 64
            && members
                .iter()
                .any(|m| m["id"] == p["creator"] && m["seat"] == "board"),
        "A complete founding roster is required.",
    )?;
    let at = parse_time(&json!(now));
    require(
        at > 0 && parse_time(&p["expiresAt"]) > at,
        "Founding packet expired.",
    )?;
    let ids: Vec<_> = members.iter().map(|m| text(&m["id"])).collect();
    require(
        ids.contains(&text(&user["id"]))
            && ids.iter().collect::<HashSet<_>>().len() == ids.len()
            && consents.len() == ids.len(),
        "Incomplete or repeated founder.",
    )?;
    let intent =
        hash(&json!(["web5.command.v1","/api/founding/consent",{"id":realm,"digest":digest}]));
    let mut keys = HashSet::new();
    let mut actors = json!([]);
    for m in members {
        require(
            participant(m, text(&m["seat"]))? == *m,
            "Invalid founding roles.",
        )?;
        let c = consents
            .iter()
            .find(|c| c["actor"] == m["id"])
            .ok_or_else(|| err(422, "Missing independent founding signature."))?;
        let proof = &c["proof"];
        let key = text(&proof["publicKey"]);
        require(
            proof["userId"] == m["id"]
                && proof["digest"] == intent
                && proof["type"] == "web5.approve.v1"
                && !key.is_empty()
                && keys.insert(key)
                && (1..=at).contains(&parse_time(&c["at"])),
            "Missing independent founding signature.",
        )?;
        push(
            &mut actors,
            json!({"id":m["id"],"name":m["name"],"roles":m["roles"],"kind":"person","controller":m["id"]}),
        );
    }
    let mut g = crate::governance::initial(
        &actors,
        &json!({"formed":true,"name":name,"now":now,"nonce":realm}),
    )?;
    g["joint"] = json!(true);
    g["requireHealth"] = json!(true);
    g["charter"] = p["rules"]["charter"].clone();
    let records: Vec<_> = consents
        .iter()
        .map(|c| json!({"actor":c["actor"],"at":c["at"],"digest":digest}))
        .collect();
    g["formation"] = json!({"packet":p,"digest":digest,"founders":ids,"consents":records});
    g["history"] =
        json!([{"version":1,"digest":digest,"charter":g["charter"],"actor":user["id"],"at":now}]);
    let offices = |seat: &str| {
        members
            .iter()
            .filter(|m| m["seat"] == seat)
            .map(|m| json!({"actor":m["id"],"weight":m["weight"]}))
            .collect::<Vec<_>>()
    };
    if p["collective"] == true {
        g["collective"] = json!({"version":1,"delayHours":p["rules"]["delayHours"],"board":offices("board"),"executives":offices("executive")});
        g["history"][0]["collective"] = g["collective"].clone();
    } else {
        g["boardSeats"] = json!(offices("board"));
    }
    let roster = |seat: &str| {
        members
            .iter()
            .filter(|m| m["seat"] == seat)
            .map(|m| m["id"].clone())
            .collect::<Vec<_>>()
    };
    let reviewers = roster("reviewer");
    if !reviewers.is_empty() {
        g["continuity"] = json!({"reviewers":reviewers,"voters":roster("voter"),"delayHours":p["rules"]["continuityDelayHours"]});
    }
    Ok(g)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn founding_packet_binds_existing_publication_procedure() {
        let packet_rules = rules(&json!("Mandate"));
        assert_eq!(
            packet_rules["procedure"],
            "sha256:2c7dc56baa5cf463f8843a8f1f1865db64b512d5bd4162f4cc82bb14f0d20059"
        );
        assert_eq!(packet_rules["charter"]["minControllers"], 2);
    }

    #[test]
    fn recovery_bodies_are_jointly_optional() {
        let mut packet = json!({"collective":false,"participants":[{"seat":"board"},{"seat":"board"},{"seat":"publisher"}]});
        assert!(valid_roster(&packet));
        for seat in ["reviewer", "reviewer", "voter"] {
            push(&mut packet["participants"], json!({"seat":seat}));
            assert!(!valid_roster(&packet));
        }
        push(&mut packet["participants"], json!({"seat":"voter"}));
        assert!(valid_roster(&packet));
        packet["collective"] = json!(true);
        assert!(!valid_roster(&packet));
    }
}
