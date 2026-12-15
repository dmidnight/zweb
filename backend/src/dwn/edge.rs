//! DID-authorized access to the existing receipt and transfer engine. The
//! portable request verifier supplies the principal, signed body, and current
//! provider policy in the same transaction as these storage effects.
use super::*;
use crate::storage::Objects;
use std::collections::BTreeMap;

pub(crate) fn open(store: &Store) -> Result<Signer> {
    Signer::load(store)
}

pub(crate) fn request_digest(action: &str, body: &V) -> Result<String> {
    if action == "part" && body.get("write").is_some() {
        return Ok(hash(&transfer::Part::parse(body)?.projection(body)));
    }
    Ok(hash(body))
}

// A provider receipt proves what this provider stored. Return the device's
// signed start and part commitments so peers can independently check IDs. Only
// fetch proofs for the bounded page, even across very large selections.
fn page(db: &V, objects: &mut Objects<'_>, signer: &Signer, r: &Request, did: &str) -> Result<V> {
    let mut page = objects::list_stored(db, did, &r.input, signer, &r.origin, objects)?;
    let mut deletions = json!({});
    let mut writes = json!({});
    let mut groups = BTreeMap::<(&str, bool), Vec<usize>>::new();
    let rows = records(db, did);
    let missing = || err(503, "Missing signed transfer evidence.");
    let items = page["items"].as_array_mut().ok_or_else(missing)?;
    for item in items {
        let row = rows
            .binary_search_by_key(&num(&item["seq"]), |row| num(&row["seq"]))
            .ok()
            .map(|i| &rows[i])
            .filter(|row| row["id"] == item["id"])
            .ok_or_else(missing)?;
        let transfer = row["transfer"].as_str().ok_or_else(missing)?;
        item["transfer"] = json!(transfer);
        let part = row["part"].as_u64().ok_or_else(missing)? as usize;
        let indices = groups
            .entry((transfer, row["deleted"] == true))
            .or_default();
        if indices.last() != Some(&part) {
            indices.push(part);
        }
    }
    for ((transfer, deleted), mut indices) in groups {
        let mode = if deleted { "delete" } else { "write" };
        let start = &db["dwn"][did]["transferProofs"][transfer];
        check(
            start["command"]["mode"] == mode && start["proof"].is_object(),
            503,
            "Missing signed transfer request.",
        )?;
        // Include the terminal signature even on an earlier page. A provider
        // must not be able to export a cancelled, partially signed selection.
        let refs = arr(&start["partRefs"]);
        let terminal = refs.len().checked_sub(1).ok_or_else(missing)?;
        if indices.last() != Some(&terminal) {
            indices.push(terminal);
        }
        let mut evidence = json!({"command":start["command"],"proof":start["proof"]});
        for index in indices {
            let reference = refs.get(index).and_then(V::as_str).ok_or_else(missing)?;
            let part = objects.get(reference)?;
            check(
                part["body"]["transfer"] == transfer
                    && part["body"][mode].is_array()
                    && part["proof"].is_object(),
                503,
                "Invalid signed transfer part.",
            )?;
            push(&mut evidence["parts"], part);
        }
        if deleted {
            deletions[transfer] = evidence;
        } else {
            writes[transfer] = evidence;
        }
    }
    page["writes"] = writes;
    page["deletions"] = deletions;
    Ok(page)
}

pub(crate) fn apply(
    db: &mut V,
    objects: &mut Objects<'_>,
    signer: &Signer,
    r: &Request,
) -> Result<V> {
    let did = text(&r.user["id"]);
    check(
        web5_identity::valid_did(did)
            && r.user["device"].is_string()
            && r.user["policy"].is_string()
            && db["edge"][did]["policyHash"] == r.user["policy"],
        403,
        "A verified current wallet policy is required.",
    )?;
    let principal = transfer::Principal::Device(&r.user);
    match r.path.as_str() {
        "/api/edge/list" => page(db, objects, signer, r, did),
        "/api/edge/read" => objects::read_stored(db, did, &r.input, objects),
        "/api/edge/start" => {
            transfer::check_id(r)?;
            transfer::begin(db, objects, r, principal, signer)
        }
        "/api/edge/part" => {
            transfer::check_id(r)?;
            let part = transfer::Part::parse(&r.input)?;
            transfer::accept(db, objects, r, principal, signer, &part)
        }
        "/api/edge/cancel" => {
            transfer::check_id(r)?;
            transfer::cancel(db, objects, r, principal)
        }
        _ => Err(err(404, "Unknown portable storage operation.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exercise the storage transaction with an already authenticated caller.
    // Request signatures and policy verification live in crate::edge.
    fn setup() -> Result<(tempfile::TempDir, Request, Signer)> {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("records");
        let store = Store::open(&data_dir, "", "")?;
        let did = format!("did:zweb:solo:I{}", "A".repeat(43));
        let policy = hash(&json!(token(32)));
        store.update(|db| {
            db["profile"] = json!("zweb.wallet/1");
            db["leases"][&did] = json!({"bytes":8192,"expiresAt":iso(millis()+3_600_000)});
            db["edge"][&did]["policyHash"] = json!(policy);
            Ok(())
        })?;
        let signer = open(&store)?;
        let r = Request {
            path: String::new(),
            user: json!({"id":did,"policy":policy,"device":token(1952),
                "proof":{"at":millis(),"nonce":token(32),"head":token(32),"signature":token(3309)}}),
            store,
            data_dir,
            input: V::Null,
            origin: "http://localhost:1234".into(),
            headers: Default::default(),
            ip: String::new(),
            digest: String::new(),
            approval_id: String::new(),
            status: 200,
            response_headers: Default::default(),
        };
        Ok((dir, r, signer))
    }

    fn call(r: &mut Request, signer: &Signer, action: &str, input: &V) -> Result<V> {
        r.path = format!("/api/edge/{action}");
        r.input = input.clone();
        r.digest = request_digest(action, input)?;
        r.store
            .dwn_tx(true, |db, objects| apply(db, objects, signer, r))
    }

    fn part(transfer: &str, cursor: usize, mode: &str, values: V, next: V) -> (V, String) {
        let pairs: Vec<_> = arr(&values)
            .iter()
            .map(|v| match mode {
                "write" => ciphertext(text(v)).unwrap(),
                _ => (text(v).to_owned(), 0),
            })
            .collect();
        let root = hash(&json!([
            "zweb.drive.part/1",
            transfer,
            mode,
            cursor,
            pairs,
            next
        ]));
        (
            json!({"transfer":transfer,"cursor":cursor,mode:values,"next":next}),
            root,
        )
    }

    #[test]
    fn portable_selection_isolation_and_paged_deletion_evidence() -> Result<()> {
        let (_dir, mut r, signer) = setup()?;
        let a = token(80);
        let b = token(80);
        let c = token(80);
        let id = ciphertext(&a)?.0;
        let other = ciphertext(&b)?.0;
        let third = ciphertext(&c)?.0;
        let transfer = token(32);
        let pin = hash(&signer.public);
        let (write, root) = part(&transfer, 0, "write", json!([a, b, c]), V::Null);
        let start = json!({"transfer":transfer,"mode":"write","count":3,"bytes":240,"root":root,"provider":pin});
        let ack = call(&mut r, &signer, "start", &start)?;
        let owner = r.user.clone();
        r.user["proof"]["nonce"] = json!(token(32));
        assert_eq!(call(&mut r, &signer, "start", &start)?, ack);
        r.user["device"] = json!(token(1952));
        for (action, body, expected) in [
            ("start", &start, 403),
            ("part", &write, 403),
            ("cancel", &json!({"transfer":transfer}), 403),
            ("start", &merge(&start, &json!({"transfer":token(32)})), 409),
        ] {
            assert_eq!(
                call(&mut r, &signer, action, body).unwrap_err().status,
                expected
            );
        }
        r.user = owner;
        let done = call(&mut r, &signer, "part", &write)?;
        assert_eq!(done["done"], true);
        assert_eq!(call(&mut r, &signer, "part", &write)?, done);
        let read = call(&mut r, &signer, "read", &json!({"id":id}))?;
        assert_eq!(read["ciphertext"], a);
        assert_eq!(read["receipt"]["body"]["account"], r.user["id"]);
        let page = call(&mut r, &signer, "list", &json!({}))?;
        let projection = &page["writes"][&transfer]["parts"][0]["body"];
        assert_eq!(
            projection["write"],
            json!([[id, 80], [other, 80], [third, 80]])
        );
        assert_eq!(hash(projection), request_digest("part", &write)?);
        assert!(request_digest("part", &merge(&write, &json!({"write":[a,a]}))).is_err());
        assert!(request_digest("part", &merge(&write, &json!({"extra":1}))).is_err());
        let previous = transfer;
        let transfer = token(32);
        let (last, next) = part(&transfer, 2, "delete", json!([third]), V::Null);
        let (delete, root) = part(&transfer, 0, "delete", json!([id, other]), json!(next));
        let start = json!({"transfer":transfer,"mode":"delete","count":3,"bytes":0,"root":root,"provider":pin});
        call(&mut r, &signer, "start", &start)?;
        let start_nonce = r.user["proof"]["nonce"].clone();
        r.user["proof"]["nonce"] = json!(token(32));
        call(&mut r, &signer, "part", &delete)?;
        let first_nonce = r.user["proof"]["nonce"].clone();
        let pending = call(&mut r, &signer, "list", &json!({}))?;
        assert_eq!(pending["deletions"], json!({}));
        r.user["proof"]["nonce"] = json!(token(32));
        call(&mut r, &signer, "part", &last)?;
        for query in [json!({}), json!({"after":4,"limit":1})] {
            let page = call(&mut r, &signer, "list", &query)?;
            assert_eq!(page["items"][0]["deleted"], true);
            assert_eq!(page["items"][0]["transfer"], transfer);
            let evidence = &page["deletions"][&transfer];
            assert_eq!(evidence["command"], start);
            assert_eq!(evidence["proof"]["nonce"], start_nonce);
            assert_eq!(evidence["proof"]["pin"], pin);
            assert_eq!(arr(&evidence["parts"]).len(), 2);
            assert_eq!(evidence["parts"][0]["body"], delete);
            assert_eq!(evidence["parts"][0]["proof"]["nonce"], first_nonce);
            assert_eq!(evidence["parts"][1]["body"], last);
            assert_eq!(
                evidence["parts"][1]["proof"]["nonce"],
                r.user["proof"]["nonce"]
            );
        }
        // Retired write proofs are reclaimed. Shared deletion proofs are
        // persisted exactly once per part in the backup inventory.
        let state = r.store.read()?;
        let did = text(&r.user["id"]);
        let rows = records(&state, did);
        assert_eq!(rows[0]["part"], 0);
        assert_eq!(rows[1]["part"], 0);
        assert_eq!(rows[2]["part"], 1);
        let proofs = &state["dwn"][did]["transferProofs"];
        assert_eq!(proofs[&previous]["partRefs"], json!([]));
        assert_eq!(arr(&proofs[&transfer]["partRefs"]).len(), 2);
        let archive = r.data_dir.join("snapshot");
        let backup = crate::storage::recover("backup", &archive, &r.data_dir, "", "")?;
        let inspected = crate::storage::recover("inspect", &archive, &r.data_dir, "", "")?;
        assert_eq!(inspected["digest"], backup["digest"]);
        assert_eq!(
            call(&mut r, &signer, "read", &json!({"id":id}))
                .unwrap_err()
                .status,
            404
        );
        Ok(())
    }

    #[test]
    fn terminal_proof_survives_deletion_of_its_own_records() -> Result<()> {
        let (_dir, mut r, signer) = setup()?;
        let pin = hash(&signer.public);
        let transfer = token(32);
        let values = [token(80), token(80), token(80)];
        let ids = values.each_ref().map(|value| ciphertext(value).unwrap().0);
        let (third, next) = part(&transfer, 2, "write", json!([values[2]]), V::Null);
        let (second, next) = part(&transfer, 1, "write", json!([values[1]]), json!(next));
        let (first, root) = part(&transfer, 0, "write", json!([values[0]]), json!(next));
        let start = json!({"transfer":transfer,"mode":"write","count":3,"bytes":240,"root":root,"provider":pin});
        call(&mut r, &signer, "start", &start)?;
        for request in [first, second, third] {
            call(&mut r, &signer, "part", &request)?;
        }
        let did = text(&r.user["id"]).to_owned();
        let snapshot = r.store.read()?;
        let refs = &snapshot["dwn"][&did]["transferProofs"][&transfer]["partRefs"];
        let retire = token(32);
        let (delete, root) = part(&retire, 0, "delete", json!([ids[1], ids[2]]), V::Null);
        let start = json!({"transfer":retire,"mode":"delete","count":2,"bytes":0,"root":root,"provider":pin});
        call(&mut r, &signer, "start", &start)?;
        call(&mut r, &signer, "part", &delete)?;
        let page = call(&mut r, &signer, "list", &json!({"limit":1}))?;
        let proofs = &page["writes"][&transfer]["parts"];
        assert_eq!(arr(proofs).len(), 2);
        assert_eq!(proofs[0]["body"]["write"], json!([[ids[0], 80]]));
        assert_eq!(proofs[1]["body"]["write"], json!([[ids[2], 80]]));
        assert!(proofs[1]["body"]["next"].is_null());
        r.store.dwn_tx(false, |_db, objects| {
            assert!(objects.get(text(&refs[1])).is_err());
            assert_eq!(objects.get(text(&refs[2]))?, proofs[1]);
            Ok(())
        })
    }

    #[test]
    fn policy_replacement_and_cancel_discard_pending_objects() -> Result<()> {
        let (_dir, mut r, signer) = setup()?;
        let did = text(&r.user["id"]).to_owned();
        for rotate in [false, true] {
            let transfer = token(32);
            let (last, next) = part(&transfer, 1, "write", json!([token(80)]), V::Null);
            let (first, root) = part(&transfer, 0, "write", json!([token(80)]), json!(next));
            let start = json!({"transfer":transfer,"mode":"write","count":2,"bytes":160,
                "root":root,"provider":hash(&signer.public)});
            call(&mut r, &signer, "start", &start)?;
            assert_eq!(call(&mut r, &signer, "part", &first)?["cursor"], 1);
            let page = call(&mut r, &signer, "list", &json!({}))?;
            assert!(arr(&page["items"]).is_empty());
            let snapshot = r.store.read()?;
            let job = &snapshot["dwn"][&did]["uploads"][0];
            let staged = &job["rows"][0];
            assert!(staged["blobRef"].is_string());
            if rotate {
                let policy = json!(hash(&json!(token(32))));
                r.store.update(|db| {
                    db["edge"][&did]["policyHash"] = policy.clone();
                    Ok(())
                })?;
                assert_eq!(
                    call(&mut r, &signer, "list", &json!({}))
                        .unwrap_err()
                        .status,
                    403
                );
                r.user["policy"] = policy;
            } else {
                call(&mut r, &signer, "cancel", &json!({"transfer":transfer}))?;
            }
            assert_eq!(
                call(&mut r, &signer, "part", &last).unwrap_err().status,
                403
            );
            r.store.dwn_tx(false, |db, objects| {
                assert!(arr(&db["dwn"][&did]["uploads"]).is_empty());
                assert!(objects.get(text(&job["partRefs"][0])).is_err());
                for key in ["blobRef", "receiptRef"] {
                    assert!(objects.get(text(&staged[key])).is_err());
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}
