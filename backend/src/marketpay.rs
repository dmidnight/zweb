//! x402 settlement. The host collects listing fees, providers receive sale proceeds. A transaction ID
//! starts verification and cannot itself publish a listing or buy a credential.
use crate::{common::*, orchard, zebra};
use base64::{engine::general_purpose::STANDARD, Engine};

pub fn price() -> Option<String> {
    let amount = std::env::var("ZWEB_LISTING_ZATS").ok()?;
    zebra::receiver_config(amount.clone())
        .ok()
        .filter(|cfg| !cfg.is_null())?;
    Some(amount)
}
pub fn configured() -> bool {
    zebra::receiver_config("1".into()).is_ok()
}

pub struct Quote {
    vault: Option<String>,
    nonce: String,
    receiver: String,
    min_height: i64,
    prepared: i64,
}
const PROBE_INDEX: &str = "0000000000000000000000";
pub fn probe(vault: &str) -> Result<String> {
    orchard::scoped_address(PROBE_INDEX, Some(vault))
}

// Call after checking the session and proposed terms, before taking the writer lock.
pub fn prepare(vault: Option<&str>) -> Result<Quote> {
    let nonce = hex::encode(rand::random::<[u8; 32]>());
    let min_height = zebra::chain_tip()? + 1;
    check(&nonce[..22] != PROBE_INDEX, 503, "Refresh shielded quote.")?;
    let receiver = orchard::scoped_address(&nonce[..22], vault)?;
    Ok(Quote {
        vault: vault.map(str::to_owned),
        nonce,
        receiver,
        min_height,
        prepared: millis(),
    })
}

fn binding(kind: &str, id: &str, vault: Option<&str>) -> Result<V> {
    match (kind, vault) {
        ("listing", None) => Ok(json!({"kind":kind,"id":id})),
        ("purchase", Some(pin)) if orchard::valid_vault(pin) => {
            Ok(json!({"kind":kind,"id":id,"vault":pin}))
        }
        _ => Err(err(
            409,
            "Missing or unexpected vault. Reconcile legacy invoices with the operator.",
        )),
    }
}

// An outstanding order retains its original beneficiary through rotations.
fn bound(row: &V) -> Result<()> {
    let market = binding(
        text(&row["kind"]),
        text(&row["id"]),
        row.get("vault").map(text),
    )?;
    check(
        row["order"]["required"]["accepts"][0]["extra"]["market"] == market,
        409,
        "Marketplace beneficiary mismatch.",
    )
}
pub fn order(
    r: &Request,
    db: &mut V,
    kind: &str,
    id: &str,
    amount: &str,
    quote: &Quote,
) -> Result<V> {
    let owner = r.check_user(db)?["id"].clone();
    require(
        !id.is_empty() && matches!(kind, "listing" | "purchase") && !amount.is_empty(),
        "Invalid marketplace invoice.",
    )?;
    let expected = if kind == "purchase" {
        Some(crate::market::payee(db, id)?)
    } else {
        None
    };
    check(
        expected == quote.vault,
        409,
        "Vault changed. Refresh the quote.",
    )?;
    let market = binding(kind, id, expected.as_deref())?;
    let config = zebra::receiver_config(amount.into())?;
    if let Some(row) = arr(&db["marketOrders"])
        .iter()
        .rev()
        .find(|row| row["kind"] == kind && row["id"] == id)
    {
        bound(row)?;
        let o = &row["order"];
        check(
            row["owner"] == owner
                && row["origin"] == r.origin
                && o["required"]["accepts"][0]["amount"] == amount,
            409,
            "Existing invoice has different terms.",
        )?;
        if o["status"] != "open" || parse_time(&o["expiresAt"]) > millis() {
            return Ok(o.clone());
        }
    }
    if kind == "listing" {
        check(
            price().as_deref() == Some(amount),
            409,
            "Listing fee unavailable or changed.",
        )?;
    }
    check(
        quote.prepared + 60_000 > millis(),
        409,
        "Refresh settlement quote.",
    )?;
    zebra::unused_receiver(db, &quote.receiver)?;
    let invoice = uuid();
    let url = format!("{}/api/market/pay/{invoice}", r.origin);
    let mut required = zebra::quote(
        &url,
        &config,
        &quote.receiver,
        quote.min_height,
        &quote.nonce,
    )?;
    required["resource"]["description"] = json!(if kind == "listing" {
        "Credential marketplace listing"
    } else {
        "Marketplace credential"
    });
    required["accepts"][0]["extra"]["market"] = market;
    let order = json!({"id":invoice,"required":required,"createdAt":now(),"expiresAt":iso(millis()+900_000),"status":"open"});
    let mut row = json!({"owner":owner,"origin":r.origin,"kind":kind,"id":id,"order":order});
    if let Some(pin) = expected {
        row["vault"] = json!(pin);
    }
    push(&mut db["marketOrders"], row);
    Ok(order)
}

fn lookup(db: &V, r: &Request, invoice: &str) -> Result<usize> {
    let owner = r.check_user(db)?["id"].clone();
    let rows = arr(&db["marketOrders"]);
    let i = rows
        .iter()
        .position(|row| {
            row["owner"] == owner && row["origin"] == r.origin && row["order"]["id"] == invoice
        })
        .ok_or_else(|| err(404, "Unknown marketplace invoice."))?;
    let row = &rows[i];
    bound(row)?;
    check(
        !rows[i + 1..]
            .iter()
            .any(|other| other["kind"] == row["kind"] && other["id"] == row["id"]),
        410,
        "Superseded invoice. Contact the operator if paid.",
    )?;
    Ok(i)
}

fn valid_tx(tx: &str) -> bool {
    tx.len() == 64
        && tx
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn reserve(o: &mut V, tx: &str, time: i64, correction: bool) -> Result<()> {
    require(valid_tx(tx), "Invalid Zcash transaction ID.")?;
    let expired = o["status"] == "open" && parse_time(&o["expiresAt"]) <= time;
    if correction {
        check(
            o["status"] == "pending" || expired,
            409,
            "Only pending or expired invoices may be reconciled.",
        )?;
    } else {
        check(
            !expired,
            410,
            "Quote expired. Reconcile any transfer before trying again.",
        )?;
        if o["status"] != "open" {
            return check(
                o["transaction"] == tx,
                409,
                "Another transaction is attached to this invoice.",
            );
        }
    }
    o["status"] = json!("pending");
    o["transaction"] = json!(tx);
    Ok(())
}
pub fn correct(r: &Request) -> Result<V> {
    r.store.update(|db| {
        let proof = r.authorize(db)?;
        let i = lookup(db, r, text(&r.input["id"]))?;
        let tx = text(&r.input["transaction"]);
        zebra::unredeemed(db, tx)?;
        let row = &mut db["marketOrders"][i];
        reserve(&mut row["order"], tx, millis(), true)?;
        row["correction"] = proof;
        Ok(json!({"order":row["order"]}))
    })
}
fn settle(
    db: &mut V,
    i: usize,
    tx: &str,
    mut receipt: V,
    apply: impl FnOnce(&mut V, &str, &str, &V) -> Result<()>,
) -> Result<V> {
    let row = db["marketOrders"][i].clone();
    bound(&row)?;
    let o = &row["order"];
    let terms = &o["required"]["accepts"][0];
    check(
        valid_tx(tx) && o["transaction"] == tx,
        409,
        "Transaction changed.",
    )?;
    if o["status"] == "paid" {
        return Ok(o["receipt"].clone());
    }
    check(
        o["status"] == "pending"
            && receipt["success"] == true
            && receipt["transaction"] == tx
            && receipt["network"] == "zcash:mainnet"
            && receipt["amount"] == terms["amount"]
            && valid_tx(text(&receipt["blockHash"]))
            && num(&receipt["height"]) >= num(&terms["extra"]["minHeight"])
            && num(&receipt["confirmations"]) >= num(&terms["extra"]["confirmations"]),
        409,
        "Unverified marketplace settlement.",
    )?;
    zebra::unredeemed(db, tx)?;
    receipt["invoice"] = o["id"].clone();
    receipt["market"] = terms["extra"]["market"].clone();
    apply(db, text(&row["kind"]), text(&row["id"]), &receipt)?;
    let order = &mut db["marketOrders"][i]["order"];
    order["status"] = json!("paid");
    order["receipt"] = receipt.clone();
    Ok(receipt)
}
fn paid(r: &mut Request, receipt: &V) -> Result<V> {
    r.set_header("payment-response", &STANDARD.encode(receipt.to_string()))?;
    Ok(json!({"status":"paid","receipt":receipt}))
}

pub fn pay(r: &mut Request) -> Result<V> {
    let id = r
        .path
        .strip_prefix("/api/market/pay/")
        .ok_or_else(|| err(404, "Invalid payment path."))?
        .to_owned();
    let db = r.store.read()?;
    let idx = lookup(&db, r, &id)?;
    let order = &db["marketOrders"][idx]["order"];
    let required = &order["required"];
    check(
        required["resource"]["url"] == format!("{}{}", r.origin, r.path),
        409,
        "Payment URL changed.",
    )?;
    let raw = r.header("payment-signature");
    let tx = if raw.is_empty() && r.input["payment"].is_null() {
        if order["status"] == "open" {
            check(
                parse_time(&order["expiresAt"]) > millis(),
                410,
                "Quote expired.",
            )?;
            r.status = 402;
            r.set_header("payment-required", &STANDARD.encode(required.to_string()))?;
            return Ok(required.clone());
        }
        text(&order["transaction"]).to_owned()
    } else {
        let p: V = if raw.is_empty() {
            r.input["payment"].clone()
        } else {
            require(
                raw.len() <= 16384 && r.input["payment"].is_null(),
                "Invalid payment header.",
            )?;
            STANDARD
                .decode(raw)
                .ok()
                .and_then(|x| serde_json::from_slice(&x).ok())
                .ok_or_else(|| err(422, "Malformed x402 payment."))?
        };
        let tx = text(&p["payload"]["transaction"]);
        require(
            valid_tx(tx)
                && p == json!({"x402Version":2,"resource":required["resource"],"accepted":required["accepts"][0],"payload":{"transaction":tx}}),
            "Payment terms mismatch.",
        )?;
        tx.to_owned()
    };
    if order["status"] == "paid" {
        check(
            order["transaction"] == tx,
            409,
            "Already paid with a different transaction.",
        )?;
        return paid(r, &order["receipt"]);
    }
    r.store.update(|db| {
        let i = lookup(db, r, &id)?;
        if db["marketOrders"][i]["order"]["status"] != "paid" {
            zebra::unredeemed(db, &tx)?;
        }
        reserve(&mut db["marketOrders"][i]["order"], &tx, millis(), false)
    })?;
    let Ok(receipt) = zebra::verify_settlement(required, &tx) else {
        r.status = 202;
        return Ok(json!({"status":"pending","transaction":tx}));
    };
    let issuer = crate::dcx::issuer_key(&r.store, &r.origin)?;
    let result = r.store.update(|db| {
        let i = lookup(db, r, &id)?;
        settle(db, i, &tx, receipt, |db, kind, id, receipt| {
            crate::market::settled(r, db, kind, id, receipt, &issuer)
        })
    })?;
    paid(r, &result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(kind: &str) -> (V, V) {
        let tx = "b".repeat(64);
        let mut row = json!({"kind":kind,"id":"target","order":{"id":"invoice","status":"pending","transaction":tx,
            "required":{"accepts":[{"payTo":"address","amount":"42","extra":{"confirmations":10,"minHeight":3543407,"market":{"kind":kind,"id":"target"}}}]}}});
        if kind == "purchase" {
            row["vault"] = json!("c".repeat(64));
            row["order"]["required"]["accepts"][0]["extra"]["market"]["vault"] =
                row["vault"].clone();
        }
        (
            json!({"marketOrders":[row]}),
            json!({"success":true,"network":"zcash:mainnet","amount":"42","transaction":tx,"confirmations":10,"height":3543407,"blockHash":"f".repeat(64)}),
        )
    }
    #[test]
    fn unpinned_or_rerouted_purchase_is_never_settled() {
        let (db, receipt) = fixture("purchase");
        let original = &db["marketOrders"][0];
        let mut row = original.clone();
        row["order"]["required"]["accepts"][0]["extra"]["market"] =
            json!({"kind":"purchase","id":"target"});
        let legacy = omit(&row, &["vault"]);
        assert!(bound(&legacy).is_err());
        assert!(bound(&row).is_err());
        let mut swapped = db.clone();
        swapped["marketOrders"][0]["vault"] = json!("b".repeat(64));
        assert!(settle(
            &mut swapped,
            0,
            &"b".repeat(64),
            receipt,
            |_, _, _, _| panic!("credited")
        )
        .is_err());
        assert!(binding("listing", "target", Some(&"c".repeat(64))).is_err());
    }
    #[test]
    fn expires_blocks_repayment_and_allows_authorized_correction() {
        let tx = "b".repeat(64);
        let other = "c".repeat(64);
        let mut o = json!({"status":"open","expiresAt":iso(1000)});
        assert_eq!(reserve(&mut o, &tx, 1000, false).unwrap_err().status, 410);
        reserve(&mut o, &tx, 1001, true).unwrap();
        reserve(&mut o, &tx, 2000, false).unwrap();
        assert!(reserve(&mut o, &other, 2000, false).is_err());
        reserve(&mut o, &other, 2000, true).unwrap();
        assert_eq!(o["transaction"], other);
        o["status"] = json!("paid");
        assert!(reserve(&mut o, &tx, 4000, true).is_err());
    }
    #[test]
    fn each_verified_invoice_triggers_one_transition() {
        for expected in ["listing", "purchase"] {
            let (mut db, receipt) = fixture(expected);
            let tx = "b".repeat(64);
            let first = settle(&mut db, 0, &tx, receipt.clone(), |_, kind, id, proof| {
                assert_eq!(kind, expected);
                assert_eq!(id, "target");
                assert_eq!(proof["invoice"], "invoice");
                Ok(())
            })
            .unwrap();
            assert_eq!(
                first,
                settle(&mut db, 0, &tx, receipt, |_, _, _, _| panic!("reapplied")).unwrap()
            );
            assert!(zebra::unredeemed(&db, &tx).is_err());
            assert!(zebra::unused_receiver(&db, "address").is_err());
        }
    }
    #[test]
    fn stale_or_inconsistent_receipt_never_credits() {
        let (mut db, receipt) = fixture("purchase");
        for (field, value) in [
            ("height", json!(3543406)),
            ("confirmations", json!(9)),
            ("network", json!("test")),
            ("success", json!(false)),
            ("transaction", json!("c".repeat(64))),
            ("amount", json!("41")),
        ] {
            let mut bad = receipt.clone();
            bad[field] = value;
            assert!(
                settle(&mut db, 0, &"b".repeat(64), bad, |_, _, _, _| panic!(
                    "credited"
                ))
                .is_err()
            );
        }
        assert_eq!(db["marketOrders"][0]["order"]["status"], "pending");
    }
    #[test]
    fn other_services_cannot_fund_market_orders() {
        for path in ["dcx", "lease"] {
            let (mut db, receipt) = fixture("listing");
            let rows =
                json!([{"order":{"receipt":receipt,"required":{"accepts":[{"payTo":"foreign"}]}}}]);
            if path == "dcx" {
                db["dcx"]["orders"] = rows;
            } else {
                db["leaseOrders"] = rows;
            }
            assert!(zebra::unused_receiver(&db, "foreign").is_err());
            assert!(
                settle(&mut db, 0, &"b".repeat(64), receipt, |_, _, _, _| panic!(
                    "credited"
                ))
                .is_err()
            );
        }
    }
}
