//! Read-only acceptance. No payment submission, database access or signing.
use super::*;
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    listing: Sample,
    purchase: Sample,
    lease: Sample,
    renewal: Sample,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    required: V,
    receipt: V,
    retry: V,
}

struct Policy {
    origin: String,
    vault: String,
    listing: String,
    purchase: String,
    lease: String,
    depth: i64,
    bytes: i64,
    days: i64,
}

pub fn settlement_check() -> Result<V> {
    let policy = Policy {
        origin: get("ZWEB_CHECK_ORIGIN"),
        vault: get("ZWEB_CHECK_VAULT"),
        listing: get("ZWEB_LISTING_ZATS"),
        purchase: get("ZWEB_CHECK_PURCHASE_ZATS"),
        lease: get("ZWEB_LEASE_ZATS"),
        depth: confirmation_depth()?,
        bytes: get("ZWEB_LEASE_BYTES").parse().unwrap_or(0),
        days: get("ZWEB_LEASE_DAYS").parse().unwrap_or(0),
    };
    let origin = endpoint(&policy.origin)?;
    require(
        origin.scheme() == "https"
            && origin.origin().ascii_serialization() == policy.origin
            && (1..=9_007_199_254_740_991).contains(&policy.bytes)
            && (1..=365).contains(&policy.days)
            && orchard::valid_vault(&policy.vault)
            && zats(&policy.listing)
            && zats(&policy.purchase)
            && zats(&policy.lease),
        "Supply trusted origin, vault fingerprint, lease limits and prices.",
    )?;
    let mut input = Vec::new();
    let invalid = || {
        err(
            422,
            "Expected private listing, purchase, lease and renewal samples on stdin.",
        )
    };
    std::io::stdin()
        .take(131073)
        .read_to_end(&mut input)
        .map_err(|_| invalid())?;
    if input.len() > 131072 {
        return Err(invalid());
    }
    let samples: Evidence = serde_json::from_slice(&input).map_err(|_| invalid())?;
    let node = Node::connect()?;
    let mut summary = anchored(&node, |height| {
        for sample in [
            &samples.listing,
            &samples.purchase,
            &samples.lease,
            &samples.renewal,
        ] {
            let inclusion = num(&sample.receipt["height"]);
            let depth = num(&sample.receipt["confirmations"]);
            verified(
                (IRONWOOD..=height).contains(&inclusion)
                    && (policy.depth..=height - inclusion + 1).contains(&depth),
            )?;
        }
        check_batch(&samples, &policy, |required, tx| {
            verify(&node, required, tx, orchard::verify_note)
        })
    })?;
    // Commit to the exact bytes the reviewer must retain, including whitespace.
    summary["batchSha256"] = json!(hex::encode(sha256(&input)));
    Ok(summary)
}

// A reorganization after the first receipt's final read can invalidate an
// earlier observation even if the later receipts are still canonical.
fn anchored(node: &impl Rpc, inspect: impl FnOnce(i64) -> Result<V>) -> Result<V> {
    let height = tip(node)?;
    let anchor = node.call("getblockhash", json!([height]))?;
    verified(digest(text(&anchor)))?;
    let result = inspect(height)?;
    check(
        tip(node)? >= height && node.call("getblockhash", json!([height]))? == anchor,
        409,
        "Chain changed during settlement inspection. Reconcile without resending.",
    )?;
    Ok(result)
}

fn check_batch(
    e: &Evidence,
    p: &Policy,
    mut verify: impl FnMut(&V, &str) -> Result<V>,
) -> Result<V> {
    let all = [
        ("listing", &e.listing, &p.listing),
        ("purchase", &e.purchase, &p.purchase),
        ("lease", &e.lease, &p.lease),
        ("renewal", &e.renewal, &p.lease),
    ];
    let mut txs = HashSet::new();
    let mut invoices = HashSet::new();
    let mut addresses = HashSet::new();
    for (kind, s, price) in all {
        let q = &s.required;
        let r = &s.receipt;
        let terms = &q["accepts"][0];
        let extra = &terms["extra"];
        let market = &extra["market"];
        let plan = &extra["lease"];
        let lease = matches!(kind, "lease" | "renewal");
        let route = if lease { "lease" } else { "market" };
        let id = text(&r["invoice"]);
        let tx = text(&r["transaction"]);
        let receiver = text(&terms["payTo"]);
        require(
            uuid::Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id)
                && q["x402Version"] == 2
                && arr(&q["accepts"]).len() == 1
                && terms["network"] == "zcash:mainnet"
                && terms["asset"] == "ZEC"
                && terms["scheme"] == "exact-zec"
                && terms["maxTimeoutSeconds"] == 900
                && digest(text(&extra["dcxNonce"]))
                && num(&extra["minHeight"]) >= IRONWOOD
                && num(&r["height"]) >= num(&extra["minHeight"])
                && q["resource"]["url"] == format!("{}/api/{route}/pay/{id}", p.origin)
                && terms["amount"] == price.as_str()
                && num(&extra["confirmations"]) >= p.depth
                && r["success"] == true
                && r["network"] == "zcash:mainnet"
                && r["amount"] == terms["amount"]
                && num(&r["confirmations"]) >= num(&extra["confirmations"])
                && digest(tx)
                && digest(text(&r["blockHash"]))
                && r == &s.retry,
            "Receipt, retry or approved terms mismatch.",
        )?;
        require(
            txs.insert(tx) && invoices.insert(id) && addresses.insert(receiver),
            "Reused transaction, invoice or receiver.",
        )?;
        if lease {
            let days = num(&plan["days"]);
            let start = parse_time(&r["startsAt"]);
            require(
                extra.get("market").is_none()
                    && r.get("market").is_none()
                    && plan["pool"] == "ironwood"
                    && plan["amount"] == terms["amount"]
                    && plan["confirmations"] == extra["confirmations"]
                    && num(&plan["bytes"]) == p.bytes
                    && plan["bytes"] == r["bytes"]
                    && days == p.days
                    && start > 0
                    && r["startsAt"] == iso(start)
                    && r["expiresAt"] == iso(start + days * 86_400_000)
                    && parse_time(&r["expiresAt"]) == start + days * 86_400_000,
                "Lease receipt does not match plan.",
            )?;
        } else {
            require(
                extra.get("lease").is_none()
                    && market["kind"] == kind
                    && uuid::Uuid::parse_str(text(&market["id"]))
                        .is_ok_and(|u| u.to_string() == market["id"])
                    && r["market"] == *market
                    && if kind == "purchase" {
                        market["vault"] == p.vault
                    } else {
                        market.get("vault").is_none()
                    },
                "Marketplace purpose or vault mismatch.",
            )?;
        }
    }
    require(
        e.lease.required["accepts"][0]["extra"]["lease"]
            == e.renewal.required["accepts"][0]["extra"]["lease"]
            && e.lease.receipt["expiresAt"] == e.renewal.receipt["startsAt"]
            && num(&e.renewal.receipt["height"]) > num(&e.lease.receipt["height"]),
        "Expected consecutive lease periods with separate payments.",
    )?;
    // Re-evaluate all four receipts after the first pass. Advancing tip is
    // allowed, but a different inclusion block needs human reconciliation.
    for _ in 0..2 {
        for (kind, s, _) in all {
            let r = &s.receipt;
            let current = verify(&s.required, text(&r["transaction"]))
                .map_err(|error| err(error.status, format!("{kind}: {}", error.message)))?;
            check(
                current["height"] == r["height"]
                    && current["blockHash"] == r["blockHash"]
                    && num(&current["confirmations"]) >= num(&r["confirmations"]),
                409,
                "Inclusion or depth changed. Reconcile without resending.",
            )?;
        }
    }
    Ok(
        json!({"profile":"zweb.settlement-recheck/1","network":"zcash:mainnet",
        "runtime":RUNTIME,"checkedAt":now(),"receipts":4,"passes":2,
        "matchingRetries":4,"consecutiveLeasePeriods":2,"ok":true}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Evidence, Policy) {
        let p = Policy {
            origin: "https://issuer.invalid".into(),
            vault: "44".repeat(32),
            listing: "100".into(),
            purchase: "200".into(),
            lease: "300".into(),
            depth: 10,
            days: 30,
            bytes: 42,
        };
        let sample = |index: i64, kind: &str, price: &str| {
            let invoice = uuid();
            let lease = index >= 3;
            let path = if lease { "lease" } else { "market" };
            let mut receipt = json!({"invoice":invoice,"transaction":format!("{index:064x}"),"blockHash":"a".repeat(64),"height":NU7+index,"network":"zcash:mainnet","amount":price,"confirmations":10,"success":true});
            let mut extra = json!({"confirmations":10,"minHeight":NU7,"dcxNonce":"c".repeat(64)});
            if lease {
                extra["lease"] = json!({"days":30,"bytes":42,"amount":price,"pool":"ironwood","confirmations":10});
                receipt["bytes"] = json!(42);
                receipt["startsAt"] = json!(iso(1_800_000_000_000 + (index - 3) * 30 * 86_400_000));
                receipt["expiresAt"] =
                    json!(iso(1_800_000_000_000 + (index - 2) * 30 * 86_400_000));
            } else {
                extra["market"] = json!({"kind":kind,"id":uuid()});
                if kind == "purchase" {
                    extra["market"]["vault"] = json!(p.vault);
                }
                receipt["market"] = extra["market"].clone();
            }
            let required = json!({"x402Version":2,"resource":{"url":format!("{}/api/{path}/pay/{invoice}",p.origin)},"accepts":[{"amount":price,"network":"zcash:mainnet","asset":"ZEC","scheme":"exact-zec","maxTimeoutSeconds":900,"payTo":format!("u1fixture{index}"),"extra":extra}]});
            Sample {
                required,
                retry: receipt.clone(),
                receipt,
            }
        };
        (
            Evidence {
                listing: sample(1, "listing", &p.listing),
                purchase: sample(2, "purchase", &p.purchase),
                lease: sample(3, "lease", &p.lease),
                renewal: sample(4, "renewal", &p.lease),
            },
            p,
        )
    }

    fn proof(tx: &str) -> V {
        json!({"height":NU7+tx.parse::<i64>().unwrap(),"blockHash":"a".repeat(64),"confirmations":20})
    }

    #[test]
    fn rechecks_are_read_only_and_redacted() {
        let (samples, p) = fixture();
        let mut calls = 0;
        let result = check_batch(&samples, &p, |_, tx| {
            calls += 1;
            Ok(proof(tx))
        })
        .unwrap();
        assert_eq!(calls, 8);
        let s = result.to_string();
        for sensitive in [
            &p.origin[..],
            &p.vault[..],
            text(&samples.lease.receipt["transaction"]),
            text(&samples.purchase.receipt["invoice"]),
            "u1fixture",
        ] {
            assert!(!s.contains(sensitive));
        }
        for field in ["height", "blockHash", "confirmations"] {
            let mut n = 0;
            assert!(check_batch(&samples, &p, |_, tx| {
                n += 1;
                let mut v = proof(tx);
                if n == 8 {
                    v[field] = json!(0);
                }
                Ok(v)
            })
            .is_err());
            assert_eq!(n, 8);
        }
    }
    #[test]
    fn substitution_and_replay_fail_before_rpc() {
        for variant in 0..11 {
            let (mut e, mut p) = fixture();
            match variant {
                0 => p.vault = "ab".repeat(32),
                1 => e.purchase.receipt["transaction"] = e.listing.receipt["transaction"].clone(),
                2 => e.renewal.receipt["startsAt"] = e.lease.receipt["startsAt"].clone(),
                3 => {
                    e.renewal.required["accepts"][0]["payTo"] =
                        e.lease.required["accepts"][0]["payTo"].clone()
                }
                4 => p.origin = "https://alternate.invalid".into(),
                5 => p.depth = 11,
                6 => p.days = 1,
                7 => p.bytes = 43,
                8 => e.purchase.required["accepts"][0]["network"] = json!("zcash:testnet"),
                9 => e.lease.required["accepts"][0]["maxTimeoutSeconds"] = json!(0),
                _ => e.listing.retry["invoice"] = json!(uuid()),
            }
            e.purchase.retry = e.purchase.receipt.clone();
            e.renewal.retry = e.renewal.receipt.clone();
            assert!(check_batch(&e, &p, |_, _| panic!("unsafe batch reached RPC")).is_err());
        }
    }
}

#[cfg(test)]
mod anchor_tests {
    use super::*;
    use std::cell::Cell;

    struct Anchor(Cell<i64>, Cell<bool>);
    impl Rpc for Anchor {
        fn call(&self, method: &str, params: V) -> Result<V> {
            let h = self.0.get();
            let hash = "a".repeat(64);
            Ok(match method {
                "getblockchaininfo" => json!({"chain":"main","blocks":h,"headers":h,
                    "estimatedheight":h,"bestblockhash":hash,
                    "consensus":{"chaintip":branch(h),"nextblock":branch(h+1)}}),
                "getblockheader" => json!({"hash":hash,"height":h,"confirmations":1,
                    "time":time::OffsetDateTime::now_utc().unix_timestamp()}),
                "getblockhash" => {
                    assert_eq!(params[0], NU8);
                    if self.1.get() {
                        json!("b".repeat(64))
                    } else {
                        json!(hash)
                    }
                }
                _ => panic!("unexpected RPC"),
            })
        }
    }
    #[test]
    fn entire_batch_requires_canonical_anchor() {
        for (delta, replaced, pass) in [
            (0, false, true),
            (1, false, true),
            (-1, false, false),
            (1, true, false),
        ] {
            let node = Anchor(Cell::new(NU8), Cell::new(false));
            let observed = anchored(&node, |height| {
                assert_eq!(height, NU8);
                node.0.set(NU8 + delta);
                node.1.set(replaced);
                Ok(json!(true))
            });
            assert_eq!(observed.is_ok(), pass);
        }
    }
}
