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
}

pub fn settlement_check() -> Result<V> {
    let policy = Policy {
        origin: get("ZWEB_CHECK_ORIGIN"),
        vault: get("ZWEB_CHECK_VAULT"),
        listing: get("ZWEB_LISTING_ZATS"),
        purchase: get("ZWEB_CHECK_PURCHASE_ZATS"),
        lease: get("ZWEB_LEASE_ZATS"),
        depth: confirmation_depth()?,
    };
    let origin = endpoint(&policy.origin)?;
    require(
        origin.origin().ascii_serialization() == policy.origin
            && orchard::valid_vault(&policy.vault)
            && zats(&policy.listing)
            && zats(&policy.purchase)
            && zats(&policy.lease),
        "Supply trusted origin, vault fingerprint and prices.",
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
    check_batch(&samples, &policy, verify_settlement)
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
                    && num(&plan["bytes"]) > 0
                    && plan["bytes"] == r["bytes"]
                    && (1..=365).contains(&days)
                    && start > 0
                    && parse_time(&r["expiresAt"]) == start + days * 86_400_000,
                "Lease receipt does not match plan.",
            )?;
        } else {
            require(
                extra.get("lease").is_none()
                    && market["kind"] == kind
                    && !text(&market["id"]).is_empty()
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
            let required = json!({"x402Version":2,"resource":{"url":format!("{}/api/{path}/pay/{invoice}",p.origin)},"accepts":[{"amount":price,"network":"zcash:mainnet","asset":"ZEC","scheme":"exact-zec","payTo":format!("u1fixture{index}"),"extra":extra}]});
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
        for variant in 0..7 {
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
                _ => e.listing.retry["invoice"] = json!(uuid()),
            }
            e.purchase.retry = e.purchase.receipt.clone();
            e.renewal.retry = e.renewal.receipt.clone();
            assert!(check_batch(&e, &p, |_, _| panic!("unsafe batch reached RPC")).is_err());
        }
    }
}
