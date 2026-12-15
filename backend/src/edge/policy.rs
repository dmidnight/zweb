//! DID and membership verification for independent providers. A service can
//! compare the signed history against its own checkpoint without an account.
use crate::common::*;
use std::collections::{HashMap, HashSet};
pub(crate) use zweb_discovery::services::valid_origin;

const PROFILE: &str = "zweb.wallet.policy/1";
const RIGHTS: [&str; 4] = ["read", "write", "delete", "admin"];

fn exact(v: &V, names: &[&str]) -> Result<()> {
    require(
        v.as_object().is_some_and(|m| {
            m.len() == names.len() && names.iter().all(|name| m.contains_key(*name))
        }),
        "Unexpected wallet authority fields.",
    )
}

pub(crate) fn check_signature(key: &str, value: &V, sig: &str) -> Result<()> {
    check(
        web5_identity::verify_signature(key, canonical(value).as_bytes(), sig),
        403,
        "Invalid wallet signature.",
    )
}

pub(crate) fn check_services(services: &V) -> Result<()> {
    zweb_discovery::services::check_services(services).map_err(|message| err(422, message))
}

// Reject oversized inputs before decoding, then reject current, historical
// and precommitted controller keys even before the successor is revealed.
fn valid_device_key(key: &str, identity: &V) -> bool {
    const LENGTH: usize = size_of::<web5_identity::Public>();
    if key.len() != (8 * LENGTH).div_ceil(6) || has(&identity["keys"], key) {
        return false;
    }
    let Ok(raw) = unb64(key) else {
        return false;
    };
    let Ok(public) = <&web5_identity::Public>::try_from(raw.as_slice()) else {
        return false;
    };
    public.iter().any(|b| *b != 0) && identity["next"] != web5_identity::commitment(public)
}

fn administrator(rights: &V) -> Result<bool> {
    let list = arr(rights);
    require(
        (1..=RIGHTS.len()).contains(&list.len()),
        "Invalid device rights.",
    )?;
    let mut next = 0;
    for right in list {
        let Some(index) = RIGHTS.iter().position(|r| right == *r) else {
            return Err(err(422, "Unknown device right."));
        };
        require(index >= next, "Unordered or repeated device right.")?;
        next = index + 1;
    }
    let admin = next == RIGHTS.len();
    require(
        !admin || list.len() == RIGHTS.len(),
        "Incomplete administrator rights.",
    )?;
    Ok(admin)
}

fn roster<'a>(
    devices: &'a V,
    identity: &V,
    retired: &HashSet<&str>,
) -> Result<HashMap<&'a str, bool>> {
    let list = arr(devices);
    require((1..=16).contains(&list.len()), "Invalid device count.")?;
    let mut current = HashMap::new();
    for device in list {
        exact(device, &["key", "rights"])?;
        let key = text(&device["key"]);
        let admin = administrator(&device["rights"])?;
        require(
            valid_device_key(key, identity)
                && !retired.contains(key)
                && current.insert(key, admin).is_none(),
            "Invalid, retired or repeated device key.",
        )?;
    }
    require(
        current.values().any(|admin| *admin),
        "Wallet requires an administrator.",
    )?;
    Ok(current)
}

/// Compare already verified authorities. A solo head commits to the raw key
/// event. Policy digests also include signatures. Only a forward rotation
/// lets the controller start a new policy epoch.
pub(crate) fn extends(a: &V, prior: &V) -> bool {
    let old = arr(&prior["bundle"]["events"]);
    let new = arr(&a["bundle"]["events"]);
    !old.is_empty()
        && !arr(&prior["events"]).is_empty()
        && prior["bundle"]["did"] == a["bundle"]["did"]
        && new.len() >= old.len()
        && old.iter().zip(new).all(|(a, b)| a["raw"] == b["raw"])
        && (new.len() > old.len() || arr(&a["events"]).starts_with(arr(&prior["events"])))
}

/// Verify from inception, including any supplied high-water mark. The signed
/// current body is returned for destination and rights checks.
pub(crate) fn verify(a: &V, prior: Option<&V>) -> Result<V> {
    exact(a, &["bundle", "events"])?;
    let events = arr(&a["events"]);
    require(
        (1..=64).contains(&events.len()),
        "Invalid policy event count.",
    )?;
    let identity = web5_identity::verify(&a["bundle"])
        .map_err(|_| err(403, "Invalid wallet identity history."))?;
    let controller = arr(&identity["keys"])
        .last()
        .ok_or_else(|| err(403, "Missing controller."))?;
    let mut previous = V::Null;
    let mut members = HashMap::new();
    let mut retired = HashSet::new();
    let mut private = false;
    for (seq, event) in events.iter().enumerate() {
        exact(event, &["body", "signature"])?;
        let body = &event["body"];
        exact(
            body,
            &[
                "profile",
                "did",
                "head",
                "seq",
                "previous",
                "signer",
                "devices",
                "services",
                "visibility",
            ],
        )?;
        require(
            body["profile"] == PROFILE
                && body["did"] == identity["did"]
                && body["head"] == identity["head"]
                && body["seq"].as_u64() == Some(seq as u64)
                && body["previous"] == previous,
            "Invalid wallet policy chain.",
        )?;
        let signer = text(&body["signer"]);
        check(
            if seq == 0 {
                controller == signer
            } else {
                members.get(signer) == Some(&true)
            },
            403,
            "Unauthorized wallet policy signer.",
        )?;
        match text(&body["visibility"]) {
            "private" => private = true,
            "public" if !private => (),
            _ => {
                return Err(err(
                    422,
                    "Invalid policy visibility or prior private history.",
                ));
            }
        }
        check_services(&body["services"])?;
        let next = roster(&body["devices"], &identity, &retired)?;
        check_signature(signer, body, text(&event["signature"]))?;
        retired.extend(
            members
                .keys()
                .copied()
                .filter(|key| !next.contains_key(key)),
        );
        members = next;
        previous = json!(hash(event));
    }
    if let Some(known) = prior {
        verify(known, None)?;
        check(
            extends(a, known),
            409,
            "Stale or conflicting wallet authority.",
        )?;
    }
    Ok(events[events.len() - 1]["body"].clone())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn controller(n: u8) -> V {
        let seed = [n; 32];
        json!({"kty":"AKP","alg":"ML-DSA-65","pub":b64(&web5_identity::public(&seed).unwrap()),"priv":b64(&seed)})
    }

    fn signed(body: &V, signer: &V) -> V {
        let signature = sign_ml_dsa(signer, canonical(body).as_bytes()).unwrap();
        json!({"body":body,"signature":signature})
    }

    pub(crate) fn extend(a: &V, signer: &V, devices: V, services: V) -> V {
        let mut result = a.clone();
        let state = web5_identity::verify(&a["bundle"]).unwrap();
        let prior = arr(&a["events"]);
        let body = json!({
            "profile":PROFILE,"did":state["did"],"head":state["head"],
            "seq":prior.len(),"previous":prior.last().map(hash),"signer":signer["pub"],
            "devices":devices,"services":services,"visibility":"private"
        });
        push(&mut result["events"], signed(&body, signer));
        result
    }

    pub(crate) fn create(devices: V, services: V) -> V {
        let bundle =
            web5_identity::create(&[1; 32], &web5_identity::public(&[2; 32]).unwrap()).unwrap();
        extend(
            &json!({"bundle":bundle,"events":[]}),
            &controller(1),
            devices,
            services,
        )
    }

    fn admins(keys: &[&V]) -> V {
        V::Array(
            keys.iter()
                .map(|key| json!({"key":key["pub"],"rights":RIGHTS}))
                .collect(),
        )
    }

    #[test]
    fn kernel_and_rust_commit_to_the_same_policy_bytes() {
        let a = create(admins(&[&controller(3)]), json!([]));
        let policy = verify(&a, None).unwrap();
        assert_eq!(
            policy["did"],
            "did:zweb:solo:IE238Ix_9DS5zdG3fZdn88jgZGkNACMbD7Ae3n6_WUvy"
        );
        assert_eq!(
            hash(&a["events"][0]),
            "sha256:052b86eb10e3c34b3e37c2cc34e334b930c12cab87494bd6b05e9c116412eaa2"
        );
    }

    #[test]
    fn membership_requires_the_previous_roster_and_prevents_reinstatement() {
        let first = gen_jwk();
        let second = gen_jwk();
        let reader = gen_jwk();
        let mut roster = admins(&[&first]);
        push(&mut roster, json!({"key":reader["pub"],"rights":["read"]}));
        let genesis = create(roster, json!([]));
        let grant = extend(&genesis, &first, admins(&[&first, &second]), json!([]));
        let revoke = extend(&grant, &second, admins(&[&second]), json!([]));
        assert_eq!(verify(&grant, Some(&genesis)).unwrap()["seq"], 1);
        assert!(verify(&grant, Some(&grant)).is_ok());
        assert!(verify(&revoke, Some(&genesis)).is_ok());
        for principal in [&reader, &second, &controller(1)] {
            let invalid = extend(&genesis, principal, admins(&[principal]), json!([]));
            assert!(verify(&invalid, None).is_err());
        }
        let replay = extend(&revoke, &first, admins(&[&first]), json!([]));
        let restore = extend(&revoke, &second, admins(&[&first, &second]), json!([]));
        assert!(verify(&replay, None).is_err());
        assert!(verify(&restore, None).is_err());
        assert!(verify(&grant, Some(&revoke)).is_err());
    }

    #[test]
    fn reject_competing_genesis_or_extensions_until_signed_rotation() {
        let first = gen_jwk();
        let second = gen_jwk();
        let a = create(admins(&[&first]), json!([]));
        let other = create(admins(&[&second]), json!([]));
        let left = extend(&a, &first, admins(&[&second]), json!([]));
        let right = extend(&a, &first, admins(&[&first, &second]), json!([]));
        assert!(verify(&other, Some(&a)).is_err());
        assert!(verify(&right, Some(&left)).is_err());
        assert!(verify(&left, Some(&right)).is_err());
        let mut forged = left.clone();
        forged["bundle"]["events"][0]["sig"] = left["events"][0]["signature"].clone();
        assert!(verify(&forged, Some(&a)).is_err());
        assert!(verify(&left, Some(&forged)).is_err());
        let rotate = |new_next| {
            let successor = web5_identity::public(&[new_next; 32]).unwrap();
            let bundle = web5_identity::rotate(&a["bundle"], &[2; 32], &successor).unwrap();
            extend(
                &json!({"bundle":bundle,"events":[]}),
                &controller(2),
                admins(&[&first]),
                json!([]),
            )
        };
        let recovered = rotate(3);
        assert!(verify(&recovered, Some(&left)).is_ok());
        assert!(verify(&recovered, Some(&right)).is_ok());
        assert!(verify(&left, Some(&recovered)).is_err());
        assert!(verify(&rotate(4), Some(&recovered)).is_err());
        let historical_controller =
            extend(&recovered, &first, admins(&[&controller(1)]), json!([]));
        assert!(verify(&historical_controller, None).is_err());
        let mut stale = recovered;
        stale["events"] = left["events"].clone();
        assert!(verify(&stale, None).is_err());
    }

    #[test]
    fn enforce_policy_limits_and_canonical_keys() {
        let keys: Vec<_> = (3..=19).map(controller).collect();
        let devices = admins(&keys.iter().take(16).collect::<Vec<_>>());
        let services = V::Array(
            (0..8)
                .map(|n| json!({"origin":format!("https://node{n}.example"),"pin":hash(&json!(n))}))
                .collect(),
        );
        let mut a = create(devices.clone(), services.clone());
        assert!(verify(&a, None).is_ok());
        let crowded = admins(&keys.iter().collect::<Vec<_>>());
        assert!(verify(&create(crowded, services.clone()), None).is_err());
        let mut destinations = services;
        push(
            &mut destinations,
            json!({"origin":"https://node8.example","pin":hash(&json!(8))}),
        );
        assert!(verify(&create(devices.clone(), destinations), None).is_err());
        for malformed in [
            b64(&[0; 1952]),
            b64(&[1; 1951]),
            format!("{}=", text(&keys[0]["pub"])),
        ] {
            let mut invalid = devices.clone();
            invalid[0]["key"] = json!(malformed);
            assert!(verify(&create(invalid, json!([])), None).is_err());
        }
        a["events"] = V::Array(vec![a["events"][0].clone(); 65]);
        let error = verify(&a, None).unwrap_err();
        assert_eq!(error.message, "Invalid policy event count.");
    }

    #[test]
    fn reject_malformed_signed_fields_and_consent_downgrade() {
        let key = gen_jwk();
        let a = create(admins(&[&key]), json!([]));
        for update in [
            json!({"profile":"unexpected"}),
            json!({"unexpected":false}),
            json!({"previous":""}),
            json!({"head":"unknown"}),
            json!({"seq":1}),
            json!({"visibility":"automatic"}),
            json!({"services":null}),
            json!({"devices":[]}),
            json!({"devices":admins(&[&key,&key])}),
            json!({"devices":admins(&[&controller(1)])}),
            json!({"devices":admins(&[&controller(2)])}),
            json!({"devices":[{"key":key["pub"],"rights":["read"]}]}),
            json!({"devices":[{"key":key["pub"],"rights":["admin"]}]}),
            json!({"devices":[{"key":key["pub"],"rights":["read","write","read","admin"]}]}),
            json!({"devices":[{"key":key["pub"],"rights":["write","read","delete","admin"]}]}),
        ] {
            let mut invalid = a.clone();
            invalid["events"][0] = signed(&merge(&a["events"][0]["body"], &update), &controller(1));
            assert!(verify(&invalid, None).is_err());
        }
        let mut changed = extend(&a, &key, admins(&[&key]), json!([]));
        changed["events"][1]["body"]["visibility"] = json!("public");
        changed["events"][1] = signed(&changed["events"][1]["body"], &key);
        assert!(verify(&changed, None).is_err());
        let mut altered = a.clone();
        altered["events"][0]["body"]["visibility"] = json!("public");
        assert!(verify(&altered, None).is_err());
        altered["events"][0] = signed(&altered["events"][0]["body"], &controller(1));
        assert!(verify(&altered, None).is_ok());
        altered["events"][0]["extra"] = V::Null;
        assert!(verify(&altered, None).is_err());
    }

    #[test]
    fn enforce_exact_provider_origins_and_independent_pins() {
        for origin in [
            "https://one.example",
            "http://localhost:4180",
            "https://[::1]:8443",
            "https://192.0.2.1",
        ] {
            assert!(valid_origin(origin));
        }
        for origin in [
            "https://one.example/",
            "https://one.example:443",
            "https://one.example:0",
            "https://host/path",
            "https://u:p@host",
            "https://host?q",
            "https://UPPER",
            "https://bad-",
            "https://bad..host",
            "https://evil.zone.",
            "http://localhost.attacker",
            "http://127.0.0.1",
            "file:///tmp/secret",
            "blob:https://one.example/id",
        ] {
            assert!(!valid_origin(origin));
        }
        let a = json!({"origin":"https://a.example","pin":hash(&json!(1))});
        let b = json!({"origin":"https://b.example","pin":hash(&json!(2))});
        assert!(check_services(&json!([a, b])).is_ok());
        let mut swapped = b.clone();
        swapped["pin"] = a["pin"].clone();
        for set in [
            json!([a, swapped]),
            json!([b, swapped]),
            json!([{"origin":"https://a.example","pin":format!("sha256:{}","0".repeat(64))}]),
            json!([{"origin":"https://a.example","pin":format!("sha256:{}","A".repeat(64))}]),
            json!([merge(&a, &json!({"provider":null}))]),
        ] {
            assert!(check_services(&set).is_err());
        }
    }
}
