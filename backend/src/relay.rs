//! Volatile write-once rendezvous for two wallet clients. The relay cannot
//! authenticate a pairing or grant access. Each slot is independently derived
//! by the clients from a private invitation secret and message direction.
use crate::{auth, common::*};
use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    sync::{LazyLock, Mutex, Once},
    time::{Duration, Instant},
};

const PUT: &str = "/api/edge/relay/put";
const GET: &str = "/api/edge/relay/get";
const TTL_MS: i64 = 330_000; // Five-minute pairing plus bounded clock skew.
const MIB: usize = 1 << 20;
const MAX_CIPHERTEXT: usize = (13 * MIB / 2 * 4).div_ceil(3); // 6.5 MiB unpadded base64url.
const MAX_SLOTS: usize = 1024;
const MAX_PEERS: usize = 2048;

struct Message {
    peer: u64,
    expires: i64,
    deadline: Instant,
    ciphertext: String,
}

struct Limit {
    reset: Instant,
    requests: usize,
    writes: usize,
    sent: usize,
}

#[derive(Default)]
struct Relay {
    messages: HashMap<String, Message>,
    limits: HashMap<u64, Limit>,
}

enum Action<'a> {
    Put { ciphertext: &'a str, expires: i64 },
    Get,
}

fn parse<'a>(path: &str, input: &'a V) -> Result<Action<'a>> {
    let slot = text(&input["slot"]);
    require(
        slot.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }),
        "Invalid device relay slot.",
    )?;
    let len = input.as_object().map_or(0, |o| o.len());
    match path {
        GET if len == 1 => Ok(Action::Get),
        PUT if len == 3 => {
            let ciphertext = text(&input["ciphertext"]);
            // Reject oversize input before a base64 allocation. The URL-safe
            // no-pad decoder checks unused bits in the final quantum as well.
            check(
                ciphertext.len() <= MAX_CIPHERTEXT,
                413,
                "Relay message too large.",
            )?;
            require(unb64(ciphertext)?.len() >= 28, "Expected a sealed message.")?;
            Ok(Action::Put {
                ciphertext,
                expires: num(&input["expires"]),
            })
        }
        _ => Err(err(422, "Invalid device relay operation.")),
    }
}

impl Relay {
    fn expire(&mut self, now: i64, instant: Instant) {
        self.messages
            .retain(|_, m| m.expires > now && m.deadline > instant);
        self.limits.retain(|_, l| l.reset > instant);
    }

    fn exchange(
        &mut self,
        peer: u64,
        key: String,
        action: Action<'_>,
        now: i64,
        instant: Instant,
    ) -> Result<V> {
        self.expire(now, instant);
        check(
            self.limits.contains_key(&peer) || self.limits.len() < MAX_PEERS,
            503,
            "Relay busy.",
        )?;
        let limit = self.limits.entry(peer).or_insert_with(|| Limit {
            reset: instant + Duration::from_secs(60),
            requests: 0,
            writes: 0,
            sent: 0,
        });
        check(limit.requests < 600, 429, "Relay rate exceeded.")?;
        limit.requests += 1;
        match action {
            Action::Get => {
                // Reads do not consume a slot. A lost HTTP response must
                // leave the original authenticated message retrievable.
                let mut result = json!({"ciphertext":null});
                if let Some(m) = self.messages.get(&key) {
                    check(
                        limit.sent + m.ciphertext.len() <= 64 * MIB,
                        429,
                        "Relay read limit exceeded.",
                    )?;
                    limit.sent += m.ciphertext.len();
                    result["ciphertext"] = V::String(m.ciphertext.clone());
                }
                Ok(result)
            }
            Action::Put {
                ciphertext,
                expires,
            } => {
                check(limit.writes < 32, 429, "Relay write limit exceeded.")?;
                limit.writes += 1;
                require(
                    expires > now && expires <= now + TTL_MS,
                    "Invalid relay expiry.",
                )?;
                if let Some(m) = self.messages.get(&key) {
                    // A repeated write cannot extend the lifetime.
                    check(
                        m.expires == expires && m.ciphertext == ciphertext,
                        409,
                        "Relay slot already used.",
                    )?;
                } else {
                    let mut count = 0;
                    let mut bytes = ciphertext.len();
                    let mut total = bytes;
                    for m in self.messages.values() {
                        total += m.ciphertext.len();
                        if m.peer == peer {
                            count += 1;
                            bytes += m.ciphertext.len();
                        }
                    }
                    check(
                        count < 48 && bytes <= 24 * MIB,
                        429,
                        "Relay allowance exhausted.",
                    )?;
                    check(
                        self.messages.len() < MAX_SLOTS && total <= 64 * MIB,
                        503,
                        "Relay busy.",
                    )?;
                    self.messages.insert(
                        key,
                        Message {
                            peer,
                            expires,
                            deadline: instant + Duration::from_millis((expires - now) as u64),
                            ciphertext: ciphertext.to_owned(),
                        },
                    );
                }
                Ok(json!({"ok":true}))
            }
        }
    }
}

static RELAY: LazyLock<Mutex<Relay>> = LazyLock::new(|| Mutex::new(Relay::default()));
static SWEEPER: Once = Once::new();
static SALT: LazyLock<RandomState> = LazyLock::new(RandomState::new);

pub(crate) fn handle(r: &Request) -> Result<V> {
    check(
        !r.headers.contains_key("cookie") && !r.headers.contains_key("authorization"),
        403,
        "Omit credentials.",
    )?;
    let action = parse(&r.path, &r.input)?;
    // Keep only process-keyed rate-limit buckets. No raw IP, account, DID,
    // invitation, plaintext or storage credentials go in the durable store.
    let peer = SALT.hash_one(auth::client_ip(r)?);
    let key = hash(&json!(["zweb.relay.slot/1", r.origin, r.input["slot"]]));
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        SWEEPER.call_once(|| {
            runtime.spawn(async {
                loop {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    // Foreground operations always check expiry, even if the
                    // best-effort idle sweep happens to miss a busy lock.
                    if let Ok(mut relay) = RELAY.try_lock() {
                        relay.expire(millis(), Instant::now());
                    }
                }
            });
        });
    }
    RELAY
        .lock()
        .map_err(|_| err(503, "Relay unavailable."))?
        .exchange(peer, key, action, millis(), Instant::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_wallet_origins_share_a_relay_without_sessions_or_durable_state() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("db");
        let store = Store::open(&data_dir, "", "")?;
        let original = store.read()?;
        let slot = hash(&json!(["invitation", dir.path()]));
        let ciphertext = b64(&[42; 128]);
        let mut request = Request {
            path: PUT.into(),
            input: json!({"slot":slot,"ciphertext":ciphertext,"expires":millis()+60_000}),
            user: V::Null,
            origin: "https://relay.example".into(),
            data_dir,
            store,
            headers: Default::default(),
            ip: "192.0.2.1".into(),
            approval_id: String::new(),
            digest: String::new(),
            status: 200,
            response_headers: Default::default(),
        };
        request
            .headers
            .insert("origin", "https://mac.example".parse().unwrap());
        for key in ["cookie", "authorization"] {
            request.headers.insert(key, "ambient".parse().unwrap());
            assert_eq!(handle(&request).unwrap_err().status, 403);
            request.headers.remove(key);
        }
        assert_eq!(handle(&request)?, json!({"ok":true}));
        request.path = GET.into();
        request.input = json!({"slot":slot});
        request.ip = "192.0.2.2".into();
        request
            .headers
            .insert("origin", "https://phone.example".parse().unwrap());
        assert_eq!(handle(&request)?, json!({"ciphertext":ciphertext}));
        request.origin = "https://other.example".into();
        assert_eq!(handle(&request)?, json!({"ciphertext":null}));
        assert_eq!(request.store.read()?, original);
        Ok(())
    }

    #[test]
    fn strict_slot_and_sealed_payload_format() {
        let slot = hash(&json!("private invitation"));
        let valid = json!({"slot":slot,"expires":1,"ciphertext":b64(&[255;28])});
        assert!(parse(PUT, &valid).is_ok());
        assert!(parse(GET, &json!({"slot":slot})).is_ok());
        assert!(parse(GET, &valid).is_err());
        assert!(parse(GET, &json!({"slot":slot.to_uppercase()})).is_err());
        assert!(parse(PUT, &merge(&valid, &json!({"arbitrary":"field"}))).is_err());
        for ciphertext in [
            b64(&[1; 27]),
            "A".repeat(37) + "x",
            "=".repeat(40),
            "!!!".repeat(18),
        ] {
            assert!(parse(PUT, &merge(&valid, &json!({"ciphertext":ciphertext}))).is_err());
        }
        let large = json!({"slot":slot,"ciphertext":"A".repeat(MAX_CIPHERTEXT+1),"expires":1});
        assert_eq!(parse(PUT, &large).err().unwrap().status, 413);
    }

    #[test]
    fn lost_replies_preserve_exact_packet_and_cannot_extend_lifetime() -> Result<()> {
        let mut r = Relay::default();
        let at = Instant::now();
        let text = b64(&[9; 41]);
        let put = |expires| Action::Put {
            ciphertext: &text,
            expires,
        };
        let key = String::from("slot");
        for expires in [0, TTL_MS + 1, i64::MAX] {
            assert!(r.exchange(1, key.clone(), put(expires), 0, at).is_err());
        }
        for _ in 0..2 {
            assert_eq!(r.exchange(1, key.clone(), put(50), 0, at)?["ok"], true);
            assert_eq!(
                r.exchange(2, key.clone(), Action::Get, 1, at)?["ciphertext"],
                text
            );
        }
        assert_eq!(
            r.exchange(1, key.clone(), put(51), 1, at)
                .unwrap_err()
                .status,
            409
        );
        let other = Action::Put {
            expires: 50,
            ciphertext: "changed",
        };
        assert_eq!(
            r.exchange(3, key.clone(), other, 1, at).unwrap_err().status,
            409
        );
        assert_eq!(
            r.exchange(4, key.clone(), Action::Get, 49, at)?["ciphertext"],
            text
        );
        assert!(r.exchange(4, key.clone(), Action::Get, 50, at)?["ciphertext"].is_null());
        r.exchange(1, key.clone(), put(70), 50, at)?;
        let later = at + Duration::from_millis(20);
        assert!(r.exchange(1, key, Action::Get, 45, later)?["ciphertext"].is_null());
        assert!(r.messages.is_empty());
        Ok(())
    }

    #[test]
    fn per_peer_and_global_limits_do_not_evict_earlier_messages() -> Result<()> {
        let mut r = Relay::default();
        let at = Instant::now();
        let put = || Action::Put {
            expires: TTL_MS,
            ciphertext: "existing",
        };
        for i in 0..32 {
            r.exchange(1, i.to_string(), put(), 1, at)?;
        }
        assert_eq!(
            r.exchange(1, "more".into(), put(), 1, at)
                .unwrap_err()
                .status,
            429
        );
        for i in 32..MAX_SLOTS {
            r.exchange(i as u64, i.to_string(), put(), 1, at)?;
        }
        assert_eq!(
            r.exchange(2, "full".into(), put(), 1, at)
                .unwrap_err()
                .status,
            503
        );
        assert_eq!(
            r.exchange(2, "1".into(), Action::Get, 1, at)?["ciphertext"],
            "existing"
        );
        let later = at + Duration::from_secs(60);
        r.exchange(1, "0".into(), put(), 60_001, later)?;
        assert_eq!(r.limits.len(), 1);
        Ok(())
    }
}
