//! Candidate public history exchange. Both lookup keys carry the SAME hybrid
//! packet. The old address grants no permission to use an old payload format.
//!
//! A transport must limit connection time and apply an absolute read deadline.
//! Each callback returns one finite response stream, ending at EOF. A DHT can
//! locate those providers but is not a source of authority. Neither an operator
//! count nor global freshness can be inferred from two transport responses.
//! Public advertisements are replayable until expiry. A caller must preserve
//! checkpoint and quarantine state independently of any restorable client cache.
//! Pilot KERI nodes cannot read these frames. Use a distinct exchange stream.

use crate::identity::{self, Checkpoint, Event, Resolved};
use crate::{canonical, Intent, Proof, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256, Sha512_256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

const MAGIC: &[u8; 8] = b"ZWEBHD\x02\0";
const MAX_EVENTS: usize = identity::MAX_EVENTS;
const MAX_FRAME: usize = 512 * 1024;
const MAX_HISTORY: usize = identity::MAX_HISTORY_BYTES;
/// Preamble and count, bounded framed history, then one locator frame.
pub const MAX_PACKET: usize = 10 + MAX_HISTORY + 4 + MAX_FRAME;
pub type LookupKey = [u8; 32];

fn keys(did: &str, network: &str) -> [LookupKey; 2] {
    [
        // Existing Kademlia provider key. The DID itself uses a new namespace.
        Sha256::new()
            .chain_update(b"zweb.discovery.v1\0")
            .chain_update(did)
            .finalize()
            .into(),
        Sha512_256::new()
            .chain_update(b"zweb.discovery.v2\0")
            .chain_update((network.len() as u32).to_be_bytes())
            .chain_update(network)
            .chain_update(did)
            .finalize()
            .into(),
    ]
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advertisement {
    pub issued: u64,
    pub expires: u64,
    pub proofs: Vec<Proof>,
}

/// A cacheable, read-only invitation to fetch this exact public head. The
/// challenge commits to the announced window, not to a live verifier nonce.
/// Never re-use it for enrollment or other proof of interactive possession.
pub fn locator(state: &Resolved, issued: u64, expires: u64) -> Result<Intent> {
    let head = &state.checkpoint;
    if state.policy.is_none() {
        return Err("retired identity");
    }
    let body = json!({
        "profile":"zweb.discovery.locator/2",
        "did": head.did,
        "head": head.head,
        "keys": keys(&head.did, &state.network).map(hex::encode)
    });
    let operation = Sha256::new()
        .chain_update(b"zweb.discovery.announce\0")
        .chain_update(canonical(&body)?)
        .finalize();
    let challenge = Sha256::new()
        .chain_update(b"zweb.discovery.window\0")
        .chain_update(operation)
        .chain_update(issued.to_be_bytes())
        .chain_update(expires.to_be_bytes())
        .finalize();
    let intent = Intent {
        profile: "zweb.intent/1".into(),
        network: state.network.clone(),
        audience: "zweb.discovery".into(),
        purpose: "discovery.announce".into(),
        epoch: head.epoch,
        challenge: hex::encode(challenge),
        operation: hex::encode(operation),
        issued,
        expires,
        body,
    };
    intent.validate(issued)?;
    Ok(intent)
}

fn advertised(state: &Resolved, ad: Option<&Advertisement>, now: u64) -> Result<()> {
    match (&state.policy, ad) {
        (Some(policy), Some(ad)) => {
            let intent = locator(state, ad.issued, ad.expires)?;
            policy.current.verify(&intent, &ad.proofs, now)
        }
        (None, None) => Ok(()), // Witnessed retirement is itself permanent.
        _ => Err("missing or unexpected advertisement"),
    }
}

/// Serve this packet at both keys. Availability of a single valid replica is
/// sufficient. Never reveal a private history merely because its DID is known.
pub struct Publication {
    keys: [LookupKey; 2],
    packet: Vec<u8>,
    window: Option<(u64, u64)>,
}

impl Publication {
    pub fn keys(&self) -> [LookupKey; 2] {
        self.keys
    }
    pub fn packet(&self) -> &[u8] {
        &self.packet
    }
    /// Permanent retirement has no signing authority and no refresh window.
    pub fn active(&self, now: u64) -> bool {
        self.window
            .is_none_or(|(issued, expires)| issued <= now && now < expires)
    }
}

fn frame(packet: &mut Vec<u8>, value: &impl Serialize) -> Result<()> {
    let bytes = canonical(value)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err("discovery frame limit");
    }
    packet.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    packet.extend_from_slice(&bytes);
    Ok(())
}

/// Wire grammar is magic, big-endian u16 event count, that many event frames,
/// then one advertisement frame (null for retirement). Each frame is a u32
/// big-endian byte length and exact canonical JSON. There is no trailing data.
pub fn publish(
    did: &str,
    network: &str,
    history: &[Event],
    ad: Option<Advertisement>,
    now: u64,
) -> Result<Publication> {
    if history.is_empty() || history.len() > MAX_EVENTS {
        return Err("discovery history count");
    }
    let state = identity::verify(history, did, network, None, now)?;
    advertised(&state, ad.as_ref(), now)?;
    let mut packet = Vec::from(MAGIC.as_slice());
    packet.extend_from_slice(&(history.len() as u16).to_be_bytes());
    let start = packet.len();
    for event in history {
        frame(&mut packet, event)?;
        if packet.len() - start > MAX_HISTORY {
            return Err("discovery history size");
        }
    }
    frame(&mut packet, &ad)?;
    Ok(Publication {
        keys: keys(did, network),
        packet,
        window: ad.map(|grant| (grant.issued, grant.expires)),
    })
}

fn fixed<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    r.read_exact(&mut bytes)
        .map_err(|_| "truncated discovery packet")?;
    Ok(bytes)
}

fn decode<T: DeserializeOwned + Serialize>(r: &mut impl Read, remaining: &mut usize) -> Result<T> {
    let len = u32::from_be_bytes(fixed(r)?) as usize;
    if len == 0 || len > MAX_FRAME || len + 4 > *remaining {
        return Err("discovery frame limit");
    }
    *remaining -= len + 4;
    let mut bytes = vec![0; len];
    r.read_exact(&mut bytes)
        .map_err(|_| "truncated discovery frame")?;
    crate::decode(&bytes)
}

struct Candidate {
    state: Resolved,
    history: Vec<Event>,
    live: bool,
}

impl Candidate {
    fn read(mut stream: impl Read, did: &str, network: &str, now: u64) -> Result<Self> {
        if &fixed::<8>(&mut stream)? != MAGIC {
            return Err("unsupported discovery stream");
        }
        let n = u16::from_be_bytes(fixed(&mut stream)?) as usize;
        if n == 0 || n > MAX_EVENTS {
            return Err("discovery history count");
        }
        let mut history = Vec::with_capacity(n);
        let mut budget = MAX_HISTORY;
        for _ in 0..n {
            history.push(decode(&mut stream, &mut budget)?);
        }
        let state = identity::verify(&history, did, network, None, now)?;
        // A missing, expired or invalid locator cannot erase a verified
        // successor and thereby re-enable an earlier controller.
        let mut budget = MAX_FRAME + 4;
        let live = decode::<Option<Advertisement>>(&mut stream, &mut budget).is_ok_and(|ad| {
            matches!(stream.read(&mut [0u8; 1]), Ok(0))
                && advertised(&state, ad.as_ref(), now).is_ok()
        });
        Ok(Self {
            history,
            state,
            live,
        })
    }
}

pub struct Resolver {
    did: String,
    network: String,
    pin: Option<Checkpoint>,
    quarantined: bool,
    journal: Option<File>,
}

// Keep this file in a separately protected directory, outside a restorable
// snapshot. A local file cannot defend against deletion or coherent rollback
// by a compromised host. Its exclusive lock covers the entire resolver lifetime.
fn journal(directory: &Path, did: &str, network: &str, create: bool) -> Result<File> {
    let name = crate::digest(&("zweb.discovery.pins/1", did, network))?;
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create_new(create)
        .open(directory.join(name))
        .map_err(|_| "discovery pin journal unavailable")?;
    file.try_lock()
        .map_err(|_| "discovery pin journal locked")?;
    Ok(file)
}

impl Resolver {
    /// Supply a trusted checkpoint for warm reads and restore. None means a
    /// genuinely cold lookup with only the self-certifying identifier.
    pub fn new(did: &str, network: &str, pin: Option<Checkpoint>) -> Result<Self> {
        fn hash(s: &str) -> bool {
            s.len() == 96
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        if !did.strip_prefix("did:zwebpq:").is_some_and(hash)
            || network.is_empty()
            || network.len() > 256
            || !network.bytes().all(|b| b.is_ascii_graphic())
            || pin.as_ref().is_some_and(|p| {
                p.did != did || p.epoch == 0 || p.epoch > MAX_EVENTS as u64 || !hash(&p.head)
            })
        {
            return Err("invalid discovery request or pin");
        }
        Ok(Self {
            did: did.into(),
            network: network.into(),
            pin,
            quarantined: false,
            journal: None,
        })
    }

    /// Explicit initial enrollment only. Never recreate a missing journal on
    /// restart or restore. A trusted external checkpoint can seed this store.
    pub fn create(
        directory: &Path,
        did: &str,
        network: &str,
        pin: Option<Checkpoint>,
    ) -> Result<Self> {
        let mut resolver = Self::new(did, network, pin)?;
        resolver.journal = Some(journal(directory, did, network, true)?);
        resolver.record()?;
        File::open(directory)
            .and_then(|d| d.sync_all())
            .map_err(|_| "discovery journal directory unavailable")?;
        Ok(resolver)
    }

    /// Read a previously enrolled journal. Conflicting writers,
    /// a torn final record or a missing file all fail closed.
    pub fn resume(directory: &Path, did: &str, network: &str) -> Result<Self> {
        let mut resolver = Self::new(did, network, None)?;
        let mut file = journal(directory, did, network, false)?;
        // Enrollment, at most one entry per epoch, and a final quarantine.
        const MAX_LOG: usize = (MAX_EVENTS + 2) * 2048;
        let mut bytes = Vec::new();
        (&mut file)
            .take((MAX_LOG + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read discovery journal")?;
        if bytes.len() > MAX_LOG || !bytes.ends_with(b"\n") {
            return Err("torn discovery journal");
        }
        for (i, entry) in bytes[..bytes.len() - 1].split(|c| *c == b'\n').enumerate() {
            let (id, net, pin, frozen): (String, String, Option<Checkpoint>, bool) =
                crate::decode(entry)?;
            let epoch = |p: &Option<Checkpoint>| p.as_ref().map_or(0, |p| p.epoch);
            if did != id
                || network != net
                || resolver.quarantined
                || (frozen && (i == 0 || pin != resolver.pin))
                || (!frozen && i > 0 && epoch(&pin) <= epoch(&resolver.pin))
            {
                return Err("inconsistent discovery journal");
            }
            resolver = Self::new(did, network, pin)?;
            resolver.quarantined = frozen;
        }
        resolver.journal = Some(file);
        Ok(resolver)
    }

    fn record(&mut self) -> Result<()> {
        if let Some(file) = &mut self.journal {
            let mut line = canonical(&(&self.did, &self.network, &self.pin, self.quarantined))?;
            line.push(b'\n');
            if file.write_all(&line).and_then(|_| file.sync_all()).is_err() {
                self.quarantined = true;
                return Err("cannot persist discovery pin");
            }
        }
        Ok(())
    }

    fn freeze(&mut self) -> Result<(Resolved, usize)> {
        self.quarantined = true;
        self.record()?;
        Err("discovery fork")
    }

    pub fn checkpoint(&self) -> Option<&Checkpoint> {
        self.pin.as_ref()
    }
    pub fn quarantined(&self) -> bool {
        self.quarantined
    }

    pub fn keys(&self) -> [LookupKey; 2] {
        keys(&self.did, &self.network)
    }

    /// Evaluate a batch returned by both network lookups. Never promote a
    /// partial winner before checking every authenticated competing history.
    pub fn resolve_packets(&mut self, now: u64, packets: &[Vec<u8>]) -> Result<Resolved> {
        self.select_packet(now, packets).map(|(state, _)| state)
    }

    /// Return the index of the authoritative packet so gateways can forward
    /// the original bytes for independent replay against the reader's pin.
    pub fn select_packet(&mut self, now: u64, packets: &[Vec<u8>]) -> Result<(Resolved, usize)> {
        if self.quarantined {
            return Err("discovery fork");
        }
        if packets.len() > 4 || packets.iter().any(|p| p.len() > MAX_PACKET) {
            return Err("discovery response budget");
        }
        let did = self.did.clone();
        let network = self.network.clone();
        self.select(
            packets
                .iter()
                .enumerate()
                .filter(|(index, packet)| !packets[..*index].contains(packet))
                .filter_map(|(i, p)| {
                    Candidate::read(p.as_slice(), &did, &network, now)
                        .ok()
                        .map(|c| (i, c))
                }),
        )
    }

    /// Query both routes, compare only authenticated history and select a
    /// compatible extension. Checkpoint can advance even on error. Callers
    /// using `new` must persist it and any quarantine decision themselves.
    pub fn resolve<A: Read, B: Read>(
        &mut self,
        now: u64,
        first: impl FnOnce(LookupKey) -> Result<A>,
        second: impl FnOnce(LookupKey) -> Result<B>,
    ) -> Result<Resolved> {
        if self.quarantined {
            return Err("discovery fork");
        }
        let [a, b] = keys(&self.did, &self.network);
        let older = first(a).and_then(|r| Candidate::read(r, &self.did, &self.network, now));
        let newer = second(b).and_then(|r| Candidate::read(r, &self.did, &self.network, now));
        self.select(older.into_iter().chain(newer).enumerate())
            .map(|(state, _)| state)
    }

    fn select(
        &mut self,
        mut candidates: impl Iterator<Item = (usize, Candidate)>,
    ) -> Result<(Resolved, usize)> {
        let (mut index, mut best) = candidates.next().ok_or("no verified discovery history")?;
        for (i, candidate) in candidates {
            if best
                .history
                .iter()
                .zip(&candidate.history)
                .any(|(l, r)| l.intent != r.intent)
            {
                return self.freeze();
            }
            if candidate.history.len() > best.history.len()
                || (candidate.history.len() == best.history.len() && candidate.live)
            {
                best = candidate;
                index = i;
            }
        }
        if let Some(pin) = &self.pin {
            if best.state.checkpoint.epoch < pin.epoch {
                return Err("stale discovery history");
            }
            // Full history was verified during decoding. Match the independent
            // checkpoint at the exact 1-based epoch within that signed history.
            if identity::head(&best.history[pin.epoch as usize - 1].intent)? != pin.head {
                return self.freeze();
            }
        }
        if self.pin.as_ref() != Some(&best.state.checkpoint) {
            self.pin = Some(best.state.checkpoint.clone());
            self.record()?;
        }
        if best.state.policy.is_none() {
            return Err("retired identity");
        }
        if !best.live {
            return Err("no current advertisement");
        }
        Ok((best.state, index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sign, Authority};
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
        thread,
        time::Duration,
    };

    fn ad(state: &Resolved, authority: &Authority, expires: u64) -> Advertisement {
        let intent = locator(state, 120, expires).unwrap();
        Advertisement {
            issued: 120,
            expires,
            proofs: vec![sign(authority, &intent).unwrap()],
        }
    }

    fn announce(history: &[Event], key: &Authority, expires: u64) -> Publication {
        let did = identity::did(&history[0].intent).unwrap();
        let resolved = identity::verify(history, &did, "test", None, 125).unwrap();
        publish(
            &did,
            "test",
            history,
            Some(ad(&resolved, key, expires)),
            125,
        )
        .unwrap()
    }

    fn unavailable(_: LookupKey) -> Result<&'static [u8]> {
        Err("provider offline")
    }

    fn packet_source<'a>(packet: &'a [u8]) -> impl FnOnce(LookupKey) -> Result<&'a [u8]> {
        move |_| Ok(packet)
    }

    // Two disconnected replicas, one stream per lookup, no controller or
    // pre-installed state at the client. This exercises real sockets, not
    // operator independence or public Kademlia reachability.
    fn replica(
        key: LookupKey,
        packet: Vec<u8>,
    ) -> (
        impl FnOnce(LookupKey) -> Result<TcpStream>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(5);
        let task = thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            client.set_read_timeout(Some(timeout)).unwrap();
            client.set_write_timeout(Some(timeout)).unwrap();
            assert_eq!(fixed::<32>(&mut client).unwrap(), key);
            client.write_all(&packet).unwrap();
        });
        (
            move |request: LookupKey| {
                let mut stream = TcpStream::connect_timeout(&address, timeout).unwrap();
                stream.set_read_timeout(Some(timeout)).unwrap();
                stream.set_write_timeout(Some(timeout)).unwrap();
                stream.write_all(&request).unwrap();
                Ok(stream)
            },
            task,
        )
    }

    #[test]
    fn cold_retrieval_reconciles_independent_routes_and_pins_recovery() {
        let (history, state, old, new) = identity::recovered_fixture();
        let did = &state.checkpoint.did;
        let stale = announce(&history[..1], &old, 190);
        let fresh = announce(&history, &new, 190);
        assert_eq!(stale.keys(), fresh.keys());
        let [a, b] = fresh.keys();
        assert_ne!(a, b);
        let (left, t1) = replica(a, stale.packet().to_vec());
        let (right, t2) = replica(b, fresh.packet().to_vec());
        drop((old, new, history));
        let mut client = Resolver::new(did, "test", None).unwrap();
        assert_eq!(client.resolve(125, left, right).unwrap(), state);
        t1.join().unwrap();
        t2.join().unwrap();
        let pin = client.checkpoint().cloned().unwrap();
        let mut restored = Resolver::new(did, "test", Some(pin.clone())).unwrap();
        assert!(restored
            .resolve(125, unavailable, packet_source(stale.packet()))
            .is_err());
        assert!(!restored.quarantined());
        assert_eq!(restored.checkpoint(), Some(&pin));
        assert_eq!(
            restored
                .resolve(125, packet_source(fresh.packet()), unavailable)
                .unwrap(),
            state
        );
        assert_eq!(
            restored
                .resolve(
                    125,
                    packet_source(fresh.packet()),
                    packet_source(fresh.packet())
                )
                .unwrap(),
            state
        );
    }

    #[test]
    fn expired_or_invalid_locator_cannot_reactivate_previous_owner() {
        let (history, state, old, new) = identity::recovered_fixture();
        let did = &state.checkpoint.did;
        let stale = announce(&history[..1], &old, 190);
        let fresh = announce(&history, &new, 140);
        let mut client = Resolver::new(did, "test", None).unwrap();
        assert!(client
            .resolve(
                150,
                packet_source(stale.packet()),
                packet_source(fresh.packet())
            )
            .is_err());
        assert_eq!(client.checkpoint(), Some(&state.checkpoint));
        assert!(client
            .resolve(150, packet_source(stale.packet()), unavailable)
            .is_err());
        assert!(publish(did, "test", &history, Some(ad(&state, &old, 190)), 125).is_err());
        let mut other = Resolver::new(did, "other", None).unwrap();
        assert!(other
            .resolve(125, packet_source(fresh.packet()), unavailable)
            .is_err());
        assert!(other.checkpoint().is_none());
        let valid = ad(&state, &new, 190);
        let mut broken = vec![valid.clone(); 4];
        broken[0].proofs[0].signature.truncate(128);
        broken[1].proofs[0].signature.drain(..128);
        broken[2].proofs[0]
            .key
            .replace_range(..64, &crate::public(&old)[..64]);
        broken[3].expires += 1;
        for invalid in broken {
            assert!(publish(did, "test", &history, Some(invalid), 125).is_err());
        }
        let mut unsigned = fresh.packet().to_vec();
        unsigned.pop();
        let mut client = Resolver::new(did, "test", None).unwrap();
        assert!(client
            .resolve(125, packet_source(&unsigned), packet_source(stale.packet()))
            .is_err());
        assert_eq!(client.checkpoint(), Some(&state.checkpoint));
    }

    #[test]
    fn valid_forks_quarantine_even_if_one_locator_is_expired() {
        let (left, right, k1, k2) = identity::fork_fixture();
        let did = identity::did(&left[0].intent).unwrap();
        let a = announce(&left, &k1, 140);
        let b = announce(&right, &k2, 190);
        let mut client = Resolver::new(&did, "test", None).unwrap();
        assert!(client
            .resolve(150, packet_source(a.packet()), packet_source(b.packet()))
            .is_err());
        assert!(client.quarantined());
        assert!(client
            .resolve(150, unavailable, packet_source(b.packet()))
            .is_err());
        let pin = identity::verify(&left, &did, "test", None, 125)
            .unwrap()
            .checkpoint;
        let mut client = Resolver::new(&did, "test", Some(pin.clone())).unwrap();
        assert!(client
            .resolve(150, unavailable, packet_source(b.packet()))
            .is_err());
        assert!(client.quarantined());
        assert_eq!(client.checkpoint(), Some(&pin));
    }

    #[test]
    fn gateway_selects_the_exact_live_packet_and_checks_all_competitors() {
        let (left, right, k1, k2) = identity::fork_fixture();
        let did = identity::did(&left[0].intent).unwrap();
        let old = announce(&left, &k1, 140);
        let fresh = announce(&left, &k1, 190);
        let fork = announce(&right, &k2, 190);
        let mut r = Resolver::new(&did, "test", None).unwrap();
        let mut packets = vec![
            vec![0xff],
            old.packet().to_vec(),
            fresh.packet().to_vec(),
            fresh.packet().to_vec(),
        ];
        let (state, selected) = r.select_packet(150, &packets).unwrap();
        assert_eq!(selected, 2);
        assert_eq!(
            state.checkpoint.head,
            identity::head(&left.last().unwrap().intent).unwrap()
        );
        packets[3] = fork.packet().to_vec();
        assert!(r.select_packet(150, &packets).is_err());
        assert!(r.quarantined());
    }

    #[test]
    fn durable_pins_and_forks_survive_restart_and_torn_writes_fail_closed() {
        let (left, right, k1, k2) = identity::fork_fixture();
        let did = identity::did(&left[0].intent).unwrap();
        let a = announce(&left, &k1, 190);
        let b = announce(&right, &k2, 190);
        let dir = tempfile::tempdir().unwrap();
        let resume = || Resolver::resume(dir.path(), &did, "test");
        assert!(resume().is_err());
        let mut active = Resolver::create(dir.path(), &did, "test", None).unwrap();
        assert!(resume().is_err());
        let pin = active
            .resolve(125, packet_source(a.packet()), unavailable)
            .unwrap()
            .checkpoint;
        drop(active);
        assert!(Resolver::create(dir.path(), &did, "test", None).is_err());
        let mut restored = resume().unwrap();
        assert_eq!(restored.checkpoint(), Some(&pin));
        assert!(restored
            .resolve(125, unavailable, packet_source(b.packet()))
            .is_err());
        drop(restored);
        let mut frozen = resume().unwrap();
        assert_eq!(frozen.checkpoint(), Some(&pin));
        assert!(frozen.quarantined());
        assert!(frozen
            .resolve(125, packet_source(a.packet()), unavailable)
            .is_err());
        drop(frozen);
        journal(dir.path(), &did, "test", false)
            .unwrap()
            .write_all(b"[")
            .unwrap();
        assert!(resume().is_err());
    }

    #[test]
    fn reject_downgrade_noncanonical_and_unbounded_streams() {
        let (history, state, key) = identity::fixture();
        let valid = announce(&history, &key, 190);
        let did = &state.checkpoint.did;
        let mut packets = vec![valid.packet().to_vec(); 6];
        packets[0][6] = 1;
        packets[1][8..10].copy_from_slice(&129u16.to_be_bytes());
        packets[2][10..14].copy_from_slice(&u32::MAX.to_be_bytes());
        packets[3].push(0);
        let mut len = u32::from_be_bytes(packets[4][10..14].try_into().unwrap());
        len += 1;
        packets[4][10..14].copy_from_slice(&len.to_be_bytes());
        packets[4].insert(14, b' ');
        packets[5].truncate(20);
        packets.push(b"{\"profile\":\"pilot\"}".to_vec());
        for packet in packets {
            let mut client = Resolver::new(did, "test", None).unwrap();
            assert!(client
                .resolve(125, packet_source(&packet), unavailable)
                .is_err());
            assert_eq!(
                client
                    .resolve(125, packet_source(&packet), packet_source(valid.packet()))
                    .unwrap(),
                state
            );
        }
    }
}
