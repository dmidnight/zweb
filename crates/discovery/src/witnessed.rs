//! Public witnessed histories use their own binary request/response protocol.
//! Kademlia and the transport only provide untrusted bytes. Signature replay
//! and rollback checks happen at the reader, outside the swarm event loop.
use super::{Command, Handle};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{kad, request_response as rr, PeerId, StreamProtocol};
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::oneshot;
use zweb_authority::{
    discovery::{LookupKey, Publication, Resolver, MAX_PACKET},
    identity::Resolved,
};

pub(super) type Reply = oneshot::Sender<Result<Vec<Vec<u8>>, String>>;
pub(super) type Stream = rr::Behaviour<Codec>;

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "discovery clock unavailable".into())
}

impl Handle {
    /// Replace the complete public witnessed set. Passing an empty set withdraws
    /// both provider keys. Supply new signed locators before expiry. The node
    /// never refreshes publisher signatures or persists these publications.
    pub async fn sync_witnessed(&self, publications: Vec<Publication>) -> Result<(), String> {
        let registry = Registry::new(publications)?;
        self.ask(|reply| Command::SyncWitnessed(registry, reply))
            .await
            .map(|_| ())
    }

    async fn fetch(&self, key: LookupKey) -> Result<Vec<Vec<u8>>, String> {
        let (tx, rx) = oneshot::channel();
        self.0
            .try_send(Command::FetchWitnessed(key, tx))
            .map_err(|_| "discovery busy")?;
        tokio::time::timeout(Duration::from_secs(16), rx)
            .await
            .map_err(|_| "discovery timeout")?
            .map_err(|_| "discovery closed")?
    }

    /// Untrusted candidate packets. Use Resolver::resolve_packets on the full
    /// batch before consuming any result. Each route returns at most two peers.
    pub async fn witnessed_candidates(&self, resolver: &Resolver) -> Result<Vec<Vec<u8>>, String> {
        if resolver.quarantined() {
            return Err("discovery fork".into());
        }
        let [a, b] = resolver.keys();
        let (left, right) = tokio::join!(self.fetch(a), self.fetch(b));
        let mut packets = left?;
        packets.extend(right?);
        Ok(packets)
    }

    /// Dual lookup, then verify all competing histories against the reader's
    /// checkpoint. The cryptographic verification runs on the calling task.
    pub async fn resolve_witnessed(&self, resolver: &mut Resolver) -> Result<Resolved, String> {
        let packets = self.witnessed_candidates(resolver).await?;
        resolver
            .resolve_packets(now()?, &packets)
            .map_err(str::to_owned)
    }
}

#[derive(Default)]
pub(super) struct Registry(HashMap<LookupKey, Arc<Publication>>);
impl Registry {
    fn new(items: Vec<Publication>) -> Result<Self, String> {
        let now = now()?;
        let mut budget = 16usize * 1024 * 1024;
        if items.len() > 64 {
            return Err("witnessed publication count".into());
        }
        let mut this = Self::default();
        for item in items {
            if !item.active(now) {
                return Err("expired witnessed publication".into());
            }
            budget = budget
                .checked_sub(item.packet().len())
                .ok_or("witnessed publication budget")?;
            let item = Arc::new(item);
            for key in item.keys() {
                if this.0.insert(key, item.clone()).is_some() {
                    return Err("duplicate witnessed publication".into());
                }
            }
        }
        Ok(this)
    }
    pub fn active_keys(&mut self) -> impl Iterator<Item = LookupKey> + '_ {
        let time = now();
        self.0
            .retain(|_, p| time.as_ref().is_ok_and(|t| p.active(*t)));
        self.0.keys().copied()
    }
    pub fn packet(&self, key: &LookupKey) -> Option<&[u8]> {
        let item = self.0.get(key)?;
        item.active(now().ok()?).then(|| item.packet())
    }
}

// The request is exactly one provider key. The reply is the canonical framed
// packet without another encoding. Both are finite, bounded streams.
#[derive(Clone)]
pub(super) struct Codec;
impl rr::Codec for Codec {
    type Protocol = StreamProtocol;
    type Request = LookupKey;
    type Response = Vec<u8>;
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<LookupKey> {
        let mut key = [0; 32];
        io.read_exact(&mut key).await?;
        if io.read(&mut [0; 1]).await? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(key)
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Vec<u8>> {
        let mut packet = Vec::new();
        io.take((MAX_PACKET + 1) as u64)
            .read_to_end(&mut packet)
            .await?;
        if packet.len() > MAX_PACKET {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(packet)
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        key: LookupKey,
    ) -> io::Result<()> {
        io.write_all(&key).await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        packet: Vec<u8>,
    ) -> io::Result<()> {
        io.write_all(&packet).await
    }
}

struct Lookup {
    key: LookupKey,
    reply: Reply,
    started: Instant,
    done: bool,
    providers: HashSet<PeerId>,
    requests: HashSet<rr::OutboundRequestId>,
    packets: Vec<Vec<u8>>,
}
#[derive(Default)]
pub(super) struct Queries(HashMap<kad::QueryId, Lookup>);
impl Queries {
    pub fn begin(
        &mut self,
        kad: &mut kad::Behaviour<kad::store::MemoryStore>,
        key: LookupKey,
        reply: Reply,
    ) {
        if self.0.len() >= 4 {
            let _ = reply.send(Err("witnessed discovery busy".into()));
            return;
        }
        let id = kad.get_providers(kad::RecordKey::new(&key));
        self.0.insert(
            id,
            Lookup {
                key,
                reply,
                started: Instant::now(),
                done: false,
                providers: HashSet::new(),
                requests: HashSet::new(),
                packets: Vec::new(),
            },
        );
    }
    pub fn progress(
        &mut self,
        stream: &mut Stream,
        me: PeerId,
        id: kad::QueryId,
        result: &kad::QueryResult,
        last: bool,
    ) {
        let Some(q) = self.0.get_mut(&id) else { return };
        if let kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders {
            providers,
            ..
        })) = result
        {
            for &peer in providers {
                if q.providers.len() < 2 && peer != me && q.providers.insert(peer) {
                    q.requests.insert(stream.send_request(&peer, q.key));
                }
            }
        }
        q.done = last;
    }
    pub fn complete(&mut self, id: rr::OutboundRequestId, response: Option<Vec<u8>>) {
        for q in self.0.values_mut() {
            if q.requests.remove(&id) {
                if let Some(packet) = response.filter(|p| !p.is_empty()) {
                    q.packets.push(packet);
                }
                break;
            }
        }
    }
    pub fn finish(&mut self) {
        for (_, q) in self.0.extract_if(|_, q| {
            q.reply.is_closed()
                || (q.done && q.requests.is_empty())
                || q.started.elapsed() >= Duration::from_secs(14)
        }) {
            let _ = q.reply.send(Ok(q.packets));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{start_with, Config};
    use tokio::time::{sleep, timeout};
    use zweb_authority::{
        discovery::{locator, publish, Advertisement},
        generate,
        identity::{self, Change, Event, Policy},
        public, sign, Intent, Quorum,
    };

    fn publication() -> (Publication, Resolved) {
        let secrets = (0..9).map(|_| generate().unwrap()).collect::<Vec<_>>();
        let quorum = |range: std::ops::Range<usize>, threshold| Quorum {
            keys: secrets[range].iter().map(public).collect(),
            threshold,
        };
        let policy = Policy::enroll(
            quorum(0..1, 1),
            &quorum(1..2, 1),
            quorum(2..5, 2),
            quorum(5..9, 3),
        )
        .unwrap();
        let issued = now().unwrap();
        let expires = issued + 300;
        let intent = Intent {
            network: "test".into(),
            epoch: 1,
            audience: identity::INCEPTION.into(),
            profile: "zweb.intent/2".into(),
            purpose: "identity.incept".into(),
            operation: "aa".repeat(32),
            challenge: "bb".repeat(32),
            issued,
            expires,
            body: serde_json::to_value(Change {
                policy: Some(policy),
                previous: String::new(),
            })
            .unwrap(),
        };
        let did = identity::did(&intent).unwrap();
        let proofs = [0, 2, 3, 5, 6, 7]
            .iter()
            .map(|&i| sign(&secrets[i], &intent).unwrap())
            .collect();
        let history = [Event { intent, proofs }];
        let state = identity::verify(&history, &did, "test", None, issued).unwrap();
        let ad = Advertisement {
            issued,
            expires,
            proofs: vec![sign(&secrets[0], &locator(&state, issued, expires).unwrap()).unwrap()],
        };
        (
            publish(&did, "test", &history, Some(ad), issued).unwrap(),
            state,
        )
    }

    #[tokio::test]
    async fn witnessed_history_crosses_both_kademlia_routes_and_withdraws() {
        let root = tempfile::tempdir().unwrap();
        let config = Config {
            mode: "server".into(),
            overlay: "witnessed-test".into(),
            listen: vec!["/ip4/127.0.0.1/tcp/0".into()],
            ..Default::default()
        };
        let publisher = start_with(root.path().join("publisher"), config.clone())
            .await
            .unwrap();
        let address = timeout(Duration::from_secs(10), async {
            loop {
                if let Some(a) = publisher.status().await["addresses"][0].as_str() {
                    break a.to_owned();
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        let (packet, state) = publication();
        let did = state.checkpoint.did.clone();
        assert_eq!(packet.keys()[0], crate::provider_key(&did));
        let expected = packet.packet().to_vec();
        publisher.sync_witnessed(vec![packet]).await.unwrap();
        assert_eq!(publisher.status().await["witnessedRoutes"], 2);
        let reader = start_with(
            root.path().join("reader"),
            Config {
                bootstrap: vec![address],
                ..config
            },
        )
        .await
        .unwrap();
        assert!(reader.resolve(did.clone(), None).await.is_err());
        let mut resolver = Resolver::create(root.path(), &did, "test", None).unwrap();
        timeout(Duration::from_secs(36), async {
            loop {
                let packets = reader.witnessed_candidates(&resolver).await.unwrap();
                if packets.len() == 2 {
                    assert!(packets.iter().all(|p| p == &expected));
                    break;
                }
                sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .expect("Both routes should reach one publisher");
        assert_eq!(reader.resolve_witnessed(&mut resolver).await.unwrap(), state);
        assert_eq!(resolver.checkpoint(), Some(&state.checkpoint));
        publisher.sync_witnessed(Vec::new()).await.unwrap();
        assert_eq!(publisher.status().await["witnessedRoutes"], 0);
        assert!(reader.resolve_witnessed(&mut resolver).await.is_err());
        assert_eq!(resolver.checkpoint(), Some(&state.checkpoint));
    }

    #[tokio::test]
    async fn strict_bounded_binary_codec() {
        let mut codec = Codec;
        let protocol = StreamProtocol::new("/test");
        use rr::Codec as _;
        assert!(codec
            .read_request(&protocol, &mut &[0u8; 33][..])
            .await
            .is_err());
        assert!(codec
            .read_request(&protocol, &mut &[0u8; 31][..])
            .await
            .is_err());
        let bytes = vec![1u8; MAX_PACKET + 1];
        assert!(codec
            .read_response(&protocol, &mut bytes.as_slice())
            .await
            .is_err());
    }
}
