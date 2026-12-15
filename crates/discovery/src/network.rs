use super::{cache::Cache, *};
use futures::StreamExt;
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, autonat, connection_limits as limits,
    identify, identity, kad, mdns,
    multiaddr::Protocol,
    noise, request_response as rr,
    swarm::{ConnectionId, NetworkBehaviour, SwarmEvent, behaviour::toggle::Toggle},
    tcp, yamux,
};
use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fs,
    io::Write,
    time::Instant,
};

#[derive(NetworkBehaviour)]
struct Mesh {
    limits: limits::Behaviour,
    kad: kad::Behaviour<kad::store::MemoryStore>,
    identify: identify::Behaviour,
    solo: rr::cbor::Behaviour<String, String>,
    services: rr::cbor::Behaviour<String, String>,
    market: rr::cbor::Behaviour<String, String>,
    witnessed: witnessed::Stream,
    nat: Toggle<autonat::Behaviour>,
    mdns: Toggle<mdns::tokio::Behaviour>,
}

type AnyError = Box<dyn Error + Send + Sync>;
fn load_key(path: PathBuf) -> Result<identity::Keypair, AnyError> {
    match fs::read(&path) {
        Ok(key) => Ok(identity::Keypair::from_protobuf_encoding(&key)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // libp2p peer IDs authenticate transport endpoints only. Every
            // received identity must verify under its own ML-DSA-65 keys.
            let key = identity::Keypair::generate_ed25519();
            let mut opts = fs::OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.create_new(true).write(true).open(path)?;
            f.write_all(&key.to_protobuf_encoding()?)?;
            f.sync_all()?;
            Ok(key)
        }
        Err(e) => Err(e.into()),
    }
}
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum Topic {
    Did(String),
    Services(String),
    Offers(String),
    Witnessed([u8; 32]),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stream {
    Solo,
    Services,
    Market,
}
impl Mesh {
    fn stream(&mut self, kind: Stream) -> &mut rr::cbor::Behaviour<String, String> {
        match kind {
            Stream::Solo => &mut self.solo,
            Stream::Services => &mut self.services,
            Stream::Market => &mut self.market,
        }
    }
}
impl Topic {
    fn key(&self) -> kad::RecordKey {
        kad::RecordKey::new(&match self {
            Self::Did(did) => provider_key(did),
            Self::Services(did) => services::provider_key(did),
            Self::Offers(kind) => offer_provider_key(kind),
            Self::Witnessed(key) => *key,
        })
    }
    fn request(&self) -> (Stream, &str) {
        match self {
            Self::Did(did) => (Stream::Solo, did),
            Self::Services(did) => (Stream::Services, did),
            Self::Offers(kind) => (Stream::Market, kind),
            Self::Witnessed(_) => unreachable!("separate witnessed lookup"),
        }
    }
}
struct Lookup {
    topic: Topic,
    pin: Option<String>,
    reply: Option<Reply>,
    started: Instant,
    done: bool,
    providers: HashSet<PeerId>,
    requests: HashSet<rr::OutboundRequestId>,
    bundles: Vec<Value>,
}

// The last 32 introductions, least recent first. A peer must Identify on this
// overlay before we persist its address. A successful dial is better evidence
// than an inbound peer's untested list of listeners.
#[derive(Default)]
struct PeerBook {
    entries: Vec<(PeerId, Multiaddr)>,
    dirty: bool,
    write_failed: bool,
}
fn usable(addr: &Multiaddr) -> bool {
    let mut parts = addr.iter();
    let unicast = match parts.next() {
        Some(Protocol::Ip4(ip)) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
        Some(Protocol::Ip6(ip)) => !ip.is_unspecified() && !ip.is_multicast(),
        _ => false,
    };
    unicast
        && match parts.next() {
            Some(Protocol::Tcp(port)) => port != 0 && parts.next().is_none(),
            Some(Protocol::Udp(port)) => {
                port != 0
                    && matches!(parts.next(), Some(Protocol::QuicV1))
                    && parts.next().is_none()
            }
            _ => false,
        }
}
impl PeerBook {
    fn remember(&mut self, peer: PeerId, address: Multiaddr) {
        if self.entries.last() == Some(&(peer, address.clone())) {
            return;
        }
        self.entries.retain(|(p, _)| *p != peer);
        if self.entries.len() == 32 {
            self.entries.remove(0);
        }
        self.entries.push((peer, address));
        self.dirty = true;
    }
    fn load(path: &std::path::Path, me: PeerId) -> std::io::Result<Self> {
        let saved = match fs::read_to_string(path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let mut book = Self::default();
        for row in saved.lines().take(32) {
            let Ok(mut address) = row.parse::<Multiaddr>() else {
                continue;
            };
            let Some(Protocol::P2p(peer)) = address.pop() else {
                continue;
            };
            if peer != me && usable(&address) {
                book.remember(peer, address);
            }
        }
        book.dirty = false;
        Ok(book)
    }
    fn save(&mut self, path: &std::path::Path) {
        if !self.dirty {
            return;
        }
        let tmp = path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            let mut out = fs::File::create(&tmp)?;
            for (peer, address) in &self.entries {
                writeln!(out, "{}", address.clone().with(Protocol::P2p(*peer)))?;
            }
            out.sync_all()?;
            fs::rename(&tmp, path)?;
            if let Some(dir) = path.parent() {
                fs::File::open(dir)?.sync_all()?;
            }
            Ok(())
        };
        self.write_failed = write().is_err();
        self.dirty = self.write_failed;
    }
}
pub(super) struct Node {
    cfg: Config,
    swarm: Swarm<Mesh>,
    cache: Cache,
    services: services::Directory,
    dir: PathBuf,
    seeds: HashMap<PeerId, Multiaddr>,
    known: PeerBook,
    dialed: HashMap<ConnectionId, Multiaddr>,
    introduced: bool,
    catalog: catalog::Catalog,
    witnessed: witnessed::Registry,
    queries: witnessed::Queries,
    advertised: HashSet<Topic>,
    pending: HashMap<kad::QueryId, Lookup>,
    requests: HashMap<PeerId, usize>,
    remaining: usize,
}
impl Node {
    pub(super) fn new(dir: PathBuf, cfg: Config) -> Result<Self, AnyError> {
        fs::create_dir_all(&dir)?;
        let keys = load_key(dir.join("peer.key"))?;
        let id = keys.public().to_peer_id();
        let protocol = |name: &str| {
            StreamProtocol::try_from_owned(format!("/zweb/{}/{name}/1.0.0", cfg.overlay))
        };
        let mut conf = kad::Config::new(protocol("kad")?);
        conf.set_query_timeout(Duration::from_secs(4))
            .set_provider_publication_interval(Some(Duration::from_secs(6 * 3600)));
        let storage = kad::store::MemoryStore::with_config(
            id,
            kad::store::MemoryStoreConfig {
                max_records: 0,
                max_value_bytes: 0,
                max_provided_keys: 8192,
                ..Default::default()
            },
        );
        let mut kad = kad::Behaviour::with_config(id, storage, conf);
        kad.set_mode(match cfg.mode.as_str() {
            "server" => Some(kad::Mode::Server),
            "client" => Some(kad::Mode::Client),
            "auto" => None,
            _ => return Err("invalid ZWEB_MODE".into()),
        });
        let mesh = Mesh {
            limits: limits::Behaviour::new(
                limits::ConnectionLimits::default()
                    .with_max_established(Some(128))
                    .with_max_established_per_peer(Some(4))
                    .with_max_pending_incoming(Some(32))
                    .with_max_pending_outgoing(Some(64)),
            ),
            kad,
            identify: identify::Behaviour::new(identify::Config::new(
                protocol("id")?.to_string(),
                keys.public(),
            )),
            solo: rr::Behaviour::with_codec(
                rr::cbor::codec::Codec::default()
                    .set_request_size_maximum(128)
                    .set_response_size_maximum(cache::MAX_PACKET as u64),
                [(protocol("solo")?, rr::ProtocolSupport::Full)],
                rr::Config::default()
                    .with_request_timeout(Duration::from_secs(4))
                    .with_max_concurrent_streams(8),
            ),
            services: rr::Behaviour::with_codec(
                rr::cbor::codec::Codec::default()
                    .set_request_size_maximum(128)
                    .set_response_size_maximum((cache::MAX_PACKET + 16) as u64),
                [(protocol("services")?, rr::ProtocolSupport::Full)],
                rr::Config::default()
                    .with_request_timeout(Duration::from_secs(4))
                    .with_max_concurrent_streams(8),
            ),
            market: rr::Behaviour::with_codec(
                rr::cbor::codec::Codec::default()
                    .set_request_size_maximum(128)
                    .set_response_size_maximum((catalog::MAX_RESPONSE + 16) as u64),
                [(protocol("market")?, rr::ProtocolSupport::Full)],
                rr::Config::default()
                    .with_request_timeout(Duration::from_secs(4))
                    .with_max_concurrent_streams(8),
            ),
            witnessed: rr::Behaviour::with_codec(
                witnessed::Codec,
                [(protocol("witnessed-history")?, rr::ProtocolSupport::Full)],
                rr::Config::default()
                    .with_request_timeout(Duration::from_secs(9))
                    .with_max_concurrent_streams(4),
            ),
            // Only globally-routed peers participate in dial-back probes.
            // Never retest a declared address or promote an explicit client.
            nat: Toggle::from((cfg.mode != "client").then(|| {
                autonat::Behaviour::new(
                    id,
                    autonat::Config {
                        use_connected: cfg.mode == "auto" && cfg.external.is_empty(),
                        only_global_ips: true,
                        ..Default::default()
                    },
                )
            })),
            mdns: Toggle::from(if cfg.mdns {
                Some(mdns::tokio::Behaviour::new(Default::default(), id)?)
            } else {
                None
            }),
        };
        let mut swarm = SwarmBuilder::with_existing_identity(keys)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )?
            .with_quic()
            .with_behaviour(|_| mesh)?
            .with_swarm_config(|s| s.with_idle_connection_timeout(Duration::from_secs(120)))
            .build();
        for a in &cfg.listen {
            swarm.listen_on(a.parse()?)?;
        }
        for a in &cfg.external {
            swarm.add_external_address(a.parse()?);
        }
        let mut seeds = HashMap::new();
        let file = dir.join(format!("peers-{}", cfg.overlay));
        let known = PeerBook::load(&file, id)?;
        for (peer, address) in &known.entries {
            swarm.behaviour_mut().kad.add_address(peer, address.clone());
        }
        for s in &cfg.bootstrap {
            let mut a: Multiaddr = s.parse()?;
            let Some(Protocol::P2p(p)) = a.pop() else {
                return Err("expected /p2p/<id> in bootstrap address".into());
            };
            if p != id {
                seeds.insert(p, a);
            }
        }
        for (peer, a) in &seeds {
            swarm.behaviour_mut().kad.add_address(peer, a.clone());
        }
        let _ = swarm.behaviour_mut().kad.bootstrap();
        let history = dir.join(format!("history-{}", cfg.overlay));
        let replicas = if cfg.replicate { cfg.max_replicas } else { 0 };
        let cache = Cache::open(history.clone(), replicas)?;
        let services = services::Directory::open(history, replicas)?;
        Ok(Self {
            remaining: cfg.upload_limit,
            swarm,
            cache,
            services,
            cfg,
            dir: file,
            seeds,
            known,
            dialed: HashMap::new(),
            introduced: false,
            pending: HashMap::new(),
            requests: HashMap::new(),
            catalog: catalog::Catalog::default(),
            witnessed: witnessed::Registry::default(),
            queries: witnessed::Queries::default(),
            advertised: HashSet::new(),
        })
    }
    fn solo(&self, did: &str) -> Option<&Value> {
        self.cache
            .serving(did, self.services.get(did).map(|p| &p["bundle"]))
            .ok()
            .flatten()
    }
    fn public_services(&self, did: &str) -> Option<&Value> {
        let publication = self.services.get(did)?;
        let log = &publication["bundle"];
        let head = self.cache.serving(did, Some(log)).ok()??;
        // serving() prefers the public log on a tie. A different history
        // means we know the signing controller has already rotated.
        std::ptr::eq(head, log).then_some(publication)
    }
    fn advertise(&mut self) {
        let wanted: HashSet<_> = if self.swarm.behaviour().kad.mode() == kad::Mode::Server {
            let mut topics: HashSet<_> = self
                .cache
                .dids()
                .into_iter()
                .filter(|did| self.solo(did).is_some())
                .map(Topic::Did)
                .chain(
                    self.services
                        .dids()
                        .filter(|did| self.public_services(did).is_some())
                        .flat_map(|did| [Topic::Did(did.clone()), Topic::Services(did)]),
                )
                .chain(self.catalog.topics().cloned().map(Topic::Offers))
                .collect();
            topics.extend(self.witnessed.active_keys().map(Topic::Witnessed));
            topics
        } else {
            HashSet::new()
        };
        for topic in self.advertised.difference(&wanted) {
            self.swarm.behaviour_mut().kad.stop_providing(&topic.key());
        }
        self.advertised.retain(|s| wanted.contains(s));
        for topic in wanted {
            if !self.advertised.contains(&topic)
                && self
                    .swarm
                    .behaviour_mut()
                    .kad
                    .start_providing(topic.key())
                    .is_ok()
            {
                self.advertised.insert(topic);
            }
        }
    }
    fn query(&mut self, topic: Topic, pin: Option<String>, reply: Option<Reply>) {
        if self.pending.len() >= 8 {
            if let Some(tx) = reply {
                let _ = tx.send(Err("discovery busy".into()));
            }
            return;
        }
        let id = self.swarm.behaviour_mut().kad.get_providers(topic.key());
        self.pending.insert(
            id,
            Lookup {
                topic,
                pin,
                reply,
                started: Instant::now(),
                done: false,
                providers: HashSet::new(),
                requests: HashSet::new(),
                bundles: vec![],
            },
        );
    }
    fn finish(&mut self) {
        self.queries.finish();
        let ready: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, q)| {
                q.done && q.requests.is_empty() || q.started.elapsed() >= Duration::from_secs(8)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in ready {
            let q = self.pending.remove(&id).unwrap();
            let result = match q.topic {
                Topic::Witnessed(_) => unreachable!("witnessed lookups use their own byte budget"),
                Topic::Did(did) => self.cache.select(
                    &did,
                    q.bundles,
                    q.pin,
                    self.cfg.replicate,
                    self.services.get(&did).map(|p| &p["bundle"]),
                ),
                Topic::Services(did) => self
                    .cache
                    .serving(&did, None)
                    .and_then(|solo| self.services.select(&did, q.bundles, solo)),
                Topic::Offers(kind) => {
                    let mut entries = Vec::new();
                    catalog::receive(&kind, &self.catalog.page(&kind), &mut entries);
                    entries.extend(q.bundles);
                    Ok(Value::Array(entries))
                }
            };
            self.advertise();
            if let Some(tx) = q.reply {
                let _ = tx.send(result);
            }
        }
    }
    fn command(&mut self, cmd: Command) {
        match cmd {
            Command::Status(tx) => {
                let id = *self.swarm.local_peer_id();
                let addresses: std::collections::BTreeSet<_> = self
                    .swarm
                    .listeners()
                    .chain(self.swarm.external_addresses())
                    .map(|a| a.clone().with(Protocol::P2p(id)).to_string())
                    .collect();
                let mode = if self.swarm.behaviour().kad.mode() == kad::Mode::Server {
                    "server"
                } else {
                    "client"
                };
                let reachability = match self
                    .swarm
                    .behaviour()
                    .nat
                    .as_ref()
                    .map(|nat| nat.nat_status())
                {
                    Some(autonat::NatStatus::Public(_)) => "public",
                    Some(autonat::NatStatus::Private) => "private",
                    _ => "unknown",
                };
                let _ = tx.send(Ok(json!({
                    "knownPeers": self.known.entries.len(),
                    "peerStoreHealthy": !self.known.write_failed,
                    "reachability": reachability,
                    "peerId": id.to_string(),
                    "mode": mode,
                    "addresses": addresses,
                    "connections": self.swarm.connected_peers().count(),
                    "providing": self.advertised.iter().filter(|t| matches!(t, Topic::Did(_))).count(),
                    "serviceRoutes": self.advertised.iter().filter(|t| matches!(t, Topic::Services(_))).count(),
                    "serviceReplicas": self.services.replicas().count(),
                    "witnessedRoutes": self.advertised.iter().filter(|t| matches!(t, Topic::Witnessed(_))).count(),
                    "marketTopics": self.advertised.iter().filter(|t| matches!(t, Topic::Offers(_))).count(),
                    "replicas": self.cache.replicas().len(),
                    "overlay": self.cfg.overlay
                })));
            }
            Command::Sync(bundles, tx) => {
                let result = self.cache.sync(bundles);
                self.advertise();
                let _ = tx.send(result.map(|_| Value::Null));
            }
            Command::SyncServices(publications, source, tx) => {
                let result = self.services.sync(publications, source);
                self.advertise();
                let _ = tx.send(result.map(|_| Value::Null));
            }
            Command::ResolveServices(did, tx) => self.query(Topic::Services(did), None, Some(tx)),
            Command::SyncOffers(catalog, tx) => {
                self.catalog = catalog;
                self.advertise();
                let _ = tx.send(Ok(Value::Null));
            }
            Command::Offers(kind, tx) => self.query(Topic::Offers(kind), None, Some(tx)),
            Command::SyncWitnessed(registry, tx) => {
                self.witnessed = registry;
                self.advertise();
                let _ = tx.send(Ok(Value::Null));
            }
            Command::FetchWitnessed(key, tx) => {
                self.queries
                    .begin(&mut self.swarm.behaviour_mut().kad, key, tx)
            }
            Command::Resolve(did, pin, tx) => self.query(Topic::Did(did), pin, Some(tx)),
        }
    }
    fn event(&mut self, event: SwarmEvent<MeshEvent>) {
        match event {
            SwarmEvent::Behaviour(MeshEvent::Nat(autonat::Event::StatusChanged {
                old: autonat::NatStatus::Public(addr),
                new,
            })) if self.cfg.mode == "auto" && self.cfg.external.is_empty() => {
                if new != autonat::NatStatus::Public(addr.clone()) {
                    self.swarm.remove_external_address(&addr);
                }
            }
            SwarmEvent::NewListenAddr { address, .. } => {
                if self.cfg.mode == "server" && self.cfg.external.is_empty() {
                    self.swarm.add_external_address(address);
                }
            }
            SwarmEvent::Behaviour(MeshEvent::Mdns(mdns::Event::Discovered(peers))) => {
                for (p, a) in peers {
                    self.swarm.behaviour_mut().kad.add_address(&p, a);
                }
            }
            SwarmEvent::Behaviour(MeshEvent::Mdns(mdns::Event::Expired(peers))) => {
                for (p, a) in peers {
                    self.swarm.behaviour_mut().kad.remove_address(&p, &a);
                }
            }
            SwarmEvent::ConnectionEstablished {
                connection_id,
                endpoint: libp2p::core::ConnectedPoint::Dialer { mut address, .. },
                ..
            } => {
                if matches!(address.iter().last(), Some(Protocol::P2p(_))) {
                    address.pop();
                }
                if usable(&address) {
                    self.dialed.insert(connection_id, address);
                }
            }
            SwarmEvent::ConnectionClosed { connection_id, .. } => {
                self.dialed.remove(&connection_id);
                if self.swarm.connected_peers().next().is_none() {
                    self.introduced = false;
                }
            }
            SwarmEvent::Behaviour(MeshEvent::Identify(identify::Event::Received {
                peer_id,
                connection_id,
                info,
            })) => {
                if info.protocol_version != format!("/zweb/{}/id/1.0.0", self.cfg.overlay) {
                    return;
                }
                let mut preferred = self.dialed.get(&connection_id).cloned();
                for addr in info.listen_addrs.into_iter().take(8).filter(usable) {
                    self.swarm
                        .behaviour_mut()
                        .kad
                        .add_address(&peer_id, addr.clone());
                    preferred.get_or_insert(addr);
                }
                if let Some(address) = preferred {
                    self.swarm
                        .behaviour_mut()
                        .kad
                        .add_address(&peer_id, address.clone());
                    self.known.remember(peer_id, address);
                    if !self.introduced {
                        self.introduced = true;
                        let _ = self.swarm.behaviour_mut().kad.bootstrap();
                        self.advertised.clear();
                        self.advertise();
                    }
                }
            }
            SwarmEvent::Behaviour(MeshEvent::Kad(kad::Event::OutboundQueryProgressed {
                id,
                result,
                step,
                ..
            })) => {
                let me = *self.swarm.local_peer_id();
                self.queries.progress(
                    &mut self.swarm.behaviour_mut().witnessed,
                    me,
                    id,
                    &result,
                    step.last,
                );
                if let Some(q) = self.pending.get_mut(&id) {
                    if let kad::QueryResult::GetProviders(Ok(
                        kad::GetProvidersOk::FoundProviders { providers, .. },
                    )) = result
                    {
                        for peer in providers {
                            if q.providers.len() < 8
                                && peer != *self.swarm.local_peer_id()
                                && q.providers.insert(peer)
                            {
                                let (stream, request) = q.topic.request();
                                let service = self.swarm.behaviour_mut().stream(stream);
                                q.requests
                                    .insert(service.send_request(&peer, request.to_owned()));
                            }
                        }
                    }
                    q.done = step.last;
                }
            }
            SwarmEvent::Behaviour(MeshEvent::Solo(event)) => self.response(event, Stream::Solo),
            SwarmEvent::Behaviour(MeshEvent::Services(event)) => {
                self.response(event, Stream::Services)
            }
            SwarmEvent::Behaviour(MeshEvent::Witnessed(event)) => self.witnessed_response(event),
            SwarmEvent::Behaviour(MeshEvent::Market(event)) => self.response(event, Stream::Market),
            _ => {}
        }
    }
    fn can_serve(&mut self, peer: PeerId) -> bool {
        if self.swarm.behaviour().kad.mode() != kad::Mode::Server || self.requests.len() > 512 {
            return false;
        }
        let count = self.requests.entry(peer).or_default();
        if *count >= 120 {
            return false;
        }
        *count += 1;
        true
    }
    fn witnessed_response(&mut self, event: rr::Event<[u8; 32], Vec<u8>>) {
        match event {
            rr::Event::Message { peer, message, .. } => match message {
                rr::Message::Request {
                    request, channel, ..
                } => {
                    if !self.can_serve(peer) {
                        return;
                    }
                    let packet = self.witnessed.packet(&request).unwrap_or_default();
                    if packet.len() <= self.remaining {
                        self.remaining -= packet.len();
                        let _ = self
                            .swarm
                            .behaviour_mut()
                            .witnessed
                            .send_response(channel, packet.to_vec());
                    }
                }
                rr::Message::Response {
                    request_id,
                    response,
                } => self.queries.complete(request_id, Some(response)),
            },
            rr::Event::OutboundFailure { request_id, .. } => {
                self.queries.complete(request_id, None)
            }
            _ => {}
        }
    }
    fn response(&mut self, event: rr::Event<String, String>, stream: Stream) {
        match event {
            rr::Event::Message { peer, message, .. } => {
                match message {
                    rr::Message::Request {
                        request, channel, ..
                    } => {
                        if !self.can_serve(peer) {
                            return;
                        }
                        let value = match stream {
                            Stream::Market => self.catalog.page(&request),
                            Stream::Solo => self
                                .solo(&request)
                                .map(Value::to_string)
                                .unwrap_or_default(),
                            Stream::Services => self
                                .public_services(&request)
                                .and_then(|p| zweb_authority::canonical(p).ok())
                                .and_then(|wire| String::from_utf8(wire).ok())
                                .unwrap_or_default(),
                        };
                        if self.remaining >= value.len() {
                            self.remaining -= value.len();
                            let service = self.swarm.behaviour_mut().stream(stream);
                            let _ = service.send_response(channel, value);
                        }
                    }
                    rr::Message::Response {
                        request_id,
                        response,
                    } => {
                        for q in self.pending.values_mut() {
                            // Request IDs are scoped to a protocol instance.
                            if q.topic.request().0 == stream && q.requests.remove(&request_id) {
                                if let Topic::Offers(kind) = &q.topic {
                                    catalog::receive(kind, &response, &mut q.bundles);
                                } else if stream == Stream::Services {
                                    if let Ok(v) = zweb_authority::decode(response.as_bytes()) {
                                        q.bundles.push(v);
                                    }
                                } else if let Ok(v) = serde_json::from_str(&response) {
                                    q.bundles.push(v);
                                }
                                break;
                            }
                        }
                    }
                }
            }
            rr::Event::OutboundFailure { request_id, .. } => {
                for q in self
                    .pending
                    .values_mut()
                    .filter(|q| q.topic.request().0 == stream)
                {
                    q.requests.remove(&request_id);
                }
            }
            _ => {}
        }
    }
    fn refresh_replicas(&mut self, cursor: &mut usize) {
        // Share the original budget across both public directories. At most
        // four of eight in-flight requests are background refreshes.
        let replicas: Vec<_> = self
            .cache
            .replicas()
            .into_iter()
            .map(Topic::Did)
            .chain(self.services.replicas().map(Topic::Services))
            .collect();
        let active = self.pending.values().filter(|q| q.reply.is_none()).count();
        for _ in active..4.min(replicas.len()) {
            if self.pending.len() >= 8 {
                break;
            }
            let topic = replicas[*cursor % replicas.len()].clone();
            *cursor += 1;
            if !self.pending.values().any(|q| q.topic == topic) {
                self.query(topic, None, None);
            }
        }
    }
    pub(super) async fn run(mut self, mut rx: mpsc::Receiver<Command>) {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        let mut maintenance = Instant::now();
        let mut persist = Instant::now();
        let mut retry = Duration::from_secs(10);
        let mut last_attempt = Instant::now();
        let mut refresh = Instant::now();
        let mut cursor = 0;
        loop {
            tokio::select! {
              cmd=rx.recv()=>match cmd{Some(c)=>self.command(c),None=>{self.known.save(&self.dir);return}},
              event=self.swarm.select_next_some()=>self.event(event),
              _=tick.tick()=>{
                if maintenance.elapsed()>=Duration::from_secs(60){
                  self.remaining=self.cfg.upload_limit;
                  self.requests.clear();
                  maintenance=Instant::now();
                }
                if persist.elapsed()>=Duration::from_secs(2){
                  self.known.save(&self.dir);
                  persist=Instant::now();
                }
                if self.introduced {
                    retry=Duration::from_secs(10);
                    last_attempt=Instant::now();
                } else if last_attempt.elapsed()>=retry {
                    // Restore routes learned since startup. Do not reinsert a
                    // stale startup snapshot after a peer has moved.
                    for (p,a) in self.known.entries.iter().map(|(p,a)| (p,a)).chain(&self.seeds) {
                        self.swarm.behaviour_mut().kad.add_address(p,a.clone());
                    }
                    let _ = self.swarm.behaviour_mut().kad.bootstrap();
                    last_attempt=Instant::now();
                    retry=(retry*2).min(Duration::from_secs(300));
                }
                if refresh.elapsed()>=Duration::from_secs(self.cfg.refresh_secs){
                  self.refresh_replicas(&mut cursor);
                  refresh=Instant::now();
                }
                self.advertise();
              }
            }
            self.finish();
        }
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;

    #[tokio::test]
    async fn mdns_remains_opt_in_across_peer_restarts() {
        let dir = std::env::temp_dir().join(format!("zweb-mdns-{}", PeerId::random()));
        // Inspect the behaviour without polling the swarm or sending a LAN query.
        let mut cfg = Config {
            listen: Vec::new(),
            ..Config::default()
        };
        let node = Node::new(dir.clone(), cfg.clone()).unwrap();
        assert!(!node.swarm.behaviour().mdns.is_enabled());
        let peer = *node.swarm.local_peer_id();
        drop(node);
        for enabled in [true, false] {
            cfg.mdns = enabled;
            let node = Node::new(dir.clone(), cfg.clone()).unwrap();
            assert_eq!(node.swarm.behaviour().mdns.is_enabled(), enabled);
            assert_eq!(node.swarm.local_peer_id(), &peer);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restarts_preserve_absent_peers_and_replace_moved_addresses() {
        let me = PeerId::random();
        let other = PeerId::random();
        let moved = PeerId::random();
        let dir = std::env::temp_dir().join(format!("zweb-peer-cache-{me}"));
        let path = dir.join("peers-test");
        let first: Multiaddr = "/ip4/127.0.0.1/tcp/4010".parse().unwrap();
        let fresh: Multiaddr = "/ip6/::1/udp/4030/quic-v1".parse().unwrap();
        let mut book = PeerBook::default();
        book.remember(moved, first.clone());
        book.remember(other, first.clone());
        book.save(&path);
        assert!(book.write_failed && book.dirty);
        fs::create_dir(&dir).unwrap();
        book.save(&path);
        assert!(!book.write_failed && !book.dirty);
        let mut book = PeerBook::load(&path, me).unwrap();
        book.remember(moved, fresh.clone());
        book.save(&path);
        let book = PeerBook::load(&path, me).unwrap();
        assert_eq!(book.entries, vec![(other, first), (moved, fresh)]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_retain_recent_peers_and_supported_addresses() {
        let mut book = PeerBook::default();
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/4010".parse().unwrap();
        let peers: Vec<_> = (0..33).map(|_| PeerId::random()).collect();
        for peer in &peers[..32] {
            book.remember(*peer, addr.clone());
        }
        book.remember(peers[0], addr.clone());
        book.remember(peers[32], addr.clone());
        assert_eq!(book.entries.len(), 32);
        assert!(!book.entries.iter().any(|(peer, _)| peer == &peers[1]));
        assert!(usable(&addr));
        for invalid in [
            "/ip4/0.0.0.0/tcp/4050",
            "/ip4/127.0.0.1/tcp/0",
            "/ip6/::1/udp/8080",
            "/ip4/127.0.0.1/tcp/4001/ws",
        ] {
            assert!(!usable(&invalid.parse().unwrap()));
        }
    }
}
