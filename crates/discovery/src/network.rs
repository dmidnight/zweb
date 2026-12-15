use super::{cache::Cache, *};
use futures::StreamExt;
use libp2p::{
    autonat, connection_limits as limits, identify, identity, kad, mdns,
    multiaddr::Protocol,
    noise, request_response as rr,
    swarm::{behaviour::toggle::Toggle, NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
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
    kel: rr::cbor::Behaviour<String, String>,
    market: rr::cbor::Behaviour<String, String>,
    nat: Toggle<autonat::Behaviour>,
    mdns: Toggle<mdns::tokio::Behaviour>,
}

type AnyError = Box<dyn Error + Send + Sync>;
fn load_key(path: PathBuf) -> Result<identity::Keypair, AnyError> {
    match fs::read(&path) {
        Ok(key) => Ok(identity::Keypair::from_protobuf_encoding(&key)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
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
    Offers(String),
}
impl Topic {
    fn key(&self) -> kad::RecordKey {
        kad::RecordKey::new(&match self {
            Self::Did(did) => provider_key(did),
            Self::Offers(kind) => offer_provider_key(kind),
        })
    }
    fn market(&self) -> bool {
        matches!(self, Self::Offers(_))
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
pub(super) struct Node {
    cfg: Config,
    swarm: Swarm<Mesh>,
    cache: Cache,
    dir: PathBuf,
    seeds: HashMap<PeerId, Multiaddr>,
    known: HashMap<PeerId, Multiaddr>,
    catalog: catalog::Catalog,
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
            kel: rr::Behaviour::with_codec(
                rr::cbor::codec::Codec::default()
                    .set_request_size_maximum(128)
                    .set_response_size_maximum(1048576),
                [(protocol("kel")?, rr::ProtocolSupport::Full)],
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
        let saved = fs::read_to_string(&file).unwrap_or_default();
        for s in saved
            .lines()
            .take(32)
            .chain(cfg.bootstrap.iter().map(String::as_str))
        {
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
        let cache = Cache::open(
            dir.join(format!("history-{}", cfg.overlay)),
            if cfg.replicate { cfg.max_replicas } else { 0 },
        )?;
        Ok(Self {
            remaining: cfg.upload_limit,
            swarm,
            cache,
            cfg,
            dir: file,
            seeds,
            known: HashMap::new(),
            pending: HashMap::new(),
            requests: HashMap::new(),
            catalog: catalog::Catalog::default(),
            advertised: HashSet::new(),
        })
    }
    fn advertise(&mut self) {
        let wanted: HashSet<_> = if self.swarm.behaviour().kad.mode() == kad::Mode::Server {
            self.cache
                .dids()
                .into_iter()
                .map(Topic::Did)
                .chain(self.catalog.topics().cloned().map(Topic::Offers))
                .collect()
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
                Topic::Did(did) => self
                    .cache
                    .select(&did, q.bundles, q.pin, self.cfg.replicate),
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
                let _=tx.send(Ok(json!({"knownPeers":self.known.len(),"reachability":reachability,"peerId":id.to_string(),"mode":mode,"addresses":addresses,"connections":self.swarm.connected_peers().count(),"providing":self.advertised.iter().filter(|t|!t.market()).count(),"marketTopics":self.advertised.iter().filter(|t|t.market()).count(),"replicas":self.cache.replicas().len(),"overlay":self.cfg.overlay})));
            }
            Command::Sync(bundles, tx) => {
                let result = self.cache.sync(bundles);
                self.advertise();
                let _ = tx.send(result.map(|_| Value::Null));
            }
            Command::SyncOffers(catalog, tx) => {
                self.catalog = catalog;
                self.advertise();
                let _ = tx.send(Ok(Value::Null));
            }
            Command::Offers(kind, tx) => self.query(Topic::Offers(kind), None, Some(tx)),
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
            SwarmEvent::Behaviour(MeshEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                if info.protocol_version != format!("/zweb/{}/id/1.0.0", self.cfg.overlay) {
                    return;
                }
                let first = self.known.is_empty() || self.swarm.connected_peers().count() == 1;
                for addr in info.listen_addrs.into_iter().take(8) {
                    if !matches!(
                        addr.iter().next(),
                        Some(Protocol::Ip4(_) | Protocol::Ip6(_))
                    ) || addr.iter().any(|p| matches!(p, Protocol::P2p(_)))
                    {
                        continue;
                    }
                    self.swarm
                        .behaviour_mut()
                        .kad
                        .add_address(&peer_id, addr.clone());
                    if self.known.len() < 32 {
                        self.known.entry(peer_id).or_insert(addr);
                    }
                }
                if first && !self.known.is_empty() {
                    let _ = self.swarm.behaviour_mut().kad.bootstrap();
                    self.advertised.clear();
                    self.advertise();
                }
            }
            SwarmEvent::Behaviour(MeshEvent::Kad(kad::Event::OutboundQueryProgressed {
                id,
                result,
                step,
                ..
            })) => {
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
                                let mesh = self.swarm.behaviour_mut();
                                q.requests.insert(match &q.topic {
                                    Topic::Did(did) => mesh.kel.send_request(&peer, did.clone()),
                                    Topic::Offers(kind) => {
                                        mesh.market.send_request(&peer, kind.clone())
                                    }
                                });
                            }
                        }
                    }
                    q.done = step.last;
                }
            }
            SwarmEvent::Behaviour(MeshEvent::Kel(event)) => self.response(event, false),
            SwarmEvent::Behaviour(MeshEvent::Market(event)) => self.response(event, true),
            _ => {}
        }
    }
    fn response(&mut self, event: rr::Event<String, String>, market: bool) {
        match event {
            rr::Event::Message { peer, message, .. } => {
                match message {
                    rr::Message::Request {
                        request, channel, ..
                    } => {
                        if self.swarm.behaviour().kad.mode() != kad::Mode::Server
                            || self.requests.len() > 512
                        {
                            return;
                        }
                        let count = self.requests.entry(peer).or_default();
                        if *count >= 120 {
                            return;
                        }
                        *count += 1;
                        let value = if market {
                            self.catalog.page(&request)
                        } else {
                            self.cache
                                .get(&request)
                                .map(Value::to_string)
                                .unwrap_or_default()
                        };
                        if self.remaining >= value.len() {
                            self.remaining -= value.len();
                            let mesh = self.swarm.behaviour_mut();
                            let service = if market {
                                &mut mesh.market
                            } else {
                                &mut mesh.kel
                            };
                            let _ = service.send_response(channel, value);
                        }
                    }
                    rr::Message::Response {
                        request_id,
                        response,
                    } => {
                        for q in self.pending.values_mut() {
                            // Request IDs are scoped to a protocol instance.
                            if q.topic.market() == market && q.requests.remove(&request_id) {
                                if let Topic::Offers(kind) = &q.topic {
                                    catalog::receive(kind, &response, &mut q.bundles);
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
                    .filter(|q| q.topic.market() == market)
                {
                    q.requests.remove(&request_id);
                }
            }
            _ => {}
        }
    }
    fn persist(&self) {
        let saved = self
            .known
            .iter()
            .map(|(p, a)| a.clone().with(Protocol::P2p(*p)).to_string())
            .collect::<Vec<_>>()
            .join("\n");
        if !saved.is_empty() {
            let tmp = self.dir.with_extension("tmp");
            if fs::write(&tmp, saved).is_ok() {
                let _ = fs::rename(tmp, &self.dir);
            }
        }
    }
    pub(super) async fn run(mut self, mut rx: mpsc::Receiver<Command>) {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        let mut maintenance = Instant::now();
        let mut persist = Instant::now();
        let mut refresh = Instant::now();
        let mut cursor = 0;
        loop {
            tokio::select! {
              cmd=rx.recv()=>match cmd{Some(c)=>self.command(c),None=>{self.persist();return}},
              event=self.swarm.select_next_some()=>self.event(event),
              _=tick.tick()=>{
                if maintenance.elapsed()>=Duration::from_secs(60){
                  self.remaining=self.cfg.upload_limit;
                  self.requests.clear();
                  maintenance=Instant::now();
                }
                if persist.elapsed()>=Duration::from_secs(10){
                  self.persist();
                  if self.swarm.connected_peers().next().is_none(){
                    // The next successful introduction must trigger a fresh
                    // announcement even if publication began while isolated.
                    self.advertised.clear();
                    for(p,a)in &self.seeds{self.swarm.behaviour_mut().kad.add_address(p,a.clone());}
                    let _=self.swarm.behaviour_mut().kad.bootstrap();
                  }
                  persist=Instant::now();
                }
                if refresh.elapsed()>=Duration::from_secs(self.cfg.refresh_secs){
                  let replicas=self.cache.replicas();
                  for _ in 0..replicas.len().min(4){
                    self.query(Topic::Did(replicas[cursor%replicas.len()].clone()),None,None);
                    cursor+=1;
                  }
                  refresh=Instant::now();
                }
                self.advertise();
              }
            }
            self.finish();
        }
    }
}
