//! Routing and exchange of public solo logs, DWN locators, witnessed histories and offers.
#![forbid(unsafe_code)]
mod cache;
mod catalog;
pub mod services;
mod witnessed;
pub use catalog::provider_key as offer_provider_key;
mod network;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{env, path::PathBuf, time::Duration};
use tokio::sync::{mpsc, oneshot};
type Answer = Result<Value, String>;
type Reply = oneshot::Sender<Answer>;

pub fn provider_key(did: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"zweb.discovery.v1\0")
        .chain_update(did.as_bytes())
        .finalize()
        .into()
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: Vec<String>,
    pub bootstrap: Vec<String>,
    pub mode: String,
    pub replicate: bool,
    pub refresh_secs: u64,
    pub mdns: bool,
    pub overlay: String,
    pub max_replicas: usize,
    pub upload_limit: usize,
    pub external: Vec<String>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            listen: vec![
                "/ip4/127.0.0.1/tcp/0".into(),
                "/ip4/127.0.0.1/udp/0/quic-v1".into(),
            ],
            bootstrap: vec![],
            mode: "auto".into(),
            replicate: false,
            refresh_secs: 300,
            mdns: false,
            overlay: "main".into(),
            max_replicas: 256,
            upload_limit: 16 * 1024 * 1024,
            external: vec![],
        }
    }
}
impl Config {
    pub fn from_env() -> Result<Self, String> {
        let mut cfg = Self::default();
        for (k, dest) in [
            ("ZWEB_LISTEN", &mut cfg.listen),
            ("ZWEB_BOOTSTRAP", &mut cfg.bootstrap),
            ("ZWEB_EXTERNAL", &mut cfg.external),
        ] {
            if let Ok(v) = env::var(k) {
                *dest = v
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
        }
        cfg.mode = env::var("ZWEB_MODE").unwrap_or(cfg.mode);
        cfg.overlay = env::var("ZWEB_OVERLAY").unwrap_or(cfg.overlay);
        cfg.replicate = env::var("ZWEB_REPLICATE").as_deref() == Ok("1");
        cfg.mdns = env::var("ZWEB_MDNS").as_deref() == Ok("1");
        if let Ok(s) = env::var("ZWEB_REFRESH_SECS") {
            cfg.refresh_secs = s.parse().map_err(|_| "invalid refresh interval")?
        }
        if let Ok(s) = env::var("ZWEB_MAX_REPLICAS") {
            cfg.max_replicas = s.parse().map_err(|_| "invalid replica limit")?
        }
        if let Ok(s) = env::var("ZWEB_UPLOAD_LIMIT") {
            cfg.upload_limit = s.parse().map_err(|_| "invalid upload limit")?
        }
        Ok(cfg)
    }
}
#[derive(Clone)]
pub struct Handle(mpsc::Sender<Command>);
enum Command {
    Status(Reply),
    Sync(Vec<Value>, Reply),
    SyncServices(Vec<Value>, services::Source, Reply),
    ResolveServices(String, Reply),
    SyncOffers(catalog::Catalog, Reply),
    SyncWitnessed(witnessed::Registry, Reply),
    FetchWitnessed([u8; 32], witnessed::Reply),
    Offers(String, Reply),
    Resolve(String, Option<String>, Reply),
}
impl Handle {
    async fn ask(&self, f: impl FnOnce(Reply) -> Command) -> Answer {
        let (tx, rx) = oneshot::channel();
        self.0.try_send(f(tx)).map_err(|_| "discovery busy")?;
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .map_err(|_| "discovery timeout")?
            .map_err(|_| "discovery closed")?
    }
    pub async fn status(&self) -> Value {
        self.ask(Command::Status)
            .await
            .unwrap_or_else(|error| json!({"error":error}))
    }
    pub async fn sync(&self, bundles: Vec<Value>) -> Result<(), String> {
        self.ask(|tx| Command::Sync(bundles, tx)).await.map(|_| ())
    }
    /// Replace explicitly public service publications, never private device policies.
    pub async fn sync_services(&self, publications: Vec<Value>) -> Result<(), String> {
        self.sync_directory(publications, services::Source::Direct)
            .await
    }
    /// For the node's own transactionally verified database snapshot only.
    /// Several sequential commits may coalesce between refreshes. Never use
    /// this to ingest individual HTTP submissions or network responses.
    pub async fn sync_verified_services(&self, publications: Vec<Value>) -> Result<(), String> {
        self.sync_directory(publications, services::Source::VerifiedSnapshot)
            .await
    }
    async fn sync_directory(
        &self,
        publications: Vec<Value>,
        source: services::Source,
    ) -> Result<(), String> {
        if publications.len() > services::MAX_LOCAL {
            return Err("Too many service publications".into());
        }
        self.ask(|tx| Command::SyncServices(publications, source, tx))
            .await
            .map(|_| ())
    }
    /// Retrieve a signed public descriptor and its verified solo history by DID.
    pub async fn resolve_services(&self, did: String) -> Answer {
        if !web5_identity::valid_did(&did) {
            return Err("invalid identity request".into());
        }
        self.ask(|tx| Command::ResolveServices(did, tx)).await
    }
    /// Replace the entire public catalog. Never pass private application data.
    pub async fn sync_offers(&self, offers: Vec<Value>) -> Result<(), String> {
        let catalog = catalog::Catalog::new(offers)?;
        self.ask(|tx| Command::SyncOffers(catalog, tx))
            .await
            .map(|_| ())
    }
    /// Untrusted, bounded candidates. Verify each signature and policy before use.
    pub async fn offers(&self, credential_type: &str) -> Result<Vec<Value>, String> {
        if !catalog::valid(credential_type) {
            return Err("invalid credential type".into());
        }
        match self
            .ask(|tx| Command::Offers(credential_type.to_owned(), tx))
            .await?
        {
            Value::Array(items) => Ok(items),
            _ => Err("invalid catalog response".into()),
        }
    }
    pub async fn resolve(&self, did: String, pin: Option<String>) -> Answer {
        if !web5_identity::valid_did(&did)
            || pin
                .as_deref()
                .is_some_and(|p| !web5_identity::valid_digest(p))
        {
            return Err("invalid identity request".into());
        }
        self.ask(|tx| Command::Resolve(did, pin, tx)).await
    }
}
pub async fn start(dir: PathBuf) -> Result<Handle, String> {
    start_with(dir, Config::from_env()?).await
}
pub async fn start_with(dir: PathBuf, config: Config) -> Result<Handle, String> {
    if config.overlay.is_empty()
        || config.overlay.len() > 32
        || !config
            .overlay
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || !(2..=86400).contains(&config.refresh_secs)
        || config.max_replicas > 4096
        || config.bootstrap.len() > 64
    {
        return Err("invalid discovery configuration".into());
    }
    let (tx, rx) = mpsc::channel(32);
    let node = network::Node::new(dir, config).map_err(|e| e.to_string())?;
    tokio::spawn(node.run(rx));
    Ok(Handle(tx))
}
