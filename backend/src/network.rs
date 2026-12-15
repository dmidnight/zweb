// Only explicitly public material may enter the overlay. Signed service
// descriptors are separate from both hosted account rows and private grants.
mod pq;
use crate::{auth, common::*};
use std::{env, sync::Arc, time::Duration};
use tokio::sync::{Notify, Semaphore};

#[derive(Clone)]
pub struct Network {
    handle: zweb_discovery::Handle,
    changed: Arc<Notify>,
    queries: Arc<Semaphore>,
}
impl Network {
    pub(crate) fn services(&self, did: &str) -> Result<Option<V>> {
        let _permit = self
            .queries
            .try_acquire()
            .map_err(|_| err(429, "Discovery busy"))?;
        match tokio::runtime::Handle::current().block_on(self.handle.resolve_services(did.into())) {
            Ok(publication) => Ok(Some(publication)),
            Err(reason) => match reason.as_str() {
                "unavailable" => Ok(None),
                "conflicted" | "stale" => Err(err(409, "Conflicting or stale service history.")),
                _ => Err(err(503, "Service discovery unavailable.")),
            },
        }
    }

    pub fn offers(&self, kind: &str) -> Result<Vec<V>> {
        let _permit = self
            .queries
            .try_acquire()
            .map_err(|_| err(429, "Discovery busy"))?;
        tokio::runtime::Handle::current()
            .block_on(self.handle.offers(kind))
            .map_err(|_| err(503, "Marketplace lookup unavailable"))
    }
    pub fn refresh(&self) {
        self.changed.notify_one()
    }
}
pub async fn start(dir: &Path, store: Store) -> Result<Option<Network>> {
    if env::var("ZWEB_NETWORK").as_deref() != Ok("1") {
        return Ok(None);
    }
    let handle = zweb_discovery::start(dir.join("discovery"))
        .await
        .map_err(|msg| err(503, msg))?;
    let node = Network {
        handle: handle.clone(),
        changed: Arc::new(Notify::new()),
        queries: Arc::new(Semaphore::new(8)),
    };
    let changed = node.changed.clone();
    tokio::spawn(async move {
        loop {
            let source = store.clone();
            let events = tokio::task::spawn_blocking(move || -> Result<_> {
                let db = source.read()?;
                Ok((
                    arr(&db["portable"])
                        .iter()
                        .filter(|row| row["published"] == true && row["discoverable"] == true)
                        .map(|row| row["bundle"].clone())
                        .collect(),
                    crate::market::catalog(&db),
                    pq::publications(&db),
                    crate::directory::publications(&db),
                ))
            })
            .await;
            if let Ok(Ok((bundles, offers, witnessed, services))) = events {
                // Multiple successful HTTP updates can coalesce before a
                // refresh (including writers sharing the SQL store). Only
                // this checkpointed local snapshot can skip intermediate
                // versions. Peer updates must always prove direct succession.
                if handle.sync_verified_services(services).await.is_err() {
                    // Keep the last authenticated set and its rollback pins
                    // until replacement succeeds. Expiry applies at read time.
                    eprintln!("Service advertisement sync failed");
                }
                if handle.sync_witnessed(witnessed).await.is_err() {
                    // Never keep the previous public set after a failed replacement.
                    let _ = handle.sync_witnessed(Vec::new()).await;
                    eprintln!("Witnessed identity sync failed");
                }
                if handle.sync_offers(offers).await.is_err() {
                    let _ = handle.sync_offers(Vec::new()).await;
                    eprintln!("Marketplace sync failed");
                }
                if handle.sync(bundles).await.is_err() {
                    let _ = handle.sync(Vec::new()).await;
                    eprintln!("Identity advertisement sync failed");
                }
            } else {
                let _ = handle.sync_services(Vec::new()).await;
                let _ = handle.sync_witnessed(Vec::new()).await;
                let _ = handle.sync_offers(Vec::new()).await;
                let _ = handle.sync(Vec::new()).await;
                eprintln!("Cannot load public identity histories");
            }
            tokio::select! { _=changed.notified()=>(),_=tokio::time::sleep(Duration::from_secs(90))=>() }
        }
    });
    Ok(Some(node))
}
pub fn request(node: Option<&Network>, r: &mut Request) -> Result<V> {
    let db = r.store.read()?;
    r.user = auth::session(&db, r);
    let user = r.check_user(&db)?["id"].clone();
    let expected = r.header("x-web5-user");
    check(
        expected.is_empty() || user == expected,
        401,
        "Account changed. Reload.",
    )?;
    if r.path.starts_with("/api/network/witnessed/") {
        return pq::request(node, r, db);
    }
    let rt = tokio::runtime::Handle::current();
    match r.path.as_str() {
        "/api/network/status" => {
            let mut status = if let Some(n) = node {
                rt.block_on(n.handle.status())
            } else {
                json!({})
            };
            status["enabled"] = json!(node.is_some());
            status["announced"] = json!(
                arr(&db["portable"])
                    .iter()
                    .filter(|row| row["userId"] == user
                        && row["published"] == true
                        && row["discoverable"] == true)
                    .map(|row| row["bundle"]["did"].clone())
                    .collect::<Vec<V>>()
            );
            Ok(status)
        }
        "/api/network/share" => {
            r.approval_id = text(&r.input["approvalId"]).to_owned();
            let fields = omit(&r.input, &["approvalId"]);
            require(
                fields.as_object().is_some_and(|o| o.len() == 3)
                    && fields["enabled"].is_boolean()
                    && fields["did"].is_string()
                    && fields["head"].is_string(),
                "Expected DID, head and sharing choice",
            )?;
            check(
                node.is_some() || fields["enabled"] == false,
                409,
                "Discovery is off",
            )?;
            r.digest = hash(&json!(["web5.command.v1", r.path, fields]));
            let out = r.store.update(|db| {
                let approval = r.authorize(db)?;
                let record = db["portable"]
                    .as_array_mut()
                    .and_then(|a| {
                        a.iter_mut().find(|v| {
                            v["userId"] == user
                                && v["bundle"]["did"] == fields["did"]
                                && v["head"] == fields["head"]
                                && v["published"] == true
                        })
                    })
                    .ok_or_else(|| err(409, "Publish the current mirror first."))?;
                record["discoverable"] = fields["enabled"].clone();
                record["shareApproval"] = approval;
                Ok(json!({"enabled":record["discoverable"]}))
            })?;
            if let Some(n) = node {
                n.refresh()
            }
            Ok(out)
        }
        "/api/network/resolve" => {
            let n = node.ok_or_else(|| err(503, "Discovery is off"))?;
            let _slot = n
                .queries
                .try_acquire()
                .map_err(|_| err(429, "Busy resolving identities"))?;
            let did = text(&r.input["did"]).to_owned();
            let pin = r.input["pin"].as_str().map(str::to_owned);
            require(
                r.input.get("pin").is_none() || pin.is_some(),
                "Expected a trusted event digest.",
            )?;
            drop(db);
            let result = rt
                .block_on(n.handle.resolve(did.clone(), pin.clone()))
                .map_err(|msg| err(422, msg))?;
            let state = web5_identity::verify(&result["bundle"])
                .map_err(|_| err(422, "Unverified history"))?;
            check(
                state["did"] == did
                    && pin.is_none_or(|p| {
                        arr(&result["bundle"]["events"]).iter().any(|e| {
                            serde_json::from_str::<V>(text(&e["raw"])).is_ok_and(|v| v["d"] == p)
                        })
                    }),
                409,
                "Requested history not found or stale.",
            )?;
            Ok(result)
        }
        _ => Err(err(404, "Unknown discovery operation")),
    }
}
