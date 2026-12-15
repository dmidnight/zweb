use crate::{
    auth, common::*, custody, dcx, dwn, federation, founding, identity, machine, openid,
    organization, suggest, vault, witness,
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use std::{
    env,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{task::spawn_blocking, time::timeout};

struct App {
    network: Option<crate::network::Network>,
    store: Store,
    origin: String,
    host: String,
    data_dir: PathBuf,
    dist: PathBuf,
    ready: tokio::sync::Mutex<Option<(Instant, bool)>>,
    slots: Arc<tokio::sync::Semaphore>,
}

fn probe(store: Store) -> Result<()> {
    check(
        store.read()?["profile"] == "zweb.wallet/1",
        503,
        "Wrong database profile",
    )?;
    if custody::enabled() {
        custody::health()?
    }
    if witness::enabled() {
        witness::health()?
    }
    Ok(())
}

async fn ready(app: &App) -> bool {
    let mut cache = app.ready.lock().await;
    if let Some((when, ok)) = *cache {
        if when.elapsed() < Duration::from_secs(3) {
            return ok;
        }
    }
    let store = app.store.clone();
    let ok = matches!(
        timeout(Duration::from_secs(2), spawn_blocking(move || probe(store))).await,
        Ok(Ok(Ok(())))
    );
    *cache = Some((Instant::now(), ok));
    ok
}

fn validate(input: &V, depth: usize) -> Result<()> {
    check(depth <= 40, 400, "Input too deep")?;
    if let Some(fields) = input.as_object() {
        for (k, v) in fields {
            check(
                !matches!(k.as_str(), "__proto__" | "prototype" | "constructor"),
                400,
                "Unsupported field",
            )?;
            validate(v, depth + 1)?;
        }
    }
    for v in arr(input) {
        validate(v, depth + 1)?;
    }
    Ok(())
}

// Edge requests carry signatures over structured JSON. Reject duplicate
// members (including escaped spellings) before a Value can collapse them.
// Count nodes as we decode so the larger ciphertext allowance can't be
// spent on millions of tiny allocations. No edge profile uses floats.
struct EdgeJson<'a> {
    remaining: &'a mut usize,
    depth: u8,
}
impl<'de> DeserializeSeed<'de> for EdgeJson<'_> {
    type Value = V;
    fn deserialize<D: serde::Deserializer<'de>>(
        mut self,
        d: D,
    ) -> std::result::Result<V, D::Error> {
        if *self.remaining == 0 || self.depth >= 20 {
            return Err(D::Error::custom("Edge document too complex"));
        }
        *self.remaining -= 1;
        self.depth += 1;
        d.deserialize_any(self)
    }
}
impl EdgeJson<'_> {
    fn nested(&mut self) -> EdgeJson<'_> {
        EdgeJson {
            remaining: self.remaining,
            depth: self.depth,
        }
    }
}
impl<'de> Visitor<'de> for EdgeJson<'_> {
    type Value = V;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a bounded edge document")
    }
    fn visit_map<M: MapAccess<'de>>(mut self, mut fields: M) -> std::result::Result<V, M::Error> {
        let mut out = serde_json::Map::new();
        while let Some(k) = fields.next_key::<String>()? {
            if k.len() > 128
                || out.len() >= 64
                || out.contains_key(&k)
                || matches!(k.as_str(), "__proto__" | "prototype" | "constructor")
            {
                return Err(M::Error::custom("Invalid or repeated field"));
            }
            out.insert(k, fields.next_value_seed(self.nested())?);
        }
        Ok(V::Object(out))
    }
    fn visit_seq<S: SeqAccess<'de>>(mut self, mut entries: S) -> std::result::Result<V, S::Error> {
        let mut out = Vec::new();
        while let Some(v) = entries.next_element_seed(self.nested())? {
            if out.len() >= 256 {
                return Err(S::Error::custom("Too many entries"));
            }
            out.push(v);
        }
        Ok(V::Array(out))
    }
    fn visit_i64<E: serde::de::Error>(self, n: i64) -> std::result::Result<V, E> {
        if n.unsigned_abs() > 9_007_199_254_740_991 {
            return Err(E::custom("Invalid integer"));
        }
        Ok(V::from(n))
    }
    fn visit_u64<E: serde::de::Error>(self, n: u64) -> std::result::Result<V, E> {
        self.visit_i64(i64::try_from(n).map_err(|_| E::custom("Invalid integer"))?)
    }
    fn visit_bool<E>(self, b: bool) -> std::result::Result<V, E> {
        Ok(V::Bool(b))
    }
    fn visit_unit<E>(self) -> std::result::Result<V, E> {
        Ok(V::Null)
    }
    fn visit_str<E>(self, s: &str) -> std::result::Result<V, E> {
        Ok(V::from(s))
    }
}

fn edge_document(bytes: &[u8]) -> Result<V> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let mut remaining = 65_536;
    let value = EdgeJson {
        remaining: &mut remaining,
        depth: 0,
    }
    .deserialize(&mut deserializer)
    .map_err(|_| err(400, "Malformed or ambiguous edge document"))?;
    check(
        value.is_object() && deserializer.end().is_ok(),
        400,
        "Expected a single JSON object",
    )?;
    Ok(value)
}

fn decode(content_type: &str, path: &str, bytes: &[u8]) -> Result<V> {
    let wire = path.strip_prefix("/api/openid/wire/").unwrap_or("");
    let mime = content_type.split(';').next().unwrap_or("").trim();
    let input = if matches!(wire, "token" | "present")
        && mime.eq_ignore_ascii_case("application/x-www-form-urlencoded")
    {
        let mut v = json!({});
        for (k, value) in url::form_urlencoded::parse(bytes) {
            check(v.get(k.as_ref()).is_none(), 400, "Ambiguous form parameter")?;
            v[k.as_ref()] = V::String(value.into_owned());
        }
        v
    } else if wire == "nonce" && bytes.is_empty() {
        json!({})
    } else {
        check(
            wire == "nonce" || mime.eq_ignore_ascii_case("application/json"),
            415,
            "Expected application/json",
        )?;
        if path == dwn::BATCH_PATH {
            return dwn::decode_batch(bytes);
        }
        if path == dwn::PART_PATH {
            return dwn::decode_part(bytes);
        }
        if path.starts_with("/api/edge/") {
            return edge_document(bytes);
        }
        let v: V = serde_json::from_slice(bytes).map_err(|_| err(400, "Expected a JSON object"))?;
        check(v.is_object(), 400, "Expected a JSON object")?;
        v
    };
    validate(&input, 0)?;
    Ok(input)
}

fn post(r: &mut Request, agent: bool) -> Result<V> {
    let path = r.path.clone();
    let expected = r.header("x-web5-user");
    let checked_session = |db: &V| {
        let session = auth::session(db, r);
        check(
            expected.is_empty() || session["id"] == expected,
            401,
            "Account changed. Reload.",
        )?;
        Ok::<_, Error>(session)
    };
    if path == dwn::READ_PATH {
        // Resolve session, record metadata and ciphertexts in one snapshot.
        return r.store.dwn_tx(false, |db, objects| {
            let session = checked_session(db)?;
            let user = text(&session["id"]);
            check(!user.is_empty(), 401, "Sign in with a passkey.")?;
            dwn::read_stored(db, user, &r.input, objects)
        });
    }
    if path == dwn::PART_PATH {
        // Authenticate the same account again after buffering. A part has
        // no separate approvalId or command digest. The transfer transaction
        // rechecks this session and the commitment signed at the start.
        r.user = checked_session(&r.store.read()?)?;
        check(!r.user.is_null(), 401, "Sign in with a passkey.")?;
        return dwn::handle(r);
    }
    if !expected.is_empty() {
        checked_session(&r.store.read()?)?;
    }
    if path.starts_with("/api/openid/wire/") {
        return openid::handle(r);
    }
    if path == "/api/federation/wire" {
        return federation::handle(r);
    }
    if path.starts_with("/api/machine/") {
        return machine::handle(r);
    }
    r.approval_id = text(&r.input["approvalId"]).to_owned();
    if path.starts_with("/api/auth/") {
        return auth::handle(r);
    }
    if !agent {
        r.user = auth::session(&r.store.read()?, r);
    }
    if path == "/api/session" {
        return Ok(
            json!({"user":r.user,"ollamaEnabled":!env::var("OLLAMA_MODEL").unwrap_or_default().is_empty()}),
        );
    }
    check(agent || !r.user.is_null(), 401, "Sign in with a passkey.")?;
    r.input.as_object_mut().unwrap().remove("approvalId");
    r.digest = match path.as_str() {
        dwn::BATCH_PATH => dwn::digest_batch(&r.input)?,
        "/api/org/join" => {
            hash(&json!(["web5.command.v1", path, {"tokenHash":hash(&r.input["token"])}]))
        }
        _ => hash(&json!(["web5.command.v1", path, r.input])),
    };
    match path.split('/').nth(2) {
        Some("openid") => openid::handle(r),
        Some("portable") => crate::portable::handle(r),
        Some("identity") => identity::handle(r),
        Some("org") => organization::handle(r),
        Some("federation") => federation::handle(r),
        Some("founding") => founding::handle(r),
        Some("vault") => vault::handle(r),
        Some("treasury") => crate::treasury::handle(r),
        Some("market") => crate::market::handle(r),
        Some("lease") => crate::lease::handle(r),
        Some("dwn") => dwn::handle(r),
        Some("dcx") => dcx::handle(r),
        Some("suggest") if path == "/api/suggest" => suggest::handle(r),
        _ => Err(err(404, "Unknown endpoint")),
    }
}

fn asset(path: &str) -> Result<(&str, &'static str)> {
    let file = if matches!(path, "/" | "/workspace" | "/workspace/") {
        "index.html"
    } else {
        path.strip_prefix('/')
            .ok_or_else(|| err(404, "Not found"))?
    };
    let leaf = file.strip_prefix("assets/").unwrap_or(file);
    check(
        !leaf.starts_with('.')
            && leaf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        404,
        "Not found",
    )?;
    let mime = match leaf.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("webmanifest") => "application/manifest+json",
        Some("wasm") => "application/wasm",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("png") => "image/png",
        _ => return Err(err(404, "Not found")),
    };
    Ok((file, mime))
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    check(values.next().is_none(), 400, "Ambiguous header")?;
    match first {
        Some(v) => v.to_str().map_err(|_| err(400, "Invalid header")),
        None => Ok(""),
    }
}

#[derive(Clone, Copy)]
enum Edge {
    Store,
    Directory,
    Relay,
}

impl Edge {
    fn endpoint(path: &str) -> Option<Self> {
        match path.strip_prefix("/api/edge/")? {
            "info" | "policy" | "list" | "read" | "start" | "part" | "cancel" => Some(Self::Store),
            action if crate::edge::lease_action(action) => Some(Self::Store),
            "directory/publish" | "directory/resolve" => Some(Self::Directory),
            "relay/put" | "relay/get" => Some(Self::Relay),
            _ => None,
        }
    }
}

fn loopback(origin: &str) -> bool {
    url::Url::parse(origin).is_ok_and(|u| match u.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        None => false,
    })
}

// Only the explicit edge operations are usable across browser origins. They
// accept neither browser credentials nor headers used for workspace authority.
// Native clients need no Origin. A remote site must not be able to enlist
// the visitor's private, potentially unmetered loopback node as a provider.
fn edge_access(
    provider: &str,
    method: &Method,
    headers: &HeaderMap,
    origin: &str,
    cors: &mut HeaderMap,
) -> Result<()> {
    check(
        matches!(*method, Method::POST | Method::OPTIONS),
        405,
        "Method not allowed",
    )?;
    for field in [
        "cookie",
        "authorization",
        "x-web5-user",
        "payment-signature",
    ] {
        check(
            !headers.contains_key(field),
            403,
            "Omit credentials on portable requests",
        )?;
    }
    let preflight = method == Method::OPTIONS;
    if preflight {
        let requested = one(headers, "access-control-request-headers")?;
        check(
            !origin.is_empty()
                && one(headers, "access-control-request-method")? == "POST"
                && (requested.is_empty() || requested.trim().eq_ignore_ascii_case("content-type")),
            403,
            "Unsupported preflight",
        )?;
    }
    if headers.contains_key("origin") {
        check(
            crate::edge::policy::valid_origin(origin),
            403,
            "Untrusted origin",
        )?;
        check(
            !loopback(provider) || loopback(origin),
            403,
            "Remote pages cannot use the loopback node",
        )?;
        cors.insert("access-control-allow-origin", headers["origin"].clone());
        cors.insert("vary", HeaderValue::from_static("Origin"));
        if preflight {
            cors.insert(
                "access-control-allow-methods",
                HeaderValue::from_static("POST"),
            );
            cors.insert(
                "access-control-allow-headers",
                HeaderValue::from_static("Content-Type"),
            );
        }
    }
    Ok(())
}

async fn route(
    app: &App,
    ip: String,
    req: axum::extract::Request,
    cors: &mut HeaderMap,
) -> Result<Response> {
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let path = parts.uri.path();
    let headers = parts.headers;
    if method == Method::GET && path == "/api/health" {
        return Ok(Json(json!({"profile":"zweb.wallet/1"})).into_response());
    }
    for name in [
        "authorization",
        "cookie",
        "x-real-ip",
        "x-web5-user",
        "payment-signature",
        "content-type",
    ] {
        one(&headers, name)?;
    }
    if path == "/api/ready" {
        check(method == Method::GET, 404, "Not found")?;
        let ok = ready(app).await;
        let status = if ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return Ok((status, Json(json!({"ready":ok}))).into_response());
    }
    check(
        path.starts_with('/')
            && !path.starts_with("//")
            && !path.contains('\\')
            && parts.uri.authority().is_none(),
        400,
        "Invalid URL",
    )?;
    let host = one(&headers, "host")?;
    if host != app.host {
        if app.host.split(':').next() == Some("localhost")
            && host == app.host.replacen("localhost", "127.0.0.1", 1)
            && method == Method::GET
            && path == "/"
        {
            return Ok((
                StatusCode::FOUND,
                [("location", format!("{}/", app.origin))],
            )
                .into_response());
        }
        return Err(err(403, "Unexpected host"));
    }
    let origin = one(&headers, "origin")?;
    let did_alias = path
        .strip_prefix("/identities/")
        .and_then(|p| p.strip_suffix("/did.json"))
        .filter(|id| {
            id.len() == 43
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        });
    let kel_aid = path
        .strip_prefix("/kel/")
        .and_then(|s| s.strip_suffix(".json"))
        .filter(|id| {
            id.len() == 44
                && id.starts_with('I')
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        });
    let kel = kel_aid.is_some();
    if let Some(alias) = did_alias.or(kel_aid) {
        check(
            matches!(method, Method::GET | Method::HEAD),
            405,
            "Method not allowed",
        )?;
        let permit = app
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| err(503, "Server busy"))?;
        let (store, origin, alias) = (app.store.clone(), app.origin.clone(), alias.to_owned());
        let document = spawn_blocking(move || {
            let _permit = permit;
            if kel {
                crate::portable::public(&store, &alias)
            } else {
                identity::public(&store, &origin, &alias)
            }
        })
        .await
        .map_err(|_| err(500, "Service unavailable"))??;
        return Ok((
            [
                ("access-control-allow-origin", "*"),
                (
                    "content-type",
                    if kel {
                        "application/json"
                    } else {
                        "application/did+ld+json"
                    },
                ),
            ],
            Json(document),
        )
            .into_response());
    }
    let edge = Edge::endpoint(path);
    if edge.is_some() {
        check(parts.uri.query().is_none(), 400, "Unexpected query string")?;
        edge_access(&app.origin, &method, &headers, origin, cors)?;
        if method == Method::OPTIONS {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
    } else {
        check(
            !headers.contains_key("origin") || origin == app.origin,
            403,
            "Untrusted origin",
        )?;
    }
    let openid = matches!(
        path,
        "/.well-known/openid-credential-issuer" | "/.well-known/oauth-authorization-server"
    );
    let identity_view = path == "/api/identity";
    check(
        !identity_view || method == Method::GET,
        405,
        "Method not allowed",
    )?;
    let api_get = identity_view
        || openid
        || path == "/api/market/catalog"
        || path.starts_with("/api/market/status/")
        || path == "/api/dcx/jwks"
        || path.starts_with("/api/dcx/status/");
    if method == Method::HEAD || method == Method::GET && !api_get {
        let (file, mime) = asset(path)?;
        let data = tokio::fs::read(app.dist.join(file))
            .await
            .map_err(|_| err(404, "Not found"))?;
        return Ok(([("content-type", mime)], data).into_response());
    }
    let get = method == Method::GET;
    check(get || method == Method::POST, 405, "Method not allowed")?;
    let agent = (path.starts_with("/api/dcx/pay/")
        || path.starts_with("/api/lease/pay/")
        || matches!(path, "/api/lease/renew" | "/api/dwn/deliver"))
        && one(&headers, "authorization")?.starts_with("Bearer ");
    let wire = path == "/api/market/discover"
        || path.starts_with("/api/openid/wire/")
        || path == "/api/federation/wire"
        || path.starts_with("/api/machine/");
    check(
        edge.is_some() || get || wire || agent || origin == app.origin,
        403,
        "Untrusted origin",
    )?;
    // Edge uploads carry at most 8 MiB of ciphertext from the client plus
    // base64 framing and a full signed authority. Charge relay downloads for
    // the maximum reply as well, without increasing the inbound JSON limit.
    const BATCH_MIB: u32 = 45;
    let bulk = matches!(path, dwn::BATCH_PATH | dwn::PART_PATH);
    let mib = match (edge, path) {
        (Some(Edge::Store), "/api/edge/info") => 1,
        (Some(Edge::Store), "/api/edge/part") => 18,
        (Some(Edge::Store), _) => 6,
        (Some(Edge::Directory), _) => 3,
        (Some(Edge::Relay), "/api/edge/relay/put") => 9,
        (None, _) if bulk => BATCH_MIB,
        _ => 1,
    };
    let charge = if path == "/api/edge/relay/get" {
        9
    } else {
        mib
    };
    let permit = app
        .slots
        .clone()
        .try_acquire_many_owned(charge)
        .map_err(|_| err(503, "Server busy"))?;
    let mut r = Request {
        path: path.into(),
        input: json!({}),
        user: V::Null,
        origin: app.origin.clone(),
        data_dir: app.data_dir.clone(),
        store: app.store.clone(),
        headers,
        ip,
        approval_id: String::new(),
        digest: String::new(),
        status: 200,
        response_headers: HeaderMap::new(),
    };
    if bulk {
        check(
            !r.header("cookie").is_empty(),
            401,
            "Sign in with a passkey.",
        )?;
        // Reject stale sessions before buffering the request. post() checks
        // again after transfer and the transaction checks the authorization.
        r = spawn_blocking(move || {
            let session = auth::session(&r.store.read()?, &r);
            check(!session.is_null(), 401, "Sign in with a passkey.")?;
            Ok::<_, Error>(r)
        })
        .await
        .map_err(|_| err(500, "Service unavailable"))??;
    }
    let bytes = if get {
        None
    } else {
        let deadline = Duration::from_secs(if bulk || path == "/api/edge/part" {
            90
        } else {
            30
        });
        let bytes = timeout(deadline, to_bytes(body, mib as usize * 1024 * 1024))
            .await
            .map_err(|_| err(408, "Request timed out"))?
            .map_err(|_| err(413, format!("Request exceeds {mib} MiB")))?;
        Some(bytes)
    };
    let network = app.network.clone();
    let slots = app.slots.clone();
    spawn_blocking(move || {
        let _permit = permit;
        if let Some(bytes) = bytes {
            r.input = decode(r.header("content-type"), &r.path, &bytes)?;
        }
        // Multi-record reads are small on ingress, but the response can
        // contain the same ciphertext volume as a complete upload.
        let multiple = match r.path.as_str() {
            dwn::READ_PATH => r.input.get("ids").is_some(),
            "/api/edge/read" => r.input["body"].get("ids").is_some(),
            _ => false,
        };
        let _read_permit = if multiple {
            Some(
                slots
                    .try_acquire_many_owned(BATCH_MIB - charge)
                    .map_err(|_| err(503, "Server busy"))?,
            )
        } else {
            None
        };
        let result = if let Some(edge) = edge {
            match edge {
                Edge::Store => crate::edge::handle(&mut r),
                Edge::Directory => crate::directory::handle(&r, network.as_ref()),
                Edge::Relay => crate::relay::handle(&r),
            }
        } else if get && r.path.starts_with("/api/market/") {
            crate::market::public(&r)
        } else if matches!(
            r.path.as_str(),
            "/api/market/search" | "/api/market/discover"
        ) {
            crate::market::search(&r, network.as_ref())
        } else if r.path.starts_with("/api/network/") {
            crate::network::request(network.as_ref(), &mut r)
        } else if !get || identity_view {
            post(&mut r, agent)
        } else if openid {
            openid::handle(&mut r)
        } else {
            dcx::handle(&mut r)
        };
        if (r.path == "/api/portable/save"
            || r.path == "/api/auth/witnessed/verify"
            || r.path == "/api/auth/recover/verify"
            || r.path.starts_with("/api/treasury/") && r.path != "/api/treasury/status"
            || r.path == "/api/org/command"
            || r.path.starts_with("/api/market/")
                && !get
                && !matches!(
                    r.path.as_str(),
                    "/api/market/search" | "/api/market/discover" | "/api/market/status"
                ))
            && result.is_ok()
            && let Some(node) = &network
        {
            node.refresh();
        }
        let mut response = match result {
            Ok(v) => (
                StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(v),
            )
                .into_response(),
            Err(e) => error_response(e),
        };
        response.headers_mut().extend(r.response_headers);
        Ok(response)
    })
    .await
    .map_err(|_| err(500, "Service unavailable"))?
}

fn error_response(e: Error) -> Response {
    let code = StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let message = if code == StatusCode::INTERNAL_SERVER_ERROR {
        "Service unavailable"
    } else {
        &e.message
    };
    (code, Json(json!({"error":message}))).into_response()
}

async fn handle(
    State(app): State<Arc<App>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
) -> Response {
    let wallet = matches!(req.uri().path(), "/" | "/index.html" | "/wallet-worker.js");
    let mut cors = HeaderMap::new();
    let mut res = route(&app, addr.ip().to_string(), req, &mut cors)
        .await
        .unwrap_or_else(error_response);
    res.headers_mut().extend(cors);
    // The hosted workspace still talks only to its own origin. The separate
    // wallet can contact selected nodes and load its own offline worker.
    const BASE: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
    let csp = if wallet {
        let destinations = if loopback(&app.origin) {
            "https: http://localhost:*"
        } else {
            "https:"
        };
        HeaderValue::from_str(&format!(
            "{BASE}; connect-src 'self' {destinations}; worker-src 'self'"
        ))
        .unwrap()
    } else {
        HeaderValue::from_static(BASE)
    };
    res.headers_mut().insert("content-security-policy", csp);
    for (k, v) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("cross-origin-resource-policy", "same-origin"),
        ("referrer-policy", "no-referrer"),
        (
            "permissions-policy",
            "camera=(self), publickey-credentials-create=(self), publickey-credentials-get=(self)",
        ),
    ] {
        res.headers_mut().insert(k, HeaderValue::from_static(v));
    }
    res
}

fn origin_host(origin: &str) -> Result<String> {
    let msg =
        "WEB5_ORIGIN must be a single HTTPS origin or HTTP localhost, without a trailing slash";
    let parsed = url::Url::parse(origin).map_err(|_| err(500, msg))?;
    check(
        parsed.origin().ascii_serialization() == origin
            && (parsed.scheme() == "https"
                || parsed.scheme() == "http" && parsed.host_str() == Some("localhost")),
        500,
        msg,
    )?;
    Ok(parsed[url::Position::BeforeHost..url::Position::AfterPort].to_string())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("signal registration");
        tokio::select! {_ = term.recv()=>(),_ = tokio::signal::ctrl_c()=>()}
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

pub fn serve(store: Store, data_dir: PathBuf) -> Result<()> {
    auth::trusted_proxy()?;
    vault::sweep(&store, &data_dir)?;
    let host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port = env::var("PORT")
        .unwrap_or_else(|_| "4180".into())
        .parse::<u16>()
        .map_err(|_| err(500, "Invalid PORT"))?;
    let dist = env::var_os("WEB5_STATIC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("apps/console/dist"));
    let runtime =
        tokio::runtime::Runtime::new().map_err(|_| err(500, "Cannot initialize HTTP runtime"))?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind((host.as_str(), port))
            .await
            .map_err(|e| err(500, format!("Cannot bind node listener: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|_| err(500, "Cannot resolve local port"))?
            .port();
        let origin = env::var("WEB5_ORIGIN").unwrap_or_else(|_| format!("http://localhost:{port}"));
        let network = crate::network::start(&data_dir, store.clone()).await?;
        let app = Arc::new(App {
            network,
            store,
            host: origin_host(&origin)?,
            origin: origin.clone(),
            data_dir,
            dist,
            ready: tokio::sync::Mutex::new(None),
            slots: Arc::new(tokio::sync::Semaphore::new(256)),
        });
        let router = Router::new().fallback(handle).with_state(app.clone());
        let maintenance = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let app = app.clone();
                if spawn_blocking(move || {
                    if vault::sweep(&app.store, &app.data_dir).is_err() {
                        eprintln!("Vault maintenance failed")
                    }
                    if federation::pump(&app.store, &app.origin).is_err() {
                        eprintln!("Federation maintenance failed")
                    }
                    if dcx::reconcile_dispatched(&app.store, &app.origin).is_err() {
                        eprintln!("Receipt review failed")
                    }
                })
                .await
                .is_err()
                {
                    eprintln!("Maintenance worker interrupted")
                }
            }
        });
        println!("Zweb node at {origin}");
        let result = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown())
        .await;
        maintenance.abort();
        result.map_err(|_| err(500, "Node listener failed"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_and_json_inputs_are_distinct() {
        let path = "/api/openid/wire/token";
        let form = "application/x-www-form-urlencoded";
        assert_eq!(decode(form, path, b"a=b&a=c").unwrap_err().status, 400);
        assert_eq!(decode(form, path, b"a=b+c").unwrap(), json!({"a":"b c"}));
        assert_eq!(
            decode(form, "/api/org/create", b"a=b").unwrap_err().status,
            415
        );
        assert_eq!(
            decode("", "/api/openid/wire/nonce", b"").unwrap(),
            json!({})
        );
        for v in ["null", "[]", "{\"contents\":[{\"__proto__\":1}]}"] {
            assert!(decode("application/json", path, v.as_bytes()).is_err());
        }
    }

    #[test]
    fn signed_json_rejects_ambiguity_and_excess_structure() {
        let parse = |raw: &str| decode("application/json", "/api/edge/part", raw.as_bytes());
        let valid = r#"{"body":{"a":[true,null,"é",9007199254740991,-1]}}"#;
        assert_eq!(
            parse(valid).unwrap(),
            serde_json::from_str::<V>(valid).unwrap()
        );
        for bad in [
            "null",
            "{}{}",
            "[]",
            r#"{"a":0,"a":1}"#,
            r#"{"body":[{"x":1,"\u0078":2}]}"#,
            r#"{"body":{"constructor":1}}"#,
            r#"{"n":1e0}"#,
            r#"{"n":-0}"#,
            r#"{"n":1.0}"#,
            r#"{"n":9007199254740992}"#,
            r#"{"n":-9007199254740992}"#,
        ] {
            assert_eq!(parse(bad).unwrap_err().status, 400, "{bad}");
        }
        assert!(parse(&json!({"a":vec![0;257]}).to_string()).is_err());
        let deep = format!("{{\"a\":{}0{}}}", "[".repeat(20), "]".repeat(20));
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn external_wallet_origins_require_a_public_provider() {
        let mut headers = HeaderMap::new();
        let origin = "https://wallet.test";
        headers.insert("origin", HeaderValue::from_static(origin));
        let allow = |provider| {
            let mut cors = HeaderMap::new();
            edge_access(provider, &Method::POST, &headers, origin, &mut cors)?;
            Ok::<_, Error>(cors)
        };
        let cors = allow("https://dwn.test:8443").unwrap();
        assert_eq!(cors["access-control-allow-origin"], origin);
        assert!(!cors.contains_key("access-control-allow-credentials"));
        for private in [
            "http://localhost:4180",
            "https://127.0.0.1",
            "https://[::1]",
        ] {
            assert_eq!(allow(private).unwrap_err().status, 403);
        }
    }

    #[test]
    fn validate_hosts_and_static_paths() {
        assert_eq!(
            origin_host("http://localhost:4180").unwrap(),
            "localhost:4180"
        );
        assert_eq!(origin_host("https://wallet.test").unwrap(), "wallet.test");
        for bad in [
            "https://wallet.test/",
            "http://example.org",
            "https://evil@wallet.test",
            "http://localhost.evil",
        ] {
            assert!(origin_host(bad).is_err())
        }
        for path in ["/", "/workspace", "/workspace/"] {
            assert_eq!(asset(path).unwrap().0, "index.html");
        }
        assert_eq!(asset("/wallet-worker.js").unwrap().0, "wallet-worker.js");
        assert_eq!(
            asset("/manifest.webmanifest").unwrap().1,
            "application/manifest+json"
        );
        assert!(asset("/assets/one-1.woff2").is_ok());
        for bad in [
            "/assets/../key.js",
            "/.env.js",
            "/assets/%2e.js",
            "/workspace/other.js",
            "/api/secrets.json",
        ] {
            assert!(asset(bad).is_err())
        }
    }
    fn test_app() -> (tempfile::TempDir, Arc<App>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db"), "", "").unwrap();
        store
            .update(|db| {
                *db = json!({"profile":"zweb.wallet/1"});
                Ok(())
            })
            .unwrap();
        let app = Arc::new(App {
            store,
            network: None,
            origin: "http://localhost:4180".into(),
            host: "localhost:4180".into(),
            data_dir: dir.path().into(),
            dist: dir.path().into(),
            ready: tokio::sync::Mutex::new(Some((Instant::now(), true))),
            slots: Arc::new(tokio::sync::Semaphore::new(256)),
        });
        (dir, app)
    }
    fn request(path: &str) -> axum::http::request::Builder {
        axum::http::Request::builder()
            .uri(path)
            .header("host", "localhost:4180")
    }

    #[tokio::test]
    async fn wallet_and_workspace_have_separate_policies() {
        let (dir, app) = test_app();
        for filename in ["index.html", "wallet-worker.js", "manifest.webmanifest"] {
            std::fs::write(dir.path().join(filename), filename).unwrap();
        }
        for path in [
            "/",
            "/wallet-worker.js",
            "/manifest.webmanifest",
            "/workspace/",
        ] {
            let res = handle(
                State(app.clone()),
                ConnectInfo("127.0.0.1:4040".parse().unwrap()),
                request(path).body(axum::body::Body::empty()).unwrap(),
            )
            .await;
            assert_eq!(res.status(), 200);
            let csp = res.headers()["content-security-policy"].to_str().unwrap();
            assert!(csp.contains("default-src 'self'"));
            assert_eq!(
                csp.contains("connect-src 'self' https: http://localhost:*; worker-src 'self'"),
                matches!(path, "/" | "/wallet-worker.js")
            );
            assert!(
                res.headers()["permissions-policy"]
                    .to_str()
                    .unwrap()
                    .contains("camera=(self)")
            );
        }
    }

    #[tokio::test]
    async fn edge_preflights_and_posts_are_credential_free() {
        let (_dir, app) = test_app();
        let origin = "http://localhost:5012";
        let info = "/api/edge/info";
        let call = |builder: axum::http::request::Builder| {
            handle(
                State(app.clone()),
                ConnectInfo("127.0.0.1:4040".parse().unwrap()),
                builder.body(axum::body::Body::from("{}")).unwrap(),
            )
        };
        let options = |path: &str| {
            request(path)
                .method("OPTIONS")
                .header("origin", origin)
                .header("access-control-request-method", "POST")
        };
        for action in [
            "info",
            "policy",
            "list",
            "read",
            "start",
            "part",
            "cancel",
            "lease/status",
            "lease/order",
            "lease/pay",
            "lease/grant",
            "lease/revoke",
            "lease/correct",
            "directory/publish",
            "directory/resolve",
            "relay/put",
            "relay/get",
        ] {
            let res = call(
                options(&format!("/api/edge/{action}"))
                    .header("access-control-request-headers", "content-type"),
            )
            .await;
            assert_eq!(res.status(), 204);
            let h = res.headers();
            assert_eq!(h["access-control-allow-origin"], origin);
            assert_eq!(h["access-control-allow-headers"], "Content-Type");
            assert_eq!(h["access-control-allow-methods"], "POST");
            assert!(!h.contains_key("access-control-allow-credentials"));
        }
        let post = |path: &str| {
            request(path)
                .method("POST")
                .header("content-type", "application/json")
        };
        for forbidden in [
            options("/api/edge/relay/post"),
            options("/api/edge/lease/pay/123"),
            options("/api/edge/lease/renew"),
            options("/api/lease/status"),
            post("/api/edge/lease/order").header("cookie", "sid=bad"),
            post("/api/edge/lease/pay").header("payment-signature", "bad"),
            post("/api/edge/lease/grant").header("authorization", "Bearer bad"),
            options("/api/session"),
            options(info).header(
                "access-control-request-headers",
                "content-type, authorization",
            ),
            request(info)
                .method("OPTIONS")
                .header("origin", origin)
                .header("access-control-request-method", "DELETE"),
            post(info).header("origin", "null"),
            post(info).header("origin", ""),
            post(info).header("origin", "https://localhost.evil"),
            post(info).header("origin", "http://third.invalid"),
            post(info).header("cookie", ""),
            post(info).header("x-web5-user", "a"),
            post(info).header("authorization", "Bearer test"),
            post(info).header("payment-signature", "x"),
        ] {
            let res = call(forbidden).await;
            assert_eq!(res.status(), 403);
            assert!(!res.headers().contains_key("access-control-allow-origin"));
        }
        assert_eq!(call(request(info)).await.status(), 405);
        assert_eq!(call(post("/api/edge/info?x=y")).await.status(), 400);
        let native = call(post(info)).await;
        assert_eq!(native.status(), 200);
        assert!(!native.headers().contains_key("access-control-allow-origin"));
        let wallet = call(post(info).header("origin", origin)).await;
        assert_eq!(wallet.status(), 200);
        assert_eq!(wallet.headers()["access-control-allow-origin"], origin);
        assert!(!wallet.headers().contains_key("set-cookie"));
        let body = to_bytes(wallet.into_body(), 16384).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<V>(&body).unwrap()["origin"],
            app.origin
        );
        let denied = call(post("/api/edge/list").header("origin", origin)).await;
        assert!(denied.status().is_client_error());
        assert_eq!(denied.headers()["access-control-allow-origin"], origin);
        assert!(app.store.read().unwrap()["auth"].is_null());
    }

    #[tokio::test]
    async fn edge_reserves_capacity_for_large_inputs_and_replies() {
        let (_dir, app) = test_app();
        let send = |path: &str, body: Vec<u8>| {
            handle(
                State(app.clone()),
                ConnectInfo("127.0.0.1:4040".parse().unwrap()),
                request(path)
                    .method("POST")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body))
                    .unwrap(),
            )
        };
        for (action, slots) in [
            ("list", 6),
            ("lease/pay", 6),
            ("part", 18),
            ("read", 45),
            ("relay/put", 9),
            ("relay/get", 9),
            ("directory/publish", 3),
        ] {
            let _occupied = app.slots.try_acquire_many(257 - slots).unwrap();
            let path = format!("/api/edge/{action}");
            let response = send(&path, br#"{"body":{"ids":[]}}"#.to_vec()).await;
            assert_eq!(response.status(), 503, "{action}");
        }
        for action in ["info", "relay/get"] {
            let path = format!("/api/edge/{action}");
            assert_eq!(send(&path, vec![0; 1024 * 1024 + 1]).await.status(), 413);
        }
    }

    #[tokio::test]
    async fn ingress_and_probes() {
        let (_dir, app) = test_app();
        let call = |builder: axum::http::request::Builder| {
            handle(
                State(app.clone()),
                ConnectInfo("127.0.0.1:4040".parse().unwrap()),
                builder.body(axum::body::Body::from("{}")).unwrap(),
            )
        };
        let ready = call(request("/api/ready")).await;
        assert_eq!(ready.headers()["cache-control"], "no-store");
        assert_eq!(
            call(request("/api/ready").method("POST")).await.status(),
            404
        );
        let session = || {
            request("/api/session")
                .method("POST")
                .header("content-type", "application/json")
        };
        assert_eq!(call(session()).await.status(), 403);
        assert_eq!(
            call(session().header("origin", "https://third.invalid"))
                .await
                .status(),
            403
        );
        assert_eq!(
            call(session().header("origin", &app.origin)).await.status(),
            200
        );
        assert_eq!(
            call(
                session()
                    .header("origin", &app.origin)
                    .header("origin", &app.origin)
            )
            .await
            .status(),
            400
        );
        assert_eq!(call(request("/api/health")).await.status(), 200);
        assert_eq!(call(request("/api/ready")).await.status(), 200);
        let post = |path: &str| {
            request(path)
                .method("POST")
                .header("origin", &app.origin)
                .header("content-type", "application/json")
        };
        let session_token = token(32);
        let cookie = format!("web5-local-4180={session_token}");
        for path in [dwn::BATCH_PATH, dwn::PART_PATH, dwn::READ_PATH] {
            assert_eq!(call(post(path)).await.status(), 401);
            assert_eq!(
                call(post(path).header("cookie", &cookie)).await.status(),
                401
            );
        }
        app.store
            .update(|db| {
                db["auth"] = json!({
                    "users":[{"id":"owner"}],
                    "sessions":[{
                        "hash":hex::encode(sha256(session_token.as_bytes())), "userId":"owner",
                        "profile":"zweb.device/1", "expires":millis()+60000
                    }]
                });
                Ok(())
            })
            .unwrap();
        let read = || post(dwn::READ_PATH).header("cookie", &cookie);
        assert_eq!(
            call(read().header("x-web5-user", "other")).await.status(),
            401
        );
        assert_eq!(
            call(read().header("x-web5-user", "owner")).await.status(),
            422
        );
        assert_eq!(
            call(post(dwn::PART_PATH).header("cookie", &cookie))
                .await
                .status(),
            422
        );
        // A >1 MiB body reaches the command or account check only on the
        // authenticated bulk routes. None of these requests may mutate storage.
        let upload = json!({"write":[b64(&vec![1;500000]),b64(&vec![2;500000])]});
        let part = merge(
            &upload,
            &json!({"transfer":token(32),"cursor":0,"next":null}),
        );
        for (path, body, account, expected) in [
            ("/api/dwn/write", &upload, "owner", 413),
            (dwn::BATCH_PATH, &upload, "owner", 403),
            ("/api/dwn/transfer/start", &part, "owner", 413),
            (dwn::PART_PATH, &part, "other", 401),
        ] {
            let response = handle(
                State(app.clone()),
                ConnectInfo("127.0.0.1:4040".parse().unwrap()),
                post(path)
                    .header("cookie", &cookie)
                    .header("x-web5-user", account)
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), expected);
        }
        assert!(app.store.read().unwrap()["dwn"].is_null());
    }
}
