use crate::{
    auth, common::*, custody, dcx, dwn, federation, founding, identity, machine, openid,
    organization, suggest, vault, witness,
};
use axum::{
    body::to_bytes,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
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
    let file = if path == "/" {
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

async fn route(app: &App, ip: String, req: axum::extract::Request) -> Result<Response> {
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
    check(
        !headers.contains_key("origin") || origin == app.origin,
        403,
        "Untrusted origin",
    )?;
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
        get || wire || agent || origin == app.origin,
        403,
        "Untrusted origin",
    )?;
    // Charge the request pool for the full wire budget. Only authenticated
    // batches and parts may send 32 MiB of ciphertext plus base64 and JSON.
    const BATCH_MIB: u32 = 45;
    let bulk = matches!(path, dwn::BATCH_PATH | dwn::PART_PATH);
    let mib = if bulk { BATCH_MIB } else { 1 };
    let permit = app
        .slots
        .clone()
        .try_acquire_many_owned(mib)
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
        let deadline = Duration::from_secs(if bulk { 90 } else { 30 });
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
        let _read_permit = if r.path == dwn::READ_PATH && r.input.get("ids").is_some() {
            Some(
                slots
                    .try_acquire_many_owned(BATCH_MIB - 1)
                    .map_err(|_| err(503, "Server busy"))?,
            )
        } else {
            None
        };
        let result = if get && r.path.starts_with("/api/market/") {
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
    let mut res = route(&app, addr.ip().to_string(), req)
        .await
        .unwrap_or_else(error_response);
    for (k,v) in [
        ("cache-control","no-store"),("x-content-type-options","nosniff"),("cross-origin-resource-policy","same-origin"),("referrer-policy","no-referrer"),
        ("permissions-policy","publickey-credentials-create=(self), publickey-credentials-get=(self)"),
        ("content-security-policy","default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    ]{res.headers_mut().insert(k,HeaderValue::from_static(v));}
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
            .map_err(|e| err(500, format!("Cannot bind wallet listener: {e}")))?;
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
        println!("Zweb wallet at {origin}");
        let result = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown())
        .await;
        maintenance.abort();
        result.map_err(|_| err(500, "Wallet listener failed"))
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
        assert_eq!(asset("/").unwrap().0, "index.html");
        assert!(asset("/assets/one-1.woff2").is_ok());
        for bad in [
            "/assets/../key.js",
            "/.env.js",
            "/assets/%2e.js",
            "/api/secrets.json",
        ] {
            assert!(asset(bad).is_err())
        }
    }
    #[tokio::test]
    async fn ingress_and_probes() {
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
        let request = |path: &str| {
            axum::http::Request::builder()
                .uri(path)
                .header("host", "localhost:4180")
        };
        let call = |builder: axum::http::request::Builder| {
            handle(
                State(app.clone()),
                ConnectInfo("127.0.0.1:4040".parse().unwrap()),
                builder.body(axum::body::Body::from("{}")).unwrap(),
            )
        };
        let ready = call(request("/api/ready")).await;
        assert_eq!(ready.headers()["cache-control"], "no-store");
        assert_eq!(call(request("/api/ready").method("POST")).await.status(), 404);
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
