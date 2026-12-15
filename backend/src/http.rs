use crate::{
    auth, common::*, custody, dcx, federation, founding, identity, machine, openid, organization,
    suggest, vault, witness,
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
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{task::spawn_blocking, time::timeout};

struct App {
    network: Option<crate::network::Network>,
    store: Store,
    origin: String,
    host: String,
    data_dir: PathBuf,
    dist: PathBuf,
    secret: Option<Vec<u8>>,
    start: Instant,
    metrics: Mutex<Metrics>,
    ready: tokio::sync::Mutex<Option<(Instant, bool)>>,
    slots: Arc<tokio::sync::Semaphore>,
}

const LIMITS: [f64; 10] = [0.01, 0.05, 0.1, 0.25, 0.5, 1., 2., 5., 10., 30.];
#[derive(Default)]
struct Metrics {
    inflight: usize,
    counts: [u64; 6],
    buckets: [u64; 10],
    seconds: f64,
}

struct Observation<'a> {
    app: &'a App,
    start: Instant,
    class: usize,
}
impl Drop for Observation<'_> {
    fn drop(&mut self) {
        let elapsed = self.start.elapsed().as_secs_f64();
        let mut m = self.app.metrics.lock().unwrap();
        m.inflight -= 1;
        m.seconds += elapsed;
        m.counts[self.class] += 1;
        for (i, v) in LIMITS.iter().enumerate() {
            if elapsed <= *v {
                m.buckets[i] += 1
            }
        }
    }
}

fn render_metrics(app: &App, ok: bool) -> String {
    let m = app.metrics.lock().unwrap();
    let total = m.counts.iter().sum::<u64>();
    let mut out=format!("# TYPE web5_ready gauge\nweb5_ready {}\n# TYPE web5_http_inflight gauge\nweb5_http_inflight {}\n# TYPE web5_http_responses_total counter\n",u8::from(ok),m.inflight);
    for (label, n) in ["1xx", "2xx", "3xx", "4xx", "5xx", "aborted"]
        .iter()
        .zip(m.counts)
    {
        out += &format!("web5_http_responses_total{{class=\"{label}\"}} {n}\n");
    }
    out += "# TYPE web5_http_duration_seconds histogram\n";
    for (limit, n) in LIMITS.iter().zip(m.buckets) {
        out += &format!("web5_http_duration_seconds_bucket{{le=\"{limit}\"}} {n}\n");
    }
    out+=&format!("web5_http_duration_seconds_bucket{{le=\"+Inf\"}} {total}\nweb5_http_duration_seconds_count {total}\nweb5_http_duration_seconds_sum {}\n# TYPE web5_process_uptime_seconds gauge\nweb5_process_uptime_seconds {}\n",m.seconds,app.start.elapsed().as_secs());
    if let Some(kib) = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
    {
        out+=&format!("# TYPE web5_process_resident_memory_bytes gauge\nweb5_process_resident_memory_bytes {}\n",kib*1024);
    }
    out
}

fn probe(store: Store) -> Result<()> {
    check(
        store.read()?["profile"] == "web5-wallet/1",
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
    if !expected.is_empty() {
        check(
            auth::session(&r.store.read()?, r)["id"] == expected,
            401,
            "Account changed. Reload.",
        )?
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
    let fields = if path == "/api/org/join" {
        json!({"tokenHash":hash(&r.input["token"])})
    } else {
        r.input.clone()
    };
    r.digest = hash(&json!(["web5.command.v1", path, fields]));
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
        Some("dwn") => crate::dwn::handle(r),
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
        return Ok(Json(json!({"profile":"web5-wallet/1"})).into_response());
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
    if matches!(path, "/api/ready" | "/metrics") {
        let scrape = path == "/metrics";
        check(
            method == Method::GET
                && (!scrape
                    || app.secret.as_ref().is_some_and(|s| {
                        bool::from(s.ct_eq(&sha256(
                            headers.get("authorization").map_or(&[], |h| h.as_bytes()),
                        )))
                    })),
            404,
            "Not found",
        )?;
        let ok = ready(app).await;
        return Ok(if scrape {
            (
                [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
                render_metrics(app, ok),
            )
                .into_response()
        } else {
            (
                if ok {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                },
                Json(json!({"ready":ok})),
            )
                .into_response()
        });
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
    let permit = app
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| err(503, "Server busy"))?;
    let input = if get {
        json!({})
    } else {
        let bytes = timeout(Duration::from_secs(30), to_bytes(body, 1048576))
            .await
            .map_err(|_| err(408, "Request timed out"))?
            .map_err(|_| err(413, "Request exceeds 1 MiB"))?;
        decode(one(&headers, "content-type")?, path, &bytes)?
    };
    let mut r = Request {
        path: path.into(),
        input,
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
    let network = app.network.clone();
    spawn_blocking(move || {
        let _permit = permit;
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
    let mut observation = if matches!(req.uri().path(), "/metrics" | "/api/ready") {
        None
    } else {
        app.metrics.lock().unwrap().inflight += 1;
        Some(Observation {
            app: &app,
            start: Instant::now(),
            class: 5,
        })
    };
    let mut res = route(&app, addr.ip().to_string(), req)
        .await
        .unwrap_or_else(error_response);
    if let Some(obs) = observation.as_mut() {
        obs.class = usize::from(res.status().as_u16() / 100 - 1).min(5);
    }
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
    let secret = env::var("WEB5_METRICS_TOKEN")
        .ok()
        .filter(|v| {
            (32..=256).contains(&v.len())
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        })
        .map(|v| sha256(format!("Bearer {v}").as_bytes()));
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
            secret,
            start: Instant::now(),
            metrics: Mutex::default(),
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
                *db = json!({"profile":"web5-wallet/1"});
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
            secret: Some(sha256(b"Bearer test")),
            start: Instant::now(),
            metrics: Mutex::default(),
            ready: tokio::sync::Mutex::new(Some((Instant::now(), true))),
            slots: Arc::new(tokio::sync::Semaphore::new(5)),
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
        let hidden = call(request("/metrics")).await;
        assert_eq!(hidden.status(), 404);
        assert_eq!(hidden.headers()["cache-control"], "no-store");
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
        let scrape = call(request("/metrics").header("authorization", "Bearer test")).await;
        assert_eq!(scrape.status(), 200);
        let data = to_bytes(scrape.into_body(), 8192).await.unwrap();
        let text = std::str::from_utf8(&data).unwrap();
        assert!(text.contains("web5_http_responses_total{class=\"4xx\"} 3"));
        assert!(text.contains("web5_http_inflight 0"));
        assert!(!text.contains("third.invalid"));
    }
}
