//! HTTP routes, CORS and the few headers every answer needs.

use crate::account::Accounts;
use crate::crypto::Keys;
use crate::mcp::Mcp;
use crate::oauth::{OAuth, get_only};
use crate::store::Store;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use std::sync::Arc;
use tower_http::compression::CompressionLayer;
use tower_http::compression::CompressionLevel;
use tower_http::compression::predicate::SizeAbove;
use url::{Host, Url};

pub struct App {
    base: String,
    oauth: Arc<OAuth>,
    accounts: Arc<Accounts>,
    mcp: Mcp,
}

impl App {
    /// `base` is the public URL of this server, without a trailing slash.
    pub fn new(base: String, things_endpoint: String, keys: Arc<Keys>, store: Arc<Store>, http: reqwest::Client) -> Self {
        let accounts = Arc::new(Accounts::new(http.clone(), things_endpoint, store.clone()));
        let oauth = Arc::new(OAuth::new(base.clone(), keys, store.clone(), http));
        let mcp = Mcp { base: base.clone(), oauth: oauth.clone(), accounts: accounts.clone(), store };
        Self { base, oauth, accounts, mcp }
    }

    pub fn accounts(&self) -> &Accounts {
        &self.accounts
    }
}

pub fn router(app: Arc<App>) -> Router {
    let gzip = CompressionLayer::new().quality(CompressionLevel::Fastest).compress_when(SizeAbove::new(1024));
    Router::new().fallback(handle).with_state(app).layer(gzip)
}

/// The client for every outgoing request. It trusts the bundled web roots, so
/// the image needs no CA files, and follows no redirects.
pub fn http_client() -> reqwest::Client {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    // ring lacks post-quantum key exchange, but it is already here for AES-GCM
    // and keeps the binary small.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(std::time::Duration::from_secs(10))
        // Idle instances get no CPU, so connections die unnoticed: drop them early.
        .pool_idle_timeout(std::time::Duration::from_secs(20))
        .build()
        .expect("the HTTP client configuration is valid")
}

fn response(status: StatusCode, content_type: &'static str, body: impl Into<Body>) -> Response {
    let mut r = Response::new(body.into());
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    r
}

pub fn json_response(status: StatusCode, body: String) -> Response {
    response(status, "application/json", body)
}

/// A page that takes or follows a password: never cached, framed or leaked in a referrer.
pub fn html(body: String) -> Response {
    let mut r = response(StatusCode::OK, "text/html; charset=utf-8", body);
    for (k, v) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        r.headers_mut().insert(k, HeaderValue::from_static(v));
    }
    r
}

pub fn method_not_allowed() -> Response {
    response(StatusCode::METHOD_NOT_ALLOWED, "text/plain; charset=utf-8", "Method not allowed\n")
}

fn not_found() -> Response {
    response(StatusCode::NOT_FOUND, "text/plain; charset=utf-8", "404 page not found\n")
}

/// Browsers may call the endpoint from any secure site: requests carry their own
/// token, never cookies. Plain http is only accepted from this computer, which
/// stops DNS rebinding.
fn origin_allowed(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else { return true };
    let Some(u) = origin.to_str().ok().and_then(|o| Url::parse(o).ok()) else { return false };
    match u.scheme() {
        "http" => match u.host() {
            Some(Host::Domain(d)) => d == "localhost" || d.ends_with(".localhost"),
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => true,
    }
}

const ALLOWED_HEADERS: &str = "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Mcp-Session-Id, Last-Event-ID";

async fn handle(State(app): State<Arc<App>>, req: Request) -> Response {
    let path = req.uri().path().to_owned();
    let cross_origin = matches!(path.as_str(), "/mcp" | "/token" | "/register") || path.starts_with("/.well-known/");
    let mut r = if cross_origin && req.method() == Method::OPTIONS {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::NO_CONTENT;
        for (k, v) in [
            (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, ALLOWED_HEADERS),
            (header::ACCESS_CONTROL_MAX_AGE, "86400"),
        ] {
            r.headers_mut().insert(k, HeaderValue::from_static(v));
        }
        r
    } else {
        route(&app, &path, req).await
    };
    if cross_origin {
        r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        r.headers_mut().insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue::from_static("WWW-Authenticate"));
    }
    r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    r
}

async fn route(app: &App, path: &str, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    // hyper leaves out the body when it answers a HEAD request.
    let method = if parts.method == Method::HEAD { Method::GET } else { parts.method };
    let limit = if path == "/mcp" { 4 << 20 } else { 16 << 10 };
    let body = match path {
        "/mcp" | "/register" | "/authorize" | "/token" if method == Method::POST => match to_bytes(body, limit).await {
            Ok(b) => b,
            Err(_) => return response(StatusCode::PAYLOAD_TOO_LARGE, "text/plain; charset=utf-8", "Request body is too large\n"),
        },
        _ => Default::default(),
    };
    let headers = &parts.headers;
    let base = &app.base;
    match path {
        "/" => get_only(&method, || response(StatusCode::OK, "text/plain; charset=utf-8", format!("Things Cloud MCP. MCP endpoint: {base}/mcp\n"))),
        "/mcp" if method != Method::POST => method_not_allowed(),
        "/mcp" if !origin_allowed(headers) => response(StatusCode::FORBIDDEN, "text/plain; charset=utf-8", "Origin not allowed\n"),
        "/mcp" => app.mcp.post(headers, &body).await,
        "/.well-known/oauth-protected-resource" => get_only(&method, || app.oauth.protected_resource(base)),
        "/.well-known/oauth-protected-resource/mcp" => get_only(&method, || app.oauth.protected_resource(&format!("{base}/mcp"))),
        "/.well-known/oauth-authorization-server" | "/.well-known/oauth-authorization-server/mcp" => get_only(&method, || app.oauth.authorization_server()),
        "/register" | "/token" if method != Method::POST => method_not_allowed(),
        "/register" => app.oauth.register(&body).await,
        "/token" => app.oauth.token(headers, &body).await,
        "/authorize" if matches!(method, Method::GET | Method::POST) => {
            app.oauth.authorize(&app.accounts, &method, parts.uri.query().unwrap_or(""), &body).await
        }
        "/authorize" => method_not_allowed(),
        _ => match path.strip_prefix("/d/") {
            Some(id) if method == Method::GET => match app.mcp.shared_diagnosis(id).await {
                Some(report) => response(StatusCode::OK, "application/json; charset=utf-8", report),
                None => not_found(),
            },
            _ => not_found(),
        },
    }
}
