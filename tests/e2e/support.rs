//! A fake Things Cloud, a fake Cloud Storage and a client for the real server.

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::Response;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use things_cloud_mcp::crypto::{Keys, b64url};
use things_cloud_mcp::http::{App, http_client, router};
use things_cloud_mcp::store::Store;

pub const AREA: &str = "5Wh9sPuMRdTL8rpYD8vyJn";
pub const TASK: &str = "7Qv2TRwMVQcbUH4xtZk3qS";
pub const EMAIL: &str = "a@b.c";
/// Longer than the server's sync debounce.
pub const STALE: Duration = Duration::from_millis(2100);

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as f64 / 1000.0
}

pub fn task(title: &str, extra: Value) -> Value {
    let mut p = json!({ "tt": title, "tp": 0, "ss": 0, "st": 1, "ix": 0, "cd": now() - 100.0, "md": now() - 100.0, "tr": false, "ar": [], "pr": [], "agr": [], "tg": [] });
    p.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    p
}

pub async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

fn reply(status: u16, body: impl Into<Body>) -> Response {
    let mut r = Response::new(body.into());
    *r.status_mut() = StatusCode::from_u16(status).unwrap();
    r
}

// ---------------------------------------------------------------------------
// Things Cloud
// ---------------------------------------------------------------------------

/// What happens to the next commit.
#[derive(Clone, Copy, PartialEq)]
pub enum Next {
    Accept,
    /// Another device commits first: 409.
    Conflict,
    /// Recorded, but the connection drops before the answer.
    DropAfter,
    /// Not recorded, and the connection drops.
    DropBefore,
}

pub struct Cloud {
    pub history: String,
    pub maps: Vec<Value>,
    pub posts: usize,
    pub next: Next,
    pub throttle: bool,
    /// Overrides current-item-index.
    pub head: Option<i64>,
    /// start-index of every items request.
    pub reads: Vec<i64>,
    pub verified: usize,
    pub page: usize,
}

#[derive(Clone)]
pub struct Things {
    pub url: String,
    cloud: Arc<Mutex<Cloud>>,
}

impl Things {
    pub async fn start() -> Self {
        let cloud = Cloud {
            history: "test-history".into(),
            maps: vec![
                json!({ AREA: { "t": 0, "e": "Area3", "p": { "tt": "Work", "ix": 0 } } }),
                json!({ TASK: { "t": 0, "e": "Task6", "p": task("Write report", json!({ "ar": [AREA] })) } }),
                json!({ "S1": { "t": 1, "e": "Settings5", "p": { "anything": true } } }),
            ],
            posts: 0,
            next: Next::Accept,
            throttle: false,
            head: None,
            reads: vec![],
            verified: 0,
            page: 2,
        };
        let cloud = Arc::new(Mutex::new(cloud));
        let url = serve(Router::new().fallback(things).with_state(cloud.clone())).await;
        Self { url, cloud }
    }

    pub fn lock(&self) -> MutexGuard<'_, Cloud> {
        self.cloud.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn push(&self, uuid: &str, t: i64, e: &str, p: Value) {
        self.lock().maps.push(json!({ uuid: { "t": t, "e": e, "p": p } }));
    }
}

async fn things(State(cloud): State<Arc<Mutex<Cloud>>>, req: Request) -> Response {
    let path = req.uri().path().to_owned();
    let start = req.uri().query().and_then(|q| q.split('&').find_map(|p| p.strip_prefix("start-index="))).and_then(|v| v.parse().ok()).unwrap_or(0);
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let method = req.method().clone();
    let body = to_bytes(req.into_body(), usize::MAX).await.unwrap();
    let mut c = cloud.lock().unwrap_or_else(|e| e.into_inner());
    let ok = |v: Value| reply(200, v.to_string());
    if path.starts_with("/version/1/account/") {
        if path.ends_with("/own-history-keys") {
            return ok(json!([c.history]));
        }
        c.verified += 1;
        // Things Cloud answers 404, not 401, for an email it does not know.
        if path.contains("unknown") {
            return reply(404, "{}");
        }
        return match auth.as_str() {
            "Password pw" | "Password new-pw" => ok(json!({ "status": "SYAccountStatusActive", "history-key": c.history, "email": EMAIL })),
            _ => reply(401, "{}"),
        };
    }
    let base = format!("/version/1/history/{}", c.history);
    match path.strip_prefix(&base) {
        Some("") => ok(json!({ "latest-server-index": c.maps.len(), "latest-schema-version": 301 })),
        Some("/items") => {
            if std::mem::take(&mut c.throttle) {
                let mut r = reply(429, "{}");
                r.headers_mut().insert("Retry-After", "1".parse().unwrap());
                return r;
            }
            c.reads.push(start);
            let items: Vec<_> = c.maps.iter().skip(start as usize).take(c.page).collect();
            ok(json!({ "items": items, "current-item-index": c.head.unwrap_or(c.maps.len() as i64), "schema": 301 }))
        }
        Some("/commit") if method == Method::POST => {
            c.posts += 1;
            let commit: Value = serde_json::from_slice(&body).unwrap();
            match std::mem::replace(&mut c.next, Next::Accept) {
                Next::Conflict => {
                    c.maps.push(json!({ TASK: { "t": 1, "e": "Task6", "p": { "md": now() } } }));
                    return reply(409, "{}");
                }
                Next::DropBefore => panic!("the fake drops this connection"),
                Next::DropAfter => {
                    c.maps.push(commit);
                    panic!("the fake drops this connection");
                }
                Next::Accept => c.maps.push(commit),
            }
            ok(json!({ "server-head-index": c.maps.len() }))
        }
        _ => reply(404, "{}"),
    }
}

// ---------------------------------------------------------------------------
// Cloud Storage
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct Bucket {
    pub objects: BTreeMap<String, (Bytes, i64)>,
    pub tokens: usize,
    pub gets: usize,
    pub puts: usize,
    generation: i64,
    /// Answer this many requests with 503 first.
    pub failures: usize,
}

#[derive(Clone)]
pub struct Gcs {
    pub url: String,
    bucket: Arc<Mutex<Bucket>>,
}

impl Gcs {
    pub async fn start() -> Self {
        let bucket = Arc::new(Mutex::new(Bucket::default()));
        let url = serve(Router::new().fallback(gcs).with_state(bucket.clone())).await;
        Self { url, bucket }
    }

    pub fn lock(&self) -> MutexGuard<'_, Bucket> {
        self.bucket.lock().unwrap()
    }

    /// The names of the stored objects under a prefix.
    pub fn names(&self, prefix: &str) -> Vec<String> {
        self.lock().objects.keys().filter(|k| k.starts_with(prefix)).cloned().collect()
    }
}

async fn gcs(State(bucket): State<Arc<Mutex<Bucket>>>, req: Request) -> Response {
    let u = url::Url::parse(&format!("http://x{}", req.uri())).unwrap();
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let (method, headers) = (req.method().clone(), req.headers().clone());
    let body = to_bytes(req.into_body(), usize::MAX).await.unwrap();
    let mut b = bucket.lock().unwrap();
    if u.path().starts_with("/computeMetadata/") {
        assert_eq!(headers["metadata-flavor"], "Google");
        b.tokens += 1;
        return reply(200, r#"{"access_token":"tok","expires_in":3599,"token_type":"Bearer"}"#);
    }
    assert_eq!(headers["authorization"], "Bearer tok");
    if b.failures > 0 {
        b.failures -= 1;
        return reply(503, "");
    }
    let expected: Option<i64> = q.get("ifGenerationMatch").map(|g| g.parse().unwrap());
    if u.path() == "/upload/storage/v1/b/bucket/o" {
        assert_eq!((method, q["uploadType"].as_str()), (Method::POST, "media"));
        let name = q["name"].clone();
        if expected.is_some_and(|e| e != b.objects.get(&name).map_or(0, |o| o.1)) {
            return reply(412, "");
        }
        b.puts += 1;
        b.generation += 1;
        let generation = b.generation;
        b.objects.insert(name, (body, generation));
        return reply(200, "{}");
    }
    let name = u.path().strip_prefix("/storage/v1/b/bucket/o/").expect("an object path");
    let name = percent_encoding::percent_decode_str(name).decode_utf8().unwrap().into_owned();
    let Some((data, generation)) = b.objects.get(&name).cloned() else { return reply(404, "") };
    if method == Method::DELETE {
        if expected.is_some_and(|e| e != generation) {
            return reply(412, "");
        }
        b.objects.remove(&name);
        return reply(204, "");
    }
    assert_eq!(q["alt"], "media");
    b.gets += 1;
    let mut r = reply(200, data);
    r.headers_mut().insert("x-goog-generation", generation.into());
    r
}

// ---------------------------------------------------------------------------
// The server under test
// ---------------------------------------------------------------------------

pub struct Server {
    pub url: String,
    pub app: Arc<App>,
    pub http: reqwest::Client,
}

pub fn basic(password: &str) -> String {
    use base64::Engine;
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{EMAIL}:{password}")))
}

impl Server {
    pub async fn start(things: &Things, gcs: &Gcs) -> Self {
        let keys = Arc::new(Keys::new(&b64url(&[7; 32]), &"s".repeat(40)).unwrap());
        let store = Arc::new(Store::gcs(http_client(), "bucket", &gcs.url, &gcs.url, keys.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Arc::new(App::new(url.clone(), things.url.clone(), keys, store, http_client()));
        let routes = router(app.clone());
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        Self { url, app, http: http_client() }
    }

    pub async fn rpc(&self, auth: &str, headers: &[(&str, &str)], body: &str) -> (u16, Value) {
        let mut req = self.http.post(format!("{}/mcp", self.url)).header("Authorization", auth).body(body.to_owned());
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let r = req.send().await.unwrap();
        let status = r.status().as_u16();
        (status, serde_json::from_slice(&r.bytes().await.unwrap()).unwrap_or(Value::Null))
    }

    /// Calls a tool: its data, or its error message.
    pub async fn call_as(&self, auth: &str, name: &str, args: Value) -> Result<Value, String> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } });
        let (status, v) = self.rpc(auth, &[], &body.to_string()).await;
        assert_eq!(status, 200, "{v}");
        let result = &v["result"];
        let text = result["content"][0]["text"].as_str().unwrap();
        if result["isError"] == true {
            return Err(text.into());
        }
        let data = result["structuredContent"]["data"].clone();
        assert_eq!(text, data.to_string(), "the text is the same data as compact JSON");
        Ok(data)
    }

    pub async fn call(&self, name: &str, args: Value) -> Result<Value, String> {
        self.call_as(&basic("pw"), name, args).await
    }
}

pub async fn setup() -> (Things, Gcs, Server) {
    let (things, gcs) = (Things::start().await, Gcs::start().await);
    let server = Server::start(&things, &gcs).await;
    (things, gcs, server)
}

/// A field of every element, sorted.
pub fn sorted(v: &Value, field: &str) -> Vec<String> {
    let mut l: Vec<String> = v.as_array().unwrap().iter().map(|x| x[field].as_str().unwrap().to_owned()).collect();
    l.sort();
    l
}

pub fn only_entry(v: &Value) -> (String, Value) {
    let m: &Map<String, Value> = v.as_object().unwrap();
    assert_eq!(m.len(), 1);
    m.iter().next().map(|(k, v)| (k.clone(), v.clone())).unwrap()
}
