//! The stateless MCP endpoint: JSON-RPC over POST /mcp with JSON answers.
//!
//! Two protocol styles are served. Versions up to 2025-11-25 start with
//! `initialize`. From 2026-07-28 on every request names its version in `_meta`
//! and mirrors its routing fields in HTTP headers, and `server/discover` takes
//! the place of the handshake.

use crate::account::{self, Accounts, ToolResult};
use crate::crypto::random;
use crate::http::json_response;
use crate::oauth::{AuthError, OAuth, SCOPE, auth_param, parse_basic};
use crate::store::Store;
use crate::tools::{self, Args, DEFINITIONS, Tool};
use crate::util::now_sec;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

const LEGACY: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const DEFAULT_LEGACY: &str = "2025-06-18";
const MODERN: &str = "2026-07-28";
const MAX_BATCH: usize = 50;
const DIAGNOSIS_TTL: i64 = 7 * 86_400;

const INSTRUCTIONS: &str = "Things Cloud MCP server for managing Things 3 tasks, projects, areas, and tags. \
Use things_find_tasks with filters (area, project, status, tag) to find tasks, and things_overview for a quick summary. \
Use things_edit_item to modify a task or project's title, notes, dates, tags, or status \
(status=completed to complete, status=canceled to cancel), and to move items between projects and areas. \
Use things_create_task, things_create_project, things_create_area, or things_create_tag to create new items. \
All changes sync to Things 3 apps (Mac, iPhone, iPad) in real-time via Things Cloud.";

/// The members every 2026-07-28 result ends with.
static COMPLETE: LazyLock<String> = LazyLock::new(|| format!(r#""resultType":"complete","_meta":{{"io.modelcontextprotocol/serverInfo":{}}}"#, server_info()));
static TOOLS_LIST: LazyLock<String> = LazyLock::new(|| format!(r#"{{"tools":{}}}"#, *DEFINITIONS));
static TOOLS_LIST_MODERN: LazyLock<String> = LazyLock::new(|| format!(r#"{{"tools":{},"ttlMs":3600000,"cacheScope":"public",{}}}"#, *DEFINITIONS, *COMPLETE));
static DISCOVER: LazyLock<String> = LazyLock::new(|| {
    let versions = json!(std::iter::once(MODERN).chain(LEGACY.into_iter().rev()).collect::<Vec<_>>());
    let instructions = json!(INSTRUCTIONS);
    format!(
        r#"{{"supportedVersions":{versions},"capabilities":{{"tools":{{}}}},"instructions":{instructions},"ttlMs":3600000,"cacheScope":"public",{}}}"#,
        *COMPLETE
    )
});

fn server_info() -> Value {
    json!({ "name": "Things Cloud MCP", "version": env!("CARGO_PKG_VERSION") })
}

pub struct Mcp {
    pub base: String,
    pub oauth: Arc<OAuth>,
    pub accounts: Arc<Accounts>,
    pub store: Arc<Store>,
}

#[derive(Deserialize)]
struct Message<'a> {
    #[serde(default)]
    jsonrpc: Value,
    /// Echoed exactly as sent. None for a notification.
    #[serde(borrow, default)]
    id: Option<&'a RawValue>,
    #[serde(default)]
    method: Value,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize, Deserialize)]
struct Diagnosis {
    created: i64,
    report: String,
}

/// One JSON-RPC answer. None means the message was a notification.
type Answer = Option<(StatusCode, String)>;

fn success(id: &str, result: &str) -> Answer {
    Some((StatusCode::OK, format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#)))
}

fn error(status: StatusCode, id: &str, code: i32, message: &str, data: Option<Value>) -> Answer {
    let mut e = json!({ "code": code, "message": message });
    if let Some(d) = data {
        e["data"] = d;
    }
    Some((status, format!(r#"{{"jsonrpc":"2.0","id":{id},"error":{e}}}"#)))
}

const BAD: StatusCode = StatusCode::BAD_REQUEST;

struct Identity {
    email: String,
    /// Known already for Basic; read from storage for Bearer.
    password: Option<String>,
}

impl Mcp {
    pub async fn post(&self, headers: &HeaderMap, body: &[u8]) -> Response {
        let Some(auth) = headers.get(header::AUTHORIZATION) else { return self.unauthorized(None) };
        let who = match self.identify(auth.to_str().unwrap_or("")) {
            Ok(w) => w,
            Err(why) => return self.unauthorized(Some(why)),
        };
        let first = body.iter().find(|b| !b.is_ascii_whitespace());
        let raw = serde_json::from_slice::<&RawValue>(body).ok();

        // The password is needed even where no tool runs: a token whose
        // credential is gone must be refused. Load the graph alongside it.
        let is_call = mentions_tool_call(body);
        let password = match &who.password {
            Some(p) => Ok(p.clone()),
            None if is_call => tokio::join!(self.oauth.password(&who.email), self.accounts.preload(&who.email)).0,
            None => self.oauth.password(&who.email).await,
        };
        let password = match password {
            Ok(p) => p,
            Err(AuthError::Denied(why)) => return self.unauthorized(Some(why)),
            Err(AuthError::Unavailable(e)) => {
                eprintln!("mcp: {e}");
                let (status, body) =
                    error(StatusCode::SERVICE_UNAVAILABLE, "null", -32603, "Storage is temporarily unavailable, try again", None).expect("an error answers");
                return json_response(status, body);
            }
        };

        let Some(raw) = raw else { return respond(error(BAD, "null", -32700, "Parse error", None)) };
        if first != Some(&b'[') {
            return respond(self.message(headers, &who.email, &password, raw.get()).await);
        }
        // A batch (2025-03-26). Its messages run in order.
        let batch: Vec<&RawValue> = serde_json::from_str(raw.get()).unwrap_or_default();
        if batch.is_empty() || batch.len() > MAX_BATCH {
            return respond(error(BAD, "null", -32600, "Invalid Request", None));
        }
        let mut answers = Vec::new();
        for m in batch {
            answers.extend(self.message(headers, &who.email, &password, m.get()).await.map(|(_, body)| body));
        }
        respond((!answers.is_empty()).then(|| (StatusCode::OK, format!("[{}]", answers.join(",")))))
    }

    fn unauthorized(&self, why: Option<&str>) -> Response {
        let mut challenge = format!(r#"Bearer resource_metadata="{}/.well-known/oauth-protected-resource/mcp", scope="{SCOPE}""#, self.base);
        if let Some(why) = why {
            challenge += &format!(r#", error="invalid_token", error_description="{why}""#);
        }
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::try_from(challenge).expect("the challenge is plain ASCII"));
        r
    }

    fn identify(&self, auth: &str) -> Result<Identity, &'static str> {
        if let Some(param) = auth_param(auth, "Basic") {
            let (email, password) = parse_basic(param).ok_or("malformed basic credentials")?;
            return Ok(Identity { email, password: Some(password) });
        }
        if let Some(token) = auth_param(auth, "Bearer") {
            let email = self.oauth.verify_bearer(token).ok_or("invalid or expired token")?;
            return Ok(Identity { email, password: None });
        }
        Err("unsupported authorization scheme")
    }

    async fn message(&self, headers: &HeaderMap, email: &str, password: &str, raw: &str) -> Answer {
        // Only an object is a message; serde would also accept an array.
        let parsed = if raw.starts_with('{') { serde_json::from_str::<Message>(raw).ok() } else { None };
        let Some(m) = parsed else { return error(BAD, "null", -32600, "Invalid Request", None) };
        let id = m.id.map_or("null", RawValue::get);
        let (Some("2.0"), Some(method)) = (m.jsonrpc.as_str(), m.method.as_str()) else { return error(BAD, id, -32600, "Invalid Request", None) };
        m.id?;
        let modern = match negotiate(headers, method, &m.params) {
            Ok(modern) => modern,
            Err(e) => return error(BAD, id, e.code, &e.message, e.data),
        };
        match method {
            "tools/list" => success(id, if modern { &TOOLS_LIST_MODERN } else { &TOOLS_LIST }),
            "tools/call" => {
                let name = m.params.get("name").and_then(Value::as_str).unwrap_or("");
                let Some(tool) = tools::find(name) else {
                    return error(StatusCode::OK, id, -32602, &format!("tool '{name}' not found: tool not found"), None);
                };
                let args = match m.params {
                    Value::Object(ref p) => p.get("arguments").and_then(Value::as_object).cloned().unwrap_or_default(),
                    _ => Args::new(),
                };
                let result = self.call(name, tool, args, email, password).await;
                success(id, &tool_result(&result, modern))
            }
            "server/discover" if modern => success(id, &DISCOVER),
            "ping" if !modern => success(id, "{}"),
            "initialize" if !modern => {
                let requested = m.params.get("protocolVersion").and_then(Value::as_str);
                let version = requested.filter(|v| LEGACY.contains(v)).unwrap_or(DEFAULT_LEGACY);
                let r = json!({ "protocolVersion": version, "capabilities": { "tools": {} }, "serverInfo": server_info(), "instructions": INSTRUCTIONS });
                success(id, &r.to_string())
            }
            _ => error(if modern { StatusCode::NOT_FOUND } else { StatusCode::OK }, id, -32601, "Method not found", None),
        }
    }

    async fn call(&self, name: &str, tool: Tool, args: Args, email: &str, password: &str) -> ToolResult {
        let started = Instant::now();
        let mut result = account::run(self.accounts.clone(), email.to_owned(), password.to_owned(), tool, args).await;
        if result.as_ref().is_err_and(|e| e.starts_with("login:")) {
            self.oauth.forget_credential(email);
        }
        if let (Tool::Diagnose, Ok(report)) = (tool, &result) {
            result = Ok(self.share(report).await);
        }
        let outcome = if result.is_ok() { "ok" } else { "error" };
        println!("perf {name} {outcome} bytes={} total={}ms", result.as_ref().map_or(0, String::len), started.elapsed().as_millis());
        result
    }

    /// Stores a diagnosis for a week and adds its link.
    async fn share(&self, report: &str) -> String {
        let id = uuid_v4();
        let saved = self.store.put_json(&format!("diagnoses/{id}"), &Diagnosis { created: now_sec(), report: report.into() }, None).await;
        match (saved, report.strip_suffix('}')) {
            (Ok(_), Some(open)) => format!(r#"{open},"shareUrl":{}}}"#, json!(format!("{}/d/{id}", self.base))),
            _ => report.to_owned(),
        }
    }

    pub async fn shared_diagnosis(&self, id: &str) -> Option<String> {
        let dashes = [8, 13, 18, 23];
        let valid = id.len() == 36 && id.bytes().enumerate().all(|(i, b)| if dashes.contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() });
        if !valid {
            return None;
        }
        let found = self.store.get_json::<Diagnosis>(&format!("diagnoses/{}", id.to_lowercase())).await;
        found.ok().flatten().map(|(d, _)| d).filter(|d| now_sec() - d.created <= DIAGNOSIS_TTL).map(|d| d.report)
    }
}

fn respond(answer: Answer) -> Response {
    match answer {
        Some((status, body)) => json_response(status, body),
        None => {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::ACCEPTED;
            r
        }
    }
}

fn uuid_v4() -> String {
    let mut b: [u8; 16] = random();
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

fn tool_result(r: &ToolResult, modern: bool) -> String {
    let (text, rest) = match r {
        // The text is the same data as structuredContent, as compact JSON.
        Ok(data) => (data, format!(r#""structuredContent":{{"data":{data}}}"#)),
        Err(e) => (e, r#""isError":true"#.to_owned()),
    };
    let text = serde_json::to_string(text).expect("a string is valid JSON");
    let tail = if modern { format!(",{}", *COMPLETE) } else { String::new() };
    format!(r#"{{"content":[{{"type":"text","text":{text}}}],{rest}{tail}}}"#)
}

// ---------------------------------------------------------------------------
// Protocol version 2026-07-28
// ---------------------------------------------------------------------------

struct Rejected {
    code: i32,
    message: String,
    data: Option<Value>,
}

fn rejected(code: i32, message: impl Into<String>) -> Rejected {
    Rejected { code, message: message.into(), data: None }
}

/// Header values that are not plain ASCII arrive as `=?base64?...?=`.
fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let v = headers.get(name)?.to_str().ok()?.trim();
    match v.strip_prefix("=?base64?").and_then(|v| v.strip_suffix("?=")) {
        Some(b) => String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b).ok()?).ok(),
        None => Some(v.to_owned()),
    }
}

/// Whether the request uses the 2026-07-28 style, after checking that its
/// headers and body agree.
fn negotiate(headers: &HeaderMap, method: &str, params: &Value) -> Result<bool, Rejected> {
    let meta = params.get("_meta");
    let field = |k: &str| meta.and_then(|m| m.get(format!("io.modelcontextprotocol/{k}")));
    let in_body = field("protocolVersion").and_then(Value::as_str);
    let in_header = header_value(headers, "mcp-protocol-version");
    let in_header = in_header.as_deref();
    let mismatch = |name: &str, h: &str, b: &str| rejected(-32020, format!("Header mismatch: {name} header value '{h}' does not match body value '{b}'"));
    let missing = |name: &str| rejected(-32020, format!("Header mismatch: {name} header is required"));

    if let (Some(h), Some(b)) = (in_header, in_body)
        && h != b
    {
        return Err(mismatch("MCP-Protocol-Version", h, b));
    }
    match in_body.or(in_header) {
        Some(v) if LEGACY.contains(&v) => return Ok(false),
        Some(v) if v != MODERN => {
            let supported: Vec<&str> = std::iter::once(MODERN).chain(LEGACY.into_iter().rev()).collect();
            return Err(Rejected { data: Some(json!({ "supported": supported, "requested": v })), ..rejected(-32022, "Unsupported protocol version") });
        }
        None if method != "server/discover" => return Ok(false),
        _ => {}
    }
    if in_header.is_none() {
        return Err(missing("MCP-Protocol-Version"));
    }
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let routed = [("Mcp-Method", method)].into_iter().chain((method == "tools/call").then_some(("Mcp-Name", name)));
    for (header, body) in routed {
        match header_value(headers, header) {
            None => return Err(missing(header)),
            Some(h) if h != body => return Err(mismatch(header, &h, body)),
            Some(_) => {}
        }
    }
    if in_body.is_none() || !field("clientCapabilities").is_some_and(Value::is_object) {
        return Err(rejected(-32602, "Invalid params: _meta must hold io.modelcontextprotocol/protocolVersion and io.modelcontextprotocol/clientCapabilities"));
    }
    Ok(true)
}

/// Whether the body looks like a tool call. Only a hint to load the graph early.
fn mentions_tool_call(body: &[u8]) -> bool {
    body.windows(12).any(|w| w == b"\"tools/call\"")
}
