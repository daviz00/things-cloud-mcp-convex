//! Things Cloud protocol: identifiers, HTTP client, and the task graph built
//! from history items. The validation rules fail closed on anything unknown.

use crate::crypto;
use crate::util::{Id, OrderedMap, Ymd, as_int, days_from_civil, int_or_0, utc_midnight, ymd};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use parking_lot::Mutex;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fmt;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

pub const API_ENDPOINT: &str = "https://cloud.culturedcode.com";
pub const SUPPORTED_SCHEMA: i64 = 301;
const USER_AGENT: &str = "ThingsMac/32209501";
const APP_INSTANCE_ID: &str = "000000000000000000000000000000000000000000000000000000000000000-com.culturedcode.ThingsMac-000000000000000000000000000000000000000000000000000000000000000";

static CLIENT_INFO: LazyLock<String> = LazyLock::new(|| {
    B64.encode(
        json!({
            "dm": "MacBookPro18,3", "lr": "US", "nf": true, "nk": true, "nn": "ThingsMac", "nv": "32209501",
            "on": "macOS", "ov": "15.7.3", "pl": "en-US", "ul": "en-Latn-US",
        })
        .to_string(),
    )
});

// ---------------------------------------------------------------------------
// Identifiers: Base58 of a 16-byte UUID
// ---------------------------------------------------------------------------

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn encode_uuid(u: [u8; 16]) -> Id {
    let zeros = u.iter().take_while(|b| **b == 0).count();
    let mut n = u128::from_be_bytes(u);
    let mut out = [0u8; 40];
    let mut i = out.len();
    while n > 0 {
        i -= 1;
        out[i] = B58[(n % 58) as usize];
        n /= 58;
    }
    for _ in 0..zeros {
        i -= 1;
        out[i] = b'1';
    }
    Id::from_utf8_lossy(&out[i..])
}

pub fn valid_uuid(s: &str) -> bool {
    if s.is_empty() || s.len() > 40 {
        return false;
    }
    let zeros = s.bytes().take_while(|b| *b == b'1').count();
    let mut n: u128 = 0;
    for b in s.bytes().skip(zeros) {
        let Some(d) = B58.iter().position(|x| *x == b) else { return false };
        let Some(next) = n.checked_mul(58).and_then(|n| n.checked_add(d as u128)) else { return false };
        n = next;
    }
    zeros + (128 - n.leading_zeros() as usize).div_ceil(8) == 16
}

pub fn new_uuid() -> Id {
    let mut b: [u8; 16] = crypto::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    encode_uuid(b)
}

/// SHA-1 of the legacy identifier (with the recurrence-suffix rule), first 16
/// bytes, Base58.
pub fn encode_legacy_identifier(id: &str) -> Id {
    if id.is_empty() {
        return Id::default();
    }
    let b = id.as_bytes();
    let hyphenated = |b: &[u8]| b.iter().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { *c == b'-' } else { c.is_ascii_hexdigit() });
    if b.len() == 45 && hyphenated(&b[..36]) && b[36] == b'-' && b[37..].iter().all(u8::is_ascii_digit) {
        let mut input = crypto::sha1_16(&b[..36]).to_vec();
        input.extend_from_slice(&b[36..]);
        return encode_uuid(crypto::sha1_16(&input));
    }
    encode_uuid(crypto::sha1_16(b))
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum Error {
    Api {
        status: u16,
        response: String,
    },
    Unauthorized,
    /// The commit may or may not have been recorded.
    Uncertain(String),
    /// Things Cloud reports a head below our cursor.
    Regressed {
        requested: i64,
        current: i64,
    },
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Api { status, response } => {
                let text = StatusCode::from_u16(*status).ok().and_then(|s| s.canonical_reason()).unwrap_or("");
                write!(f, "things cloud: {status} {text}")?;
                if response.is_empty() { Ok(()) } else { write!(f, " (things-response: {response})") }
            }
            Error::Unauthorized => f.write_str("unauthorized"),
            Error::Uncertain(cause) => write!(f, "commit outcome is uncertain: {cause}"),
            Error::Regressed { requested, current } => write!(f, "server cursor regressed from requested index {requested} to {current}"),
            Error::Other(m) => f.write_str(m),
        }
    }
}

fn other<T>(m: impl Into<String>) -> Result<T, Error> {
    Err(Error::Other(m.into()))
}

/// Describes a transport failure without the URL, which holds account details.
fn transport(e: &reqwest::Error) -> String {
    let what = if e.is_timeout() {
        "request timed out"
    } else if e.is_connect() {
        "could not connect"
    } else {
        "connection failed"
    };
    format!("{what} talking to Things Cloud")
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct RawItem {
    pub uuid: String,
    pub p: Value,
    pub e: String,
    pub t: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Cursor {
    pub id: String,
    pub latest_server_index: i64,
    pub loaded_server_index: i64,
    pub latest_schema_version: i64,
}

#[derive(Clone, Debug)]
pub struct Verified {
    pub history_key: String,
    pub email: String,
    pub status: String,
}

// Requests are rate limited so a burst of tool calls cannot trip Things Cloud's
// abuse prevention: a token bucket per account. The burst covers a handful of
// tool calls at full speed; after that writes settle at the refill rate.
const RATE_BURST: f64 = 8.0;
const RATE_PER_SEC: f64 = 2.0;
const TIMEOUT: Duration = Duration::from_secs(30);

struct Bucket {
    tokens: f64,
    at: Instant,
}

pub struct ThingsClient {
    http: reqwest::Client,
    endpoint: String,
    email: String,
    password: String,
    bucket: Mutex<Bucket>,
}

/// `encodeURI`, except that `/`, `?` and `#` are escaped too: the email is one
/// path segment.
const EMAIL: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b';')
    .remove(b',')
    .remove(b':')
    .remove(b'@')
    .remove(b'&')
    .remove(b'=')
    .remove(b'+')
    .remove(b'$');
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

impl ThingsClient {
    pub fn new(http: reqwest::Client, endpoint: &str, email: &str, password: &str) -> Self {
        Self {
            http,
            endpoint: endpoint.to_owned(),
            email: email.to_owned(),
            password: password.to_owned(),
            bucket: Mutex::new(Bucket { tokens: RATE_BURST, at: Instant::now() }),
        }
    }

    async fn take_token(&self) {
        let wait = {
            let mut b = self.bucket.lock();
            let now = Instant::now();
            b.tokens = (b.tokens + now.duration_since(b.at).as_secs_f64() * RATE_PER_SEC).min(RATE_BURST);
            b.at = now;
            // Going below zero reserves a later token, so waiters queue up.
            b.tokens -= 1.0;
            (-b.tokens / RATE_PER_SEC).max(0.0)
        };
        if wait > 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(wait)).await;
        }
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{path}", self.endpoint))
            .timeout(TIMEOUT)
            .header("User-Agent", USER_AGENT)
            .header("Accept", "application/json")
            .header("Accept-Charset", "UTF-8")
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("Things-Client-Info", CLIENT_INFO.as_str())
    }

    /// Sends a GET. Things Cloud answers bursts with 429 AbusePrevention; reads
    /// are safe to repeat, so they back off and retry a few times. A dropped
    /// connection (a pooled one that went stale) is retried once.
    async fn get(&self, path: &str, authorize: bool) -> Result<Response, Error> {
        self.take_token().await;
        let (mut throttled, mut dropped) = (0, false);
        loop {
            let mut req = self.request(Method::GET, path);
            if authorize {
                req = req.header("Authorization", format!("Password {}", self.password));
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) if !e.is_timeout() && !dropped => {
                    dropped = true;
                    continue;
                }
                Err(e) => return other(transport(&e)),
            };
            if resp.status() != StatusCode::TOO_MANY_REQUESTS || throttled >= 3 {
                return Ok(resp);
            }
            let after = resp.headers().get("Retry-After").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<f64>().ok());
            let delay = match after {
                Some(s) if s.is_finite() && s > 0.0 => s.min(10.0),
                _ => f64::from(2 << throttled),
            };
            throttled += 1;
            drop(resp);
            tokio::time::sleep(Duration::from_secs_f64(delay)).await;
            *self.bucket.lock() = Bucket { tokens: 0.0, at: Instant::now() };
        }
    }

    async fn get_json(&self, path: &str, authorize: bool, what: &str) -> Result<Value, Error> {
        let resp = check(self.get(path, authorize).await?, true)?;
        decode(resp, what).await
    }

    fn account_path(&self) -> String {
        format!("/version/1/account/{}", utf8_percent_encode(&self.email, EMAIL))
    }

    pub async fn verify(&self) -> Result<Verified, Error> {
        let v = self.get_json(&self.account_path(), true, "account").await?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let out = Verified { history_key: s("history-key"), email: s("email"), status: s("status") };
        if out.history_key.is_empty() { other("account response has no history key") } else { Ok(out) }
    }

    pub async fn history(&self, id: &str) -> Result<Cursor, Error> {
        let h = self.get_json(&format!("/version/1/history/{}", utf8_percent_encode(id, SEGMENT)), false, "history").await?;
        Ok(Cursor {
            id: id.to_owned(),
            latest_server_index: int_or_0(&h, "latest-server-index"),
            loaded_server_index: 0,
            latest_schema_version: int_or_0(&h, "latest-schema-version"),
        })
    }

    pub async fn own_history_keys(&self) -> Result<Vec<String>, Error> {
        let v = self.get_json(&format!("{}/own-history-keys", self.account_path()), false, "history keys").await?;
        Ok(v.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect())
    }

    /// Fetches one page starting at `start` and advances the cursor in place.
    pub async fn items(&self, cur: &mut Cursor, start: i64) -> Result<(Vec<RawItem>, bool), Error> {
        if start < 0 {
            return other("start index must be non-negative");
        }
        let path = format!("/version/1/history/{}/items?start-index={start}", utf8_percent_encode(&cur.id, SEGMENT));
        let resp = check(self.get(&path, false).await?, false)?;
        let mut v = decode(resp, "items").await?;
        if !v.is_object() {
            return other("decode items response");
        }
        let pages = match v.get_mut("items").map(Value::take) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) => a,
            Some(_) => return other("decode items response: items is not an array"),
        };
        let schema = match int_or_0(&v, "schema") {
            0 => int_or_0(&v, "latest-schema-version"),
            s => s,
        };
        if schema > SUPPORTED_SCHEMA {
            return other(format!("unsupported Things Cloud schema {schema} (maximum supported {SUPPORTED_SCHEMA})"));
        }
        let current = int_or_0(&v, "current-item-index");
        if current < start {
            return Err(Error::Regressed { requested: start, current });
        }
        let count = pages.len() as i64;
        let next = start + count;
        if count == 0 && start < current {
            return other(format!("server returned no progress at index {start} while current index is {current}"));
        }
        if schema == SUPPORTED_SCHEMA && next > current {
            return other(format!("server page ends at index {next} beyond current index {current}"));
        }
        let mut items = Vec::with_capacity(pages.len());
        for m in pages {
            let Value::Object(m) = m else { return other("decode items response: malformed item map") };
            for (uuid, mut it) in m {
                if !it.is_object() {
                    return other(format!("decode item {uuid}: not an object"));
                }
                let mut field = |k: &str| it.get_mut(k).map_or(Value::Null, Value::take);
                let e = match field("e") {
                    Value::Null => String::new(),
                    Value::String(s) => s,
                    _ => return other(format!("decode item {uuid}: malformed envelope")),
                };
                let t = match field("t") {
                    Value::Null => 0,
                    v => match as_int(&v) {
                        Some(t) => t,
                        None => return other(format!("decode item {uuid}: malformed envelope")),
                    },
                };
                items.push(RawItem { p: field("p"), uuid, e, t });
            }
        }
        cur.loaded_server_index = next;
        cur.latest_server_index = current;
        cur.latest_schema_version = schema;
        Ok((items, count > 0 && next < current))
    }

    /// Records one commit on top of `cur`. Never retried here: see `Error::Uncertain`.
    pub async fn commit(&self, cur: &mut Cursor, items: &[RawItem]) -> Result<(), Error> {
        if items.is_empty() {
            return other("commit contains no items");
        }
        if cur.latest_schema_version > SUPPORTED_SCHEMA {
            return other(format!("refusing write for unsupported Things Cloud schema {} (maximum supported {SUPPORTED_SCHEMA})", cur.latest_schema_version));
        }
        let mut body = Map::new();
        for it in items {
            if it.uuid.is_empty() {
                return other("commit contains an item with an empty UUID");
            }
            if body.insert(it.uuid.clone(), json!({ "t": it.t, "e": it.e, "p": it.p })).is_some() {
                return other(format!("commit contains duplicate UUID \"{}\"", it.uuid));
            }
        }
        self.take_token().await;
        let path = format!("/version/1/history/{}/commit?ancestor-index={}&_cnt=1", utf8_percent_encode(&cur.id, SEGMENT), cur.latest_server_index);
        let resp = self
            .request(Method::POST, &path)
            .header("Content-Type", "application/json; charset=UTF-8")
            .header("Schema", "301")
            .header("Push-Priority", "5")
            .header("App-Instance-Id", APP_INSTANCE_ID)
            .header("App-Id", "com.culturedcode.ThingsMac")
            .body(Value::Object(body).to_string())
            .send()
            .await
            .map_err(|e| Error::Uncertain(transport(&e)))?;
        let resp = check(resp, false)?;
        let w = decode(resp, "commit response").await.map_err(|e| Error::Uncertain(e.to_string()))?;
        let head = w.get("server-head-index").and_then(as_int);
        if head != Some(cur.latest_server_index + 1) {
            let head = head.map_or("undefined".to_owned(), |h| h.to_string());
            return Err(Error::Uncertain(format!("unexpected server head index {head} after ancestor {}", cur.latest_server_index)));
        }
        cur.latest_server_index += 1;
        Ok(())
    }
}

fn check(resp: Response, account: bool) -> Result<Response, Error> {
    match resp.status().as_u16() {
        200 => Ok(resp),
        401 if account => Err(Error::Unauthorized),
        status => {
            let response = resp.headers().get("Things-Response").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
            Err(Error::Api { status, response })
        }
    }
}

async fn decode(resp: Response, what: &str) -> Result<Value, Error> {
    let body = resp.bytes().await.map_err(|e| Error::Other(format!("read {what}: {}", transport(&e))))?;
    // The parser's own message can quote the body, so only the position is kept.
    parse_json(&body).map_err(|e| Error::Other(format!("decode {what}: invalid JSON at line {} column {}", e.line(), e.column())))
}

/// Parses JSON as JavaScript does: half of a surrogate pair (a title cut in the
/// middle of an emoji) is allowed. It becomes U+FFFD, since a Rust string cannot
/// hold it.
fn parse_json(body: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice(body).or_else(|e| match replace_lone_surrogates(body) {
        Some(fixed) => serde_json::from_slice(&fixed),
        None => Err(e),
    })
}

fn replace_lone_surrogates(body: &[u8]) -> Option<Vec<u8>> {
    let unit = |i: usize| -> Option<u16> {
        let h = body.get(i..i + 6)?;
        (h[0] == b'\\' && h[1] == b'u').then_some(())?;
        u16::from_str_radix(std::str::from_utf8(&h[2..]).ok()?, 16).ok()
    };
    let mut out = Vec::with_capacity(body.len());
    let (mut i, mut changed) = (0, false);
    while i < body.len() {
        if body[i] != b'\\' {
            out.push(body[i]);
            i += 1;
            continue;
        }
        let len = match unit(i) {
            Some(0xd800..=0xdbff) if matches!(unit(i + 6), Some(0xdc00..=0xdfff)) => 12,
            Some(0xd800..=0xdfff) => {
                out.extend_from_slice(b"\\ufffd");
                changed = true;
                i += 6;
                continue;
            }
            _ => 2,
        };
        let end = (i + len).min(body.len());
        out.extend_from_slice(&body[i..end]);
        i = end;
    }
    changed.then_some(out)
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// Identifier lists keep the difference between absent and empty.
pub type Ids = Option<Vec<Id>>;

/// Dates are Unix seconds (fractional).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Task {
    pub uuid: Id,
    pub creation: Option<f64>,
    pub modification: Option<f64>,
    pub status: i64,
    pub title: String,
    pub note: String,
    pub scheduled: Option<f64>,
    pub completion: Option<f64>,
    pub deadline: Option<f64>,
    pub index: i64,
    pub areas: Ids,
    pub parents: Ids,
    pub action_groups: Ids,
    pub in_trash: bool,
    pub schedule: i64,
    pub kind: i64,
    pub today_index: i64,
    pub today_ref: Option<f64>,
    pub due_order: i64,
    pub start_bucket: i64,
    pub alarm_offset: Option<i64>,
    pub tags: Ids,
    pub recurrence: Ids,
    pub delegates: Ids,
    pub repeater: Option<Box<Value>>,
}

impl Default for Task {
    fn default() -> Self {
        Self {
            uuid: Id::default(),
            creation: None,
            modification: None,
            status: 0,
            title: String::new(),
            note: String::new(),
            scheduled: None,
            completion: None,
            deadline: None,
            index: 0,
            areas: None,
            parents: None,
            action_groups: None,
            in_trash: false,
            schedule: 1,
            kind: 0,
            today_index: 0,
            today_ref: None,
            due_order: 0,
            start_bucket: 0,
            alarm_offset: None,
            tags: None,
            recurrence: None,
            delegates: None,
            repeater: None,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Area {
    pub uuid: Id,
    pub title: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Tag {
    pub uuid: Id,
    pub title: String,
    pub parents: Ids,
    pub shorthand: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ChecklistItem {
    pub uuid: Id,
    pub creation: Option<f64>,
    pub modification: Option<f64>,
    pub status: i64,
    pub title: String,
    pub index: i64,
    pub completion: Option<f64>,
    pub tasks: Ids,
}

/// The task graph of one account.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub tasks: OrderedMap<Task>,
    pub areas: OrderedMap<Area>,
    pub tags: OrderedMap<Tag>,
    pub checklist: OrderedMap<ChecklistItem>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Task,
    Area,
    Tag,
    Checklist,
    Tombstone,
}

/// The entity kind and whether it is a legacy record, whose identifiers may
/// still be in the old format.
fn kind_of(e: &str) -> Option<(Kind, bool)> {
    Some(match e {
        "Task6" | "Task7" => (Kind::Task, false),
        "Task4" | "Task3" | "Task2" | "Task" => (Kind::Task, true),
        "ChecklistItem3" => (Kind::Checklist, false),
        "ChecklistItem" | "ChecklistItem2" => (Kind::Checklist, true),
        "Area3" => (Kind::Area, false),
        "Area2" | "Area" => (Kind::Area, true),
        "Tag4" => (Kind::Tag, false),
        "Tag3" | "Tag2" | "Tag" => (Kind::Tag, true),
        "Tombstone2" => (Kind::Tombstone, false),
        "Tombstone" => (Kind::Tombstone, true),
        _ => return None,
    })
}

/// Records that carry no task-graph state: versioned account settings, and the
/// Mail to Things queue (Command holds a forwarded email until a Things app
/// turns it into an ordinary task; Command3 is the queue entry's deletion).
/// Command is matched by exact version so a future Command4 still fails closed.
fn is_ignored_kind(e: &str) -> bool {
    e == "Command" || e == "Command3" || e.strip_prefix("Settings").is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

impl State {
    /// Checks every item without applying anything.
    pub fn validate(items: &[RawItem]) -> Result<(), String> {
        for it in items {
            if is_ignored_kind(&it.e) {
                continue;
            }
            if !(0..=2).contains(&it.t) {
                return Err(format!("item {} ({}) has unsupported action {}", it.uuid, it.e, it.t));
            }
            let Some((kind, _)) = kind_of(&it.e) else {
                return Err(format!("item {} has unsupported kind \"{}\"", it.uuid, it.e));
            };
            validate_payload(kind, &it.p).map_err(|err| format!("decode item {} ({}): {err}", it.uuid, it.e))?;
        }
        Ok(())
    }

    /// Validates every item first, then applies them in order. A validation
    /// error leaves the state untouched.
    pub fn update(&mut self, items: Vec<RawItem>) -> Result<(), String> {
        Self::validate(&items)?;
        self.apply_valid(items);
        Ok(())
    }

    /// Applies items that passed `validate`.
    pub fn apply_valid(&mut self, items: Vec<RawItem>) {
        for raw in items {
            if let Some((kind, legacy)) = kind_of(&raw.e) {
                self.apply(kind, legacy, raw);
            }
        }
    }

    fn apply(&mut self, kind: Kind, legacy: bool, raw: RawItem) {
        let id = |s: &str| if legacy && !valid_uuid(s) { encode_legacy_identifier(s) } else { s.into() };
        let uuid = id(&raw.uuid);
        let mut p = Payload { map: if let Value::Object(m) = raw.p { m } else { Map::new() }, legacy };
        if kind == Kind::Tombstone {
            let oid = id(p.map.get("dloid").and_then(Value::as_str).unwrap_or(""));
            self.tasks.remove(&oid);
            self.areas.remove(&oid);
            self.tags.remove(&oid);
            self.checklist.remove(&oid);
        } else if raw.t == 2 {
            match kind {
                Kind::Task => self.tasks.remove(&uuid),
                Kind::Area => self.areas.remove(&uuid),
                Kind::Tag => self.tags.remove(&uuid),
                _ => self.checklist.remove(&uuid),
            };
        } else {
            match kind {
                Kind::Task => self.tasks.get_or_insert_with(&uuid, || Task { uuid: uuid.clone(), ..Task::default() }).apply(&mut p),
                Kind::Area => p.string("tt", &mut self.areas.get_or_insert_with(&uuid, || Area { uuid: uuid.clone(), ..Area::default() }).title),
                Kind::Tag => {
                    let t = self.tags.get_or_insert_with(&uuid, || Tag { uuid: uuid.clone(), ..Tag::default() });
                    p.string("tt", &mut t.title);
                    p.string("sh", &mut t.shorthand);
                    p.ids("pn", &mut t.parents);
                }
                _ => {
                    let c = self.checklist.get_or_insert_with(&uuid, || ChecklistItem { uuid: uuid.clone(), ..ChecklistItem::default() });
                    p.date("cd", &mut c.creation);
                    p.nullable_date("md", &mut c.modification);
                    p.int("ix", &mut c.index);
                    p.string("tt", &mut c.title);
                    p.int("ss", &mut c.status);
                    p.ids("ts", &mut c.tasks);
                    p.nullable_date("sp", &mut c.completion);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Payload validation. null is always accepted.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Check {
    Int,
    Num,
    Str,
    Bool,
    Strs,
    Repeater,
}

const REPEATER: &[(&str, Check)] = &[
    ("ia", Check::Num),
    ("rc", Check::Int),
    ("fu", Check::Int),
    ("fa", Check::Int),
    ("ed", Check::Num),
    ("rrv", Check::Int),
    ("tp", Check::Int),
    ("ts", Check::Int),
    ("sr", Check::Num),
];
const REPEATER_OF: &[(&str, Check)] = &[("dy", Check::Int), ("mo", Check::Int), ("wd", Check::Int), ("wdo", Check::Int)];

fn schema(kind: Kind) -> &'static [(&'static str, Check)] {
    use Check::*;
    match kind {
        Kind::Task => &[
            ("ix", Int),
            ("cd", Num),
            ("md", Num),
            ("sr", Num),
            ("sp", Num),
            ("dd", Num),
            ("tir", Num),
            ("ss", Int),
            ("tp", Int),
            ("tt", Str),
            ("ar", Strs),
            ("pr", Strs),
            ("tg", Strs),
            ("tr", Bool),
            ("ti", Int),
            ("rt", Strs),
            ("st", Int),
            ("agr", Strs),
            ("rr", Repeater),
            ("do", Int),
            ("lt", Bool),
            ("icp", Bool),
            ("icc", Int),
            ("icsd", Num),
            ("sb", Int),
            ("dl", Strs),
            ("lai", Num),
            ("rmd", Num),
            ("ato", Int),
            ("acrd", Num),
            ("dds", Num),
        ],
        Kind::Checklist => &[("cd", Num), ("md", Num), ("ix", Int), ("ss", Int), ("tt", Str), ("sp", Num), ("ts", Strs), ("lt", Bool)],
        Kind::Area => &[("ix", Int), ("tt", Str), ("tg", Strs)],
        Kind::Tag => &[("ix", Int), ("tt", Str), ("sh", Str), ("pn", Strs)],
        Kind::Tombstone => &[("dloid", Str), ("dld", Num)],
    }
}

/// The first field that fails its check.
fn first_invalid(m: &Map<String, Value>, fields: &[(&'static str, Check)]) -> Option<&'static str> {
    fields.iter().find(|(k, c)| m.get(*k).is_some_and(|v| !c.accepts(v))).map(|(k, _)| *k)
}

impl Check {
    fn accepts(self, v: &Value) -> bool {
        match (self, v) {
            (_, Value::Null) => true,
            (Check::Int, v) => as_int(v).is_some(),
            (Check::Num, v) => v.is_number(),
            (Check::Str, v) => v.is_string(),
            (Check::Bool, v) => v.is_boolean(),
            (Check::Strs, Value::Array(a)) => a.iter().all(Value::is_string),
            (Check::Repeater, Value::Object(m)) => {
                first_invalid(m, REPEATER).is_none()
                    && match m.get("of") {
                        None | Some(Value::Null) => true,
                        Some(Value::Array(a)) => a.iter().all(|d| d.is_null() || d.as_object().is_some_and(|d| first_invalid(d, REPEATER_OF).is_none())),
                        _ => false,
                    }
            }
            _ => false,
        }
    }
}

fn validate_payload(kind: Kind, p: &Value) -> Result<(), String> {
    match p {
        Value::Null => Ok(()),
        Value::Object(m) => first_invalid(m, schema(kind)).map_or(Ok(()), |k| Err(format!("field {k} has an invalid value"))),
        _ => Err("payload is not an object".into()),
    }
}

// ---------------------------------------------------------------------------
// Applying payloads
// ---------------------------------------------------------------------------

struct Payload {
    map: Map<String, Value>,
    legacy: bool,
}

/// Each setter changes its field only when the payload has a non-null value;
/// the `nullable_` ones also clear it on an explicit null.
impl Payload {
    fn string(&mut self, k: &str, out: &mut String) {
        if let Some(Value::String(s)) = self.map.get_mut(k) {
            *out = std::mem::take(s);
        }
    }

    fn int(&self, k: &str, out: &mut i64) {
        if let Some(i) = self.map.get(k).and_then(as_int) {
            *out = i;
        }
    }

    fn date(&self, k: &str, out: &mut Option<f64>) {
        if let Some(f) = self.map.get(k).and_then(Value::as_f64) {
            *out = Some(f);
        }
    }

    fn is_null(&self, k: &str) -> bool {
        matches!(self.map.get(k), Some(Value::Null))
    }

    fn nullable_date(&self, k: &str, out: &mut Option<f64>) {
        self.date(k, out);
        if self.is_null(k) {
            *out = None;
        }
    }

    fn ids(&self, k: &str, out: &mut Ids) {
        if let Some(Value::Array(a)) = self.map.get(k) {
            let id = |s: &str| if self.legacy && !valid_uuid(s) { encode_legacy_identifier(s) } else { s.into() };
            *out = Some(a.iter().filter_map(Value::as_str).map(id).collect());
        }
    }
}

impl Task {
    fn apply(&mut self, p: &mut Payload) {
        p.string("tt", &mut self.title);
        p.int("tp", &mut self.kind);
        p.int("ss", &mut self.status);
        p.int("ix", &mut self.index);
        if let Some(b) = p.map.get("tr").and_then(Value::as_bool) {
            self.in_trash = b;
        }
        p.int("st", &mut self.schedule);
        p.nullable_date("sr", &mut self.scheduled);
        p.nullable_date("sp", &mut self.completion);
        p.nullable_date("dd", &mut self.deadline);
        p.date("cd", &mut self.creation);
        p.nullable_date("md", &mut self.modification);
        p.ids("ar", &mut self.areas);
        p.ids("agr", &mut self.action_groups);
        p.ids("pr", &mut self.parents);
        if let Some(nt) = p.map.get("nt") {
            apply_note(&mut self.note, nt);
        }
        p.int("sb", &mut self.start_bucket);
        match p.map.get("ato") {
            Some(Value::Null) => self.alarm_offset = None,
            Some(v) => self.alarm_offset = as_int(v),
            None => {}
        }
        p.ids("tg", &mut self.tags);
        if p.is_null("tg") {
            self.tags = None;
        }
        p.int("do", &mut self.due_order);
        p.int("ti", &mut self.today_index);
        p.ids("dl", &mut self.delegates);
        p.ids("rt", &mut self.recurrence);
        p.nullable_date("tir", &mut self.today_ref);
        match p.map.get_mut("rr") {
            Some(Value::Null) => self.repeater = None,
            Some(v) => self.repeater = Some(Box::new(v.take())),
            None => {}
        }
    }
}

/// A note object that does not decode cleanly leaves the note as it is.
fn apply_note(note: &mut String, nt: &Value) {
    let o = match nt {
        Value::Null => return note.clear(),
        Value::String(s) => return note.clone_from(s),
        Value::Object(o) => o,
        _ => return,
    };
    let kind = match o.get("t") {
        None | Some(Value::Null) => Some(0),
        Some(v) => as_int(v),
    };
    let empty = Vec::new();
    let patches = match o.get("ps") {
        None | Some(Value::Null) => &empty,
        Some(Value::Array(a)) => a,
        _ => return,
    };
    const NOTE: &[(&str, Check)] = &[("_t", Check::Str), ("ch", Check::Int), ("v", Check::Str)];
    const PATCH: &[(&str, Check)] = &[("r", Check::Str), ("p", Check::Int), ("l", Check::Int), ("ch", Check::Int)];
    let clean = |v: &Value| v.is_null() || v.as_object().is_some_and(|m| first_invalid(m, PATCH).is_none());
    if first_invalid(o, NOTE).is_some() || !patches.iter().all(clean) {
        return;
    }
    match kind {
        Some(1) => *note = o.get("v").and_then(Value::as_str).unwrap_or("").to_owned(),
        Some(2) => *note = apply_patches(note, patches),
        _ => {}
    }
}

/// Positions and lengths count code points.
fn apply_patches(original: &str, patches: &[Value]) -> String {
    let mut chars: Vec<char> = original.chars().collect();
    for p in patches {
        let pos = int_or_0(p, "p").clamp(0, chars.len() as i64);
        let end = pos.saturating_add(int_or_0(p, "l")).clamp(pos, chars.len() as i64);
        let repl = p.get("r").and_then(Value::as_str).unwrap_or("");
        chars.splice(pos as usize..end as usize, repl.chars());
    }
    chars.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Recurrence
// ---------------------------------------------------------------------------

/// The rule's end date, unless it repeats forever (year 4001).
pub fn recurrence_end(rr: &Value) -> Option<f64> {
    rr.get("ed").and_then(Value::as_f64).filter(|ed| ymd(*ed).y != 4001)
}

/// The next date of `rr` after the calendar date `cur`, as UTC midnight.
pub fn next_occurrence_after(rr: &Value, cur: Ymd) -> Option<i64> {
    let fa = int_or_0(rr, "fa");
    let plus = |y: i64, m: i64, d: i64| Some(days_from_civil(cur.y + y, cur.m + m, cur.d + d) * 86_400);
    match int_or_0(rr, "fu") {
        16 => plus(0, 0, fa),
        256 => {
            let of = rr.get("of").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
            if of.len() <= 1 {
                return plus(0, 0, fa * 7);
            }
            let days = || of.iter().filter_map(|d| d.get("wd").and_then(as_int));
            match days().filter(|w| *w > cur.wd).min() {
                Some(w) => plus(0, 0, w - cur.wd),
                None => plus(0, 0, 7 * fa - cur.wd + days().min()?),
            }
        }
        8 => plus(0, fa, 0),
        4 => plus(fa, 0, 0),
        _ => None,
    }
}

pub fn midnight(t: Ymd) -> i64 {
    utc_midnight(t.y, t.m, t.d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(uuid: &str, t: i64, e: &str, p: Value) -> RawItem {
        RawItem { uuid: uuid.into(), p, e: e.into(), t }
    }

    #[test]
    fn identifiers() {
        for _ in 0..200 {
            assert!(valid_uuid(&new_uuid()));
        }
        assert!(valid_uuid("5Wh9sPuMRdTL8rpYD8vyJn"));
        assert!(!valid_uuid(""));
        assert!(!valid_uuid("8F63FEC2-1202-43D8-80D7-55B4AC4FCA37"));
        assert!(!valid_uuid("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));
        assert_eq!(encode_uuid([0; 16]), "1111111111111111");
        assert!(valid_uuid("1111111111111111"));
        assert!(valid_uuid(&encode_legacy_identifier("8F63FEC2-1202-43D8-80D7-55B4AC4FCA37-20240102")));
    }

    #[test]
    fn a_bad_item_leaves_the_state_untouched() {
        let mut s = State::default();
        let bad = vec![item("A", 0, "Area3", json!({"tt": "Work"})), item("B", 0, "Task6", json!({"ix": "1"}))];
        assert_eq!(s.update(bad).unwrap_err(), "decode item B (Task6): field ix has an invalid value");
        assert!(s.areas.is_empty());
        assert!(s.update(vec![item("A", 3, "Area3", json!({}))]).unwrap_err().contains("unsupported action 3"));
        assert!(s.update(vec![item("A", 0, "Settings", json!({}))]).unwrap_err().contains("unsupported kind"));
        s.update(vec![item("A", 1, "Settings5", json!([1])), item("C", 9, "Command3", json!("x"))]).unwrap();
    }

    #[test]
    fn notes() {
        let mut n = "héllo wörld".to_owned();
        apply_note(&mut n, &json!({"_t": "tx", "t": 2, "ps": [{"r": "J", "p": 0, "l": 1}, {"r": "!", "p": 99, "l": 5}, null]}));
        assert_eq!(n, "Jéllo wörld!");
        apply_note(&mut n, &json!({"t": 1, "v": 5}));
        apply_note(&mut n, &json!({"t": 7, "v": "x"}));
        assert_eq!(n, "Jéllo wörld!");
        apply_note(&mut n, &Value::Null);
        assert_eq!(n, "");
    }

    #[test]
    fn half_of_a_surrogate_pair_is_accepted() {
        let v = parse_json(br#"{"a":"x\ud83dy","b":"\ud83d\ude00","c":"\\ud83d","d":"\ude00"}"#).unwrap();
        assert_eq!(v, json!({"a": "x\u{fffd}y", "b": "😀", "c": "\\ud83d", "d": "\u{fffd}"}));
        assert!(parse_json(b"{").is_err());
    }
}
