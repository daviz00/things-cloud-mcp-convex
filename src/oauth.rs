//! OAuth 2.1 authorization server: metadata, client registration, the sign-in
//! page and the token endpoint.

use crate::account::Accounts;
use crate::crypto::{Keys, b64url, constant_time_eq, random_token, sha256, sha256_hex};
use crate::http::{html, json_response, method_not_allowed};
use crate::store::{ABSENT, Store};
use crate::things::Error;
use crate::util::now_sec;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use parking_lot::Mutex;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::{Host, Url};

pub const SCOPE: &str = "things:manage";
const ACCESS_TTL: i64 = 3600;
const REFRESH_TTL: i64 = 30 * 86_400;
const CODE_TTL: i64 = 600;
const CREDENTIAL_CACHE: Duration = Duration::from_secs(600);

const LOGIN_PAGE: &str = include_str!("pages/login.html");
const SUCCESS_PAGE: &str = include_str!("pages/success.html");

/// What encodeURIComponent leaves alone.
const COMPONENT: &AsciiSet =
    &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'!').remove(b'~').remove(b'*').remove(b'\'').remove(b'(').remove(b')');

pub struct OAuth {
    base: String,
    keys: Arc<Keys>,
    store: Arc<Store>,
    http: reqwest::Client,
    /// Passwords by account object, so most calls need no storage read.
    cache: Mutex<HashMap<String, (String, Instant)>>,
}

#[derive(Serialize, Deserialize)]
struct Client {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct AuthCode {
    client_id: String,
    redirect_uri: String,
    email: String,
    password: String,
    challenge: String,
    expires: i64,
    used: bool,
}

#[derive(Serialize, Deserialize)]
struct Refresh {
    email: String,
    client_id: String,
    expires: i64,
}

#[derive(Serialize, Deserialize)]
struct Credential {
    password: String,
}

/// Why a request could not be authenticated.
pub enum AuthError {
    /// Answered with 401 and this description.
    Denied(&'static str),
    /// Storage failed: the token may be fine, so the client must not discard it.
    Unavailable(String),
}

/// An OAuth error answer, or a storage failure.
enum Refusal {
    Grant(&'static str),
    Storage(String),
}

impl From<String> for Refusal {
    fn from(e: String) -> Self {
        Self::Storage(e)
    }
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    json_response(status, json!({ "error": error, "error_description": description }).to_string())
}

fn invalid(description: &str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_request", description)
}

fn unavailable(e: &str) -> Response {
    eprintln!("oauth: {e}");
    oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "storage is temporarily unavailable, try again")
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// First value of each form or query parameter.
struct Form(HashMap<String, String>);

impl Form {
    fn parse(s: &[u8]) -> Self {
        let mut m = HashMap::new();
        for (k, v) in url::form_urlencoded::parse(s) {
            m.entry(k.into_owned()).or_insert_with(|| v.into_owned());
        }
        Self(m)
    }

    fn get(&self, k: &str) -> &str {
        self.0.get(k).map_or("", String::as_str)
    }
}

fn is_loopback(u: &Url) -> bool {
    u.scheme() == "http"
        && match u.host() {
            Some(Host::Domain(d)) => d == "localhost",
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        }
}

/// Exact match, or the same loopback URI on another port (RFC 8252).
fn redirect_allowed(client: &Client, uri: &str) -> bool {
    let without_port = |s: &str| {
        let mut u = Url::parse(s).ok().filter(is_loopback)?;
        u.set_port(None).ok()?;
        Some(u)
    };
    let bare = without_port(uri);
    client.redirect_uris.iter().any(|r| r == uri || (bare.is_some() && without_port(r) == bare))
}

/// Whether a client id is the https URL of a Client ID Metadata Document that
/// is safe to fetch: a public host name, never an address or an internal name.
fn metadata_url(client_id: &str) -> Option<Url> {
    let u = Url::parse(client_id).ok()?;
    let Some(Host::Domain(host)) = u.host() else { return None };
    let host = host.trim_end_matches('.');
    let internal = !host.contains('.') || [".localhost", ".local", ".internal"].iter().any(|s| host.ends_with(s));
    let plain = u.username().is_empty() && u.password().is_none() && matches!(u.port(), None | Some(443));
    (u.scheme() == "https" && u.path() != "/" && !internal && plain).then_some(u)
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default()
}

fn credential_object(email: &str) -> String {
    format!("credentials/{}", sha256_hex(&email.trim().to_lowercase()))
}

fn secret_object(kind: &str, token: &str) -> String {
    format!("{kind}/{}", sha256_hex(token))
}

impl OAuth {
    pub fn new(base: String, keys: Arc<Keys>, store: Arc<Store>, http: reqwest::Client) -> Self {
        Self { base, keys, store, http, cache: Mutex::default() }
    }

    // metadata ---------------------------------------------------------------

    pub fn protected_resource(&self, resource: &str) -> Response {
        let v = json!({ "resource": resource, "authorization_servers": [self.base], "scopes_supported": [SCOPE], "bearer_methods_supported": ["header"] });
        json_response(StatusCode::OK, v.to_string())
    }

    pub fn authorization_server(&self) -> Response {
        let base = &self.base;
        let v = json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "registration_endpoint": format!("{base}/register"),
            "scopes_supported": [SCOPE],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": true,
            "authorization_response_iss_parameter_supported": true,
        });
        json_response(StatusCode::OK, v.to_string())
    }

    /// RFC 8707: a named resource must be this server.
    fn resource_ok(&self, resource: &str) -> bool {
        if resource.is_empty() {
            return true;
        }
        let normal = |s: &str| Url::parse(s).ok().map(|u| u.as_str().trim_end_matches('/').to_owned());
        let r = normal(resource);
        r.is_some() && (r == normal(&self.base) || r == normal(&format!("{}/mcp", self.base)))
    }

    // clients ----------------------------------------------------------------

    pub async fn register(&self, body: &[u8]) -> Response {
        let Ok(body) = serde_json::from_slice::<Value>(body) else { return invalid("invalid JSON body") };
        let redirect_uris = strings(body.get("redirect_uris"));
        if redirect_uris.is_empty() {
            return invalid("redirect_uris is required");
        }
        let usable = |u: &String| Url::parse(u).is_ok_and(|u| !matches!(u.scheme(), "javascript" | "data" | "vbscript" | "file" | "blob"));
        if !redirect_uris.iter().all(usable) {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "a redirect_uri is not allowed");
        }
        let or = |k: &str, default: &str| Some(strings(body.get(k))).filter(|l| !l.is_empty()).unwrap_or_else(|| vec![default.into()]);
        let name = body.get("client_name").and_then(Value::as_str).filter(|n| !n.is_empty()).unwrap_or("Unknown Client");
        let client = Client { client_id: random_token::<24>(), client_name: name.into(), redirect_uris };
        if let Err(e) = self.store.put_json(&secret_object("clients", &client.client_id), &client, None).await {
            return unavailable(&e);
        }
        let v = json!({
            "client_id": client.client_id, "client_id_issued_at": now_sec(), "client_name": client.client_name, "redirect_uris": client.redirect_uris,
            "grant_types": or("grant_types", "authorization_code"), "response_types": or("response_types", "code"), "token_endpoint_auth_method": "none",
        });
        json_response(StatusCode::CREATED, v.to_string())
    }

    async fn client(&self, id: &str) -> Result<Option<Client>, String> {
        if let Some((c, _)) = self.store.get_json(&secret_object("clients", id)).await? {
            return Ok(Some(c));
        }
        match metadata_url(id) {
            Some(url) => Ok(self.fetch_client(id, url).await),
            None => Ok(None),
        }
    }

    /// Reads a Client ID Metadata Document. The HTTP client follows no redirects.
    async fn fetch_client(&self, id: &str, url: Url) -> Option<Client> {
        const LIMIT: usize = 64 << 10;
        let request = self.http.get(url).header(header::ACCEPT, "application/json").timeout(Duration::from_secs(10));
        let mut resp = request.send().await.ok().filter(|r| r.status() == StatusCode::OK)?;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.ok()? {
            if body.len() + chunk.len() > LIMIT {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        let doc: Value = serde_json::from_slice(&body).ok()?;
        let redirect_uris = strings(doc.get("redirect_uris"));
        if doc.get("client_id").and_then(Value::as_str) != Some(id) || redirect_uris.is_empty() {
            return None;
        }
        let name = doc.get("client_name").and_then(Value::as_str).filter(|n| !n.is_empty()).unwrap_or(id);
        Some(Client { client_id: id.into(), client_name: name.into(), redirect_uris })
    }

    // sign-in ----------------------------------------------------------------

    pub async fn authorize(&self, accounts: &Accounts, method: &Method, query: &str, body: &[u8]) -> Response {
        let page = |client: &str, error: &str| {
            let subtitle = if client.is_empty() {
                "Authorize access to your tasks".to_owned()
            } else {
                format!("<strong>{}</strong> wants to access your tasks", escape_html(client))
            };
            let error = if error.is_empty() { String::new() } else { format!(r#"<div class="auth-error">{}</div>"#, escape_html(error)) };
            // `query` goes in last, so nothing in it can act as a placeholder.
            html(LOGIN_PAGE.replacen("{{error}}", &error, 1).replacen("{{query}}", &escape_html(query), 1).replacen("{{subtitle}}", &subtitle, 1))
        };
        let q = Form::parse(query.as_bytes());
        let (client_id, redirect_uri, state, challenge) = (q.get("client_id"), q.get("redirect_uri"), q.get("state"), q.get("code_challenge"));
        if q.get("response_type") != "code" {
            return page("", "Unsupported response_type. Must be 'code'.");
        }
        if client_id.is_empty() || redirect_uri.is_empty() || state.is_empty() {
            return page("", "Missing required parameters: client_id, redirect_uri, state.");
        }
        if challenge.is_empty() || q.get("code_challenge_method") != "S256" {
            return page("", "PKCE required: code_challenge and code_challenge_method=S256.");
        }
        if !self.resource_ok(q.get("resource")) {
            return page("", "Unknown resource.");
        }
        let client = match self.client(client_id).await {
            Ok(Some(c)) => c,
            Ok(None) => return page("", "Unknown client_id."),
            Err(e) => return unavailable(&e),
        };
        if !redirect_allowed(&client, redirect_uri) {
            return page("", "Invalid redirect_uri.");
        }
        if method != Method::POST {
            return page(&client.client_name, "");
        }

        let form = Form::parse(body);
        let (email, password) = (form.get("email"), form.get("password"));
        if email.is_empty() || password.is_empty() {
            return page(&client.client_name, "Email and password are required.");
        }
        match accounts.client(email, password).verify().await {
            Ok(_) => {}
            // 404 is an email Things Cloud does not know.
            Err(Error::Unauthorized | Error::Api { status: 404, .. }) => return page(&client.client_name, "Invalid Things Cloud credentials."),
            Err(_) => return page(&client.client_name, "Things Cloud could not be reached. Try again."),
        }
        let code = random_token::<32>();
        let record = AuthCode {
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            email: email.trim().into(),
            password: password.into(),
            challenge: challenge.into(),
            expires: now_sec() + CODE_TTL,
            used: false,
        };
        if let Err(e) = self.store.put_json(&secret_object("codes", &code), &record, Some(ABSENT)).await {
            return unavailable(&e);
        }
        let enc = |s: &str| utf8_percent_encode(s, COMPONENT).to_string();
        let sep = if redirect_uri.contains('?') { '&' } else { '?' };
        let location = format!("{redirect_uri}{sep}code={}&state={}&iss={}", enc(&code), enc(state), enc(&self.base));
        let literal = Value::String(location).to_string().replace('<', "\\u003c");
        html(SUCCESS_PAGE.replacen("\"{{redirect_url}}\"", &literal, 1))
    }

    // tokens -----------------------------------------------------------------

    pub async fn token(&self, headers: &HeaderMap, body: &[u8]) -> Response {
        let form = Form::parse(body);
        let grant = form.get("grant_type");
        if !self.resource_ok(form.get("resource")) {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_target", "unknown resource");
        }
        let client_id = match form.get("client_id") {
            "" => basic(headers).map(|(id, _)| percent_decode_str(&id).decode_utf8_lossy().into_owned()).unwrap_or_default(),
            id => id.to_owned(),
        };
        let issued = match grant {
            "authorization_code" => {
                let (code, redirect_uri, verifier) = (form.get("code"), form.get("redirect_uri"), form.get("code_verifier"));
                if code.is_empty() || client_id.is_empty() || redirect_uri.is_empty() || verifier.is_empty() {
                    return invalid("missing required parameters: code, client_id, redirect_uri, code_verifier");
                }
                self.redeem(code, &client_id, redirect_uri, verifier).await
            }
            "refresh_token" => match form.get("refresh_token") {
                "" => return invalid("missing refresh_token"),
                old => self.rotate(old, &client_id).await,
            },
            _ => return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token"),
        };
        match issued {
            Ok((email, refresh)) => {
                let access = self.keys.access_token(&self.base, &email, SCOPE, now_sec(), ACCESS_TTL);
                let v = json!({ "access_token": access, "expires_in": ACCESS_TTL, "refresh_token": refresh, "scope": SCOPE, "token_type": "Bearer" });
                let mut r = json_response(StatusCode::OK, v.to_string());
                r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                r
            }
            Err(Refusal::Grant(why)) => oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", why),
            Err(Refusal::Storage(e)) => unavailable(&e),
        }
    }

    async fn redeem(&self, code: &str, client_id: &str, redirect_uri: &str, verifier: &str) -> Result<(String, String), Refusal> {
        const USED: Refusal = Refusal::Grant("authorization code already used");
        let object = secret_object("codes", code);
        let (mut ac, generation) = self.store.get_json::<AuthCode>(&object).await?.ok_or(Refusal::Grant("unknown authorization code"))?;
        if ac.used {
            return Err(USED);
        }
        if now_sec() > ac.expires {
            return Err(Refusal::Grant("authorization code expired"));
        }
        if ac.client_id != client_id {
            return Err(Refusal::Grant("client_id mismatch"));
        }
        if ac.redirect_uri != redirect_uri {
            return Err(Refusal::Grant("redirect_uri mismatch"));
        }
        if !constant_time_eq(&b64url(&sha256(verifier.as_bytes())), &ac.challenge) {
            return Err(Refusal::Grant("PKCE verification failed"));
        }
        // Rewriting the generation just read claims the code: one caller wins.
        // The claimed record keeps no password.
        ac.used = true;
        let password = std::mem::take(&mut ac.password);
        if !self.store.put_json(&object, &ac, Some(generation)).await? {
            return Err(USED);
        }
        self.save_credential(&ac.email, password).await?;
        let refresh = self.new_refresh(&ac.email, client_id).await?;
        Ok((ac.email, refresh))
    }

    async fn new_refresh(&self, email: &str, client_id: &str) -> Result<String, String> {
        let token = random_token::<32>();
        let record = Refresh { email: email.into(), client_id: client_id.into(), expires: now_sec() + REFRESH_TTL };
        self.store.put_json(&secret_object("refresh", &token), &record, Some(ABSENT)).await?;
        Ok(token)
    }

    /// One-time rotation: deleting the old token claims it. The new one is
    /// written first, so a failure in between never signs the user out.
    async fn rotate(&self, old: &str, client_id: &str) -> Result<(String, String), Refusal> {
        const UNKNOWN: Refusal = Refusal::Grant("unknown refresh token");
        let object = secret_object("refresh", old);
        let (r, generation) = self.store.get_json::<Refresh>(&object).await?.ok_or(UNKNOWN)?;
        if now_sec() > r.expires {
            return Err(Refusal::Grant("refresh token expired"));
        }
        if !client_id.is_empty() && client_id != r.client_id {
            return Err(Refusal::Grant("client_id mismatch"));
        }
        let new = self.new_refresh(&r.email, &r.client_id).await?;
        if self.store.delete(&object, generation).await? {
            return Ok((r.email, new));
        }
        let object = secret_object("refresh", &new);
        if let Some((_, generation)) = self.store.get(&object).await? {
            self.store.delete(&object, generation).await?;
        }
        Err(UNKNOWN)
    }

    // credentials ------------------------------------------------------------

    async fn save_credential(&self, email: &str, password: String) -> Result<(), String> {
        let object = credential_object(email);
        self.cache.lock().remove(&object);
        let current = self.store.get_json::<Credential>(&object).await?;
        if current.is_none_or(|(c, _)| c.password != password) {
            self.store.put_json(&object, &Credential { password }, None).await?;
        }
        Ok(())
    }

    /// Makes the next call read the stored password again.
    pub fn forget_credential(&self, email: &str) {
        self.cache.lock().remove(&credential_object(email));
    }

    /// The account behind an access token, without touching storage.
    pub fn verify_bearer(&self, token: &str) -> Option<String> {
        self.keys.verify_access_token(&self.base, token, now_sec())
    }

    pub async fn password(&self, email: &str) -> Result<String, AuthError> {
        let object = credential_object(email);
        if let Some((p, at)) = self.cache.lock().get(&object)
            && at.elapsed() < CREDENTIAL_CACHE
        {
            return Ok(p.clone());
        }
        let found = self.store.get_json::<Credential>(&object).await.map_err(AuthError::Unavailable)?;
        let password = found.ok_or(AuthError::Denied("no credentials found for user"))?.0.password;
        let mut cache = self.cache.lock();
        cache.retain(|_, (_, at)| at.elapsed() < CREDENTIAL_CACHE);
        cache.insert(object, (password.clone(), Instant::now()));
        Ok(password)
    }
}

/// The parameter of an Authorization header of the given scheme.
pub fn auth_param<'a>(value: &'a str, scheme: &str) -> Option<&'a str> {
    let (s, rest) = value.trim_start().split_once(' ')?;
    s.eq_ignore_ascii_case(scheme).then(|| rest.trim())
}

pub fn parse_basic(param: &str) -> Option<(String, String)> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    let raw = STANDARD_NO_PAD.decode(param.trim_end_matches('=')).ok()?;
    let text = String::from_utf8_lossy(&raw);
    text.split_once(':').map(|(u, p)| (u.to_owned(), p.to_owned()))
}

fn basic(headers: &HeaderMap) -> Option<(String, String)> {
    parse_basic(auth_param(headers.get(header::AUTHORIZATION)?.to_str().ok()?, "Basic")?)
}

/// Runs `f` for GET requests only.
pub fn get_only(method: &Method, f: impl FnOnce() -> Response) -> Response {
    if method == Method::GET { f() } else { method_not_allowed() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects() {
        let c = |u: &str| Client { client_id: "c".into(), client_name: "n".into(), redirect_uris: vec![u.into()] };
        assert!(redirect_allowed(&c("https://a.example/cb"), "https://a.example/cb"));
        assert!(!redirect_allowed(&c("https://a.example/cb"), "https://a.example:444/cb"));
        assert!(!redirect_allowed(&c("https://a.example/cb"), "https://a.example/cb?x=1"));
        assert!(redirect_allowed(&c("http://localhost/cb"), "http://localhost:5123/cb"));
        assert!(redirect_allowed(&c("http://127.0.0.1:1/cb"), "http://127.0.0.1:2/cb"));
        assert!(redirect_allowed(&c("http://[::1]/cb"), "http://[::1]:9/cb"));
        assert!(!redirect_allowed(&c("http://localhost/cb"), "http://localhost:5123/other"));
        assert!(!redirect_allowed(&c("http://localhost/cb"), "http://localhost.evil.example/cb"));
        assert!(!redirect_allowed(&c("http://localhost/cb"), "http://localhost@evil.example/cb"));
        assert!(redirect_allowed(&c("cursor://anysphere/cb"), "cursor://anysphere/cb"));
    }

    #[test]
    fn metadata_documents_only_from_public_hosts() {
        assert!(metadata_url("https://client.example/oauth.json").is_some());
        for bad in [
            "http://client.example/x",
            "https://client.example/",
            "https://127.0.0.1/x",
            "https://2130706433/x",
            "https://[::1]/x",
            "https://localhost/x",
            "https://metadata.google.internal/x",
            "https://metadata/x",
            "https://a.local./x",
            "https://u:p@client.example/x",
            "https://client.example:8443/x",
            "abc",
        ] {
            assert!(metadata_url(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn authorization_headers() {
        assert_eq!(auth_param("bearer  abc ", "Bearer"), Some("abc"));
        assert_eq!(auth_param("Bearer", "Bearer"), None);
        assert_eq!(parse_basic("YUBiLmM6cDp3"), Some(("a@b.c".into(), "p:w".into())));
        assert_eq!(parse_basic("YWJj"), None);
        assert_eq!(parse_basic("%%"), None);
    }
}
