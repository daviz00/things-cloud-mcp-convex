//! Storage: small objects in one Cloud Storage bucket (or in memory, for
//! tests and local runs). Every object is AES-GCM sealed under its own name.
//!
//! | Object                         | Holds                                          |
//! | ------------------------------ | ---------------------------------------------- |
//! | `clients/<sha256>`             | a dynamically registered OAuth client          |
//! | `codes/<sha256>`               | an authorization code, valid for 10 minutes    |
//! | `refresh/<sha256>`             | a refresh token, valid for 30 days             |
//! | `credentials/<sha256 email>`   | the Things Cloud password for an account       |
//! | `accounts/<sha256 email>`      | the task graph at some history cursor          |
//! | `diagnoses/<uuid>`             | a shared diagnosis report, kept 7 days         |

use crate::crypto::Keys;
use parking_lot::Mutex;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};

type Res<T> = Result<T, String>;

/// Identifies one version of an object. `ABSENT` as a precondition means the
/// object must not exist yet.
pub type Generation = i64;
pub const ABSENT: Generation = 0;

pub struct Store {
    backend: Backend,
    keys: std::sync::Arc<Keys>,
}

enum Backend {
    Gcs(Gcs),
    Memory(Mutex<Memory>),
}

#[derive(Default)]
struct Memory {
    objects: HashMap<String, (Vec<u8>, Generation)>,
    writes: Generation,
}

impl Store {
    pub fn memory(keys: std::sync::Arc<Keys>) -> Self {
        Self { backend: Backend::Memory(Mutex::default()), keys }
    }

    pub fn gcs(http: reqwest::Client, bucket: &str, endpoint: &str, metadata: &str, keys: std::sync::Arc<Keys>) -> Self {
        let gcs = Gcs { http, bucket: bucket.into(), endpoint: endpoint.into(), metadata: metadata.into(), token: tokio::sync::Mutex::new(None) };
        Self { backend: Backend::Gcs(gcs), keys }
    }

    /// Gets ready for the first request, so it does not wait for an access token.
    pub async fn warm_up(&self) {
        if let Backend::Gcs(g) = &self.backend
            && let Err(e) = g.token().await
        {
            eprintln!("storage: {e}");
        }
    }

    /// The object's bytes, or None when it is missing or does not open with our key.
    pub async fn get(&self, name: &str) -> Res<Option<(Vec<u8>, Generation)>> {
        let found = match &self.backend {
            Backend::Gcs(g) => g.get(name).await?,
            Backend::Memory(m) => m.lock().objects.get(name).cloned(),
        };
        let Some((sealed, generation)) = found else { return Ok(None) };
        let opened = self.keys.open(name, &sealed);
        if opened.is_none() {
            eprintln!("storage: an object under {} cannot be decrypted; ignoring it", name.split('/').next().unwrap_or(""));
        }
        Ok(opened.map(|b| (b, generation)))
    }

    /// Writes the object. False when `expected` is given and is not its current generation.
    pub async fn put(&self, name: &str, data: Vec<u8>, expected: Option<Generation>) -> Res<bool> {
        let sealed = self.keys.seal(name, data);
        match &self.backend {
            Backend::Gcs(g) => g.put(name, sealed, expected).await,
            Backend::Memory(m) => {
                let mut m = m.lock();
                if expected.is_some_and(|e| e != m.objects.get(name).map_or(ABSENT, |o| o.1)) {
                    return Ok(false);
                }
                m.writes += 1;
                let generation = m.writes;
                m.objects.insert(name.into(), (sealed, generation));
                Ok(true)
            }
        }
    }

    /// Deletes that generation of the object. False when it is no longer there,
    /// so exactly one caller can win.
    pub async fn delete(&self, name: &str, generation: Generation) -> Res<bool> {
        match &self.backend {
            Backend::Gcs(g) => g.delete(name, generation).await,
            Backend::Memory(m) => {
                let mut m = m.lock();
                let current = m.objects.get(name).is_some_and(|o| o.1 == generation);
                if current {
                    m.objects.remove(name);
                }
                Ok(current)
            }
        }
    }

    pub async fn get_json<T: DeserializeOwned>(&self, name: &str) -> Res<Option<(T, Generation)>> {
        let Some((b, generation)) = self.get(name).await? else { return Ok(None) };
        serde_json::from_slice(&b).map(|v| Some((v, generation))).map_err(|_| "a stored object is malformed".into())
    }

    pub async fn put_json(&self, name: &str, v: &impl Serialize, expected: Option<Generation>) -> Res<bool> {
        self.put(name, serde_json::to_vec(v).map_err(|e| e.to_string())?, expected).await
    }
}

// ---------------------------------------------------------------------------
// Cloud Storage JSON API
// ---------------------------------------------------------------------------

struct Gcs {
    http: reqwest::Client,
    bucket: String,
    endpoint: String,
    metadata: String,
    token: tokio::sync::Mutex<Option<(String, Instant)>>,
}

const ATTEMPTS: u32 = 3;

impl Gcs {
    /// The service account's access token, from the metadata server.
    async fn token(&self) -> Res<String> {
        let mut cached = self.token.lock().await;
        if let Some((t, expires)) = &*cached
            && Instant::now() < *expires
        {
            return Ok(t.clone());
        }
        let url = format!("{}/computeMetadata/v1/instance/service-accounts/default/token", self.metadata);
        let resp = self.http.get(url).header("Metadata-Flavor", "Google").timeout(Duration::from_secs(5)).send().await;
        let body = resp.and_then(reqwest::Response::error_for_status).map_err(|_| "no access token from the metadata server")?.bytes().await;
        let v: Value = body.ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let token = v["access_token"].as_str().ok_or("the metadata server returned no access token")?.to_owned();
        let ttl = Duration::from_secs(v["expires_in"].as_u64().unwrap_or(0).saturating_sub(120));
        *cached = Some((token.clone(), Instant::now() + ttl));
        Ok(token)
    }

    /// Sends a request, retrying what Cloud Storage documents as transient.
    async fn send(&self, method: Method, path: &str, body: Option<Vec<u8>>) -> Res<reqwest::Response> {
        let mut failure = String::new();
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(100 << attempt)).await;
            }
            let mut req =
                self.http.request(method.clone(), format!("{}{path}", self.endpoint)).bearer_auth(self.token().await?).timeout(Duration::from_secs(20));
            if let Some(b) = &body {
                req = req.header("Content-Type", "application/octet-stream").body(b.clone());
            }
            match req.send().await {
                Ok(r) if r.status().is_server_error() || matches!(r.status(), StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT) => {
                    failure = format!("storage is unavailable ({})", r.status());
                }
                Ok(r) => return Ok(r),
                Err(e) => failure = format!("storage is unavailable ({})", if e.is_timeout() { "timeout" } else { "connection failed" }),
            }
        }
        Err(failure)
    }

    fn object(&self, name: &str) -> String {
        format!("/storage/v1/b/{}/o/{}", self.bucket, utf8_percent_encode(name, NON_ALPHANUMERIC))
    }

    async fn get(&self, name: &str) -> Res<Option<(Vec<u8>, Generation)>> {
        let r = self.send(Method::GET, &format!("{}?alt=media", self.object(name)), None).await?;
        match r.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Ok(None),
            s => return Err(format!("storage read failed ({s})")),
        }
        let generation = r.headers().get("x-goog-generation").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
        let generation = generation.ok_or("storage read returned no generation")?;
        let body = r.bytes().await.map_err(|_| "storage read was cut short")?;
        Ok(Some((body.into(), generation)))
    }

    async fn put(&self, name: &str, data: Vec<u8>, expected: Option<Generation>) -> Res<bool> {
        let mut path = format!("/upload/storage/v1/b/{}/o?uploadType=media&name={}", self.bucket, utf8_percent_encode(name, NON_ALPHANUMERIC));
        if let Some(g) = expected {
            path += &format!("&ifGenerationMatch={g}");
        }
        match self.send(Method::POST, &path, Some(data)).await?.status() {
            StatusCode::OK => Ok(true),
            StatusCode::PRECONDITION_FAILED => Ok(false),
            s => Err(format!("storage write failed ({s})")),
        }
    }

    async fn delete(&self, name: &str, generation: Generation) -> Res<bool> {
        match self.send(Method::DELETE, &format!("{}?ifGenerationMatch={generation}", self.object(name)), None).await?.status() {
            StatusCode::NO_CONTENT | StatusCode::OK => Ok(true),
            StatusCode::NOT_FOUND | StatusCode::PRECONDITION_FAILED => Ok(false),
            s => Err(format!("storage delete failed ({s})")),
        }
    }
}
