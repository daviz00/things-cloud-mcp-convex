//! One Things account: its history cursor, task graph and the fail-closed
//! sync / validate / write lifecycle.
//!
//! The lock in `Account` makes syncs and writes run one at a time, so cursor
//! and graph advance together. A read holds it only until the graph is fresh,
//! then works on its own immutable snapshot, so reads run in parallel.
//!
//! Things Cloud is the source of truth. The stored copy is a cache of the graph
//! at some cursor: an old one only means that more history is fetched after a
//! restart. So it is saved now and then, not after every change.

use crate::crypto::sha256_hex;
use crate::diagnose;
use crate::store::Store;
use crate::things::{Cursor, Error, RawItem, State, ThingsClient};
use crate::tools::{Args, Graph, Tool, Write};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write as _};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SYNC_DEBOUNCE: Duration = Duration::from_secs(2);
const OUTDATED_ANCESTOR_RETRIES: u32 = 3;
/// Save the graph again once this many history entries were added since.
const SAVE_EVERY: i64 = 200;
/// Accounts kept in memory; the least recently used one goes first.
const MAX_ACCOUNTS: usize = 32;
const SNAPSHOT_VERSION: u32 = 1;

pub struct Accounts {
    http: reqwest::Client,
    endpoint: String,
    store: Arc<Store>,
    open: Mutex<HashMap<String, Arc<Account>>>,
}

struct Account {
    object: String,
    used: Mutex<Instant>,
    session: tokio::sync::Mutex<Session>,
}

#[derive(Default)]
struct Session {
    loaded: bool,
    bound: Option<Bound>,
    client: Option<Arc<ThingsClient>>,
    last_sync: Option<Instant>,
    /// The history and index of the stored copy.
    saved: Option<(String, i64)>,
}

/// A graph together with the cursor and credential it belongs to.
struct Bound {
    /// Digest of the last credential that Things Cloud verified.
    cred: String,
    cursor: Cursor,
    state: Arc<State>,
}

#[derive(Serialize)]
struct SnapshotRef<'a> {
    v: u32,
    cred: &'a str,
    cursor: &'a Cursor,
    state: &'a State,
}

#[derive(Deserialize)]
struct Snapshot {
    v: u32,
    cred: String,
    cursor: Cursor,
    state: State,
}

/// A tool's result as JSON text, or its error message.
pub type ToolResult = Result<String, String>;

fn digest(email: &str, password: &str) -> String {
    sha256_hex(&format!("{}\0{password}", email.trim().to_lowercase()))
}

impl Accounts {
    pub fn new(http: reqwest::Client, endpoint: String, store: Arc<Store>) -> Self {
        Self { http, endpoint, store, open: Mutex::default() }
    }

    pub fn client(&self, email: &str, password: &str) -> ThingsClient {
        ThingsClient::new(self.http.clone(), &self.endpoint, email.trim(), password)
    }

    fn account(&self, email: &str) -> Arc<Account> {
        let key = email.trim().to_lowercase();
        let mut open = self.open.lock();
        if !open.contains_key(&key) && open.len() >= MAX_ACCOUNTS {
            let idle = open.iter().filter(|(_, a)| Arc::strong_count(a) == 1).min_by_key(|(_, a)| *a.used.lock());
            if let Some(k) = idle.map(|(k, _)| k.clone()) {
                open.remove(&k);
            }
        }
        let object = || format!("accounts/{}", sha256_hex(&key));
        let new = || Arc::new(Account { object: object(), used: Mutex::new(Instant::now()), session: Default::default() });
        let a = open.entry(key.clone()).or_insert_with(new).clone();
        *a.used.lock() = Instant::now();
        a
    }

    fn forget(&self, email: &str) {
        self.open.lock().remove(&email.trim().to_lowercase());
    }

    /// Loads the stored graph ahead of a call, while its credential is looked up.
    pub async fn preload(&self, email: &str) {
        let a = self.account(email);
        let mut s = a.session.lock().await;
        // A failure is not lost: the call itself tries again and reports it.
        let _ = self.load(&a, &mut s).await;
    }

    pub async fn call(&self, email: &str, password: &str, tool: Tool, args: &Args) -> ToolResult {
        let a = self.account(email);
        let mut s = a.session.lock().await;
        self.bind(&a, &mut s, email, password).await?;
        if matches!(tool, Tool::Diagnose) {
            drop(s);
            return self.diagnose(&a, email, password).await;
        }
        let result = match s.sync_if_stale().await {
            Err(e) => Err(format!("sync: {e}")),
            Ok(()) => match tool {
                Tool::Write(plan) => match plan(&Graph::new(s.state()), args) {
                    Ok(w) => s.write(w).await,
                    Err(e) => Err(e),
                },
                Tool::Read(read) => {
                    let state = s.state().clone();
                    self.save_if_due(&a, &mut s).await;
                    drop(s);
                    return read(&Graph::new(&state), args);
                }
                Tool::Diagnose => unreachable!("handled above"),
            },
        };
        self.save_if_due(&a, &mut s).await;
        result
    }

    async fn diagnose(&self, a: &Account, email: &str, password: &str) -> ToolResult {
        // The walk uses a client of its own, so other calls need not wait for it.
        let mut report = diagnose::walk(email.trim(), &self.client(email, password)).await;
        if report.complete() {
            let started = Instant::now();
            let mut s = a.session.lock().await;
            let synced = s.sync_if_stale().await;
            report.finish(started, synced, s.state());
        }
        Ok(report.into_json().to_string())
    }

    /// Binds the session to a verified credential. A credential that differs
    /// from the last verified one is checked against Things Cloud first, so a
    /// wrong password never reads the cached graph. The graph is built from
    /// scratch only when there is none yet or the account's history changed.
    async fn bind(&self, a: &Account, s: &mut Session, email: &str, password: &str) -> Result<(), String> {
        self.load(a, s).await?;
        let cred = digest(email, password);
        if s.bound.as_ref().is_some_and(|b| b.cred == cred) {
            s.client.get_or_insert_with(|| Arc::new(self.client(email, password)));
            return Ok(());
        }
        let login = |e: String| format!("login: {e}");
        let client = Arc::new(self.client(email, password));
        let key = client.verify().await.map_err(|e| login(e.to_string()))?.history_key;
        client.history(&key).await.map_err(|e| login(format!("get authoritative history {key}: {e}")))?;
        match &mut s.bound {
            Some(b) if b.cursor.id == key => {
                b.cred = cred;
                s.saved = None;
            }
            _ => {
                s.bound = Some(rebuild(&client, key, cred).await.map_err(login)?);
                s.last_sync = Some(Instant::now());
            }
        }
        s.client = Some(client);
        Ok(())
    }

    async fn load(&self, a: &Account, s: &mut Session) -> Result<(), String> {
        if s.loaded {
            return Ok(());
        }
        if let Some((bytes, _)) = self.store.get(&a.object).await? {
            // An unreadable copy counts as none: the graph is built again.
            match unpack(&bytes) {
                Some(snap) => {
                    s.saved = Some((snap.cursor.id.clone(), snap.cursor.loaded_server_index));
                    s.bound = Some(Bound { cred: snap.cred, cursor: snap.cursor, state: Arc::new(snap.state) });
                }
                None => eprintln!("storage: a saved graph has an unknown format; ignoring it"),
            }
        }
        s.loaded = true;
        Ok(())
    }

    async fn save_if_due(&self, a: &Account, s: &mut Session) {
        if s.unsaved() >= SAVE_EVERY {
            self.save(a, s).await;
        }
    }

    async fn save(&self, a: &Account, s: &mut Session) {
        let Some(b) = &s.bound else { return };
        let bytes = pack(&SnapshotRef { v: SNAPSHOT_VERSION, cred: &b.cred, cursor: &b.cursor, state: &b.state });
        match self.store.put(&a.object, bytes, None).await {
            Ok(_) => s.saved = Some((b.cursor.id.clone(), b.cursor.loaded_server_index)),
            Err(e) => eprintln!("storage: could not save a graph: {e}"),
        }
    }

    /// Saves every graph that moved on since it was stored. For shutdown.
    pub async fn save_all(&self) {
        let open: Vec<_> = self.open.lock().values().cloned().collect();
        for a in open {
            let mut s = a.session.lock().await;
            if s.unsaved() > 0 {
                self.save(&a, &mut s).await;
            }
        }
    }
}

fn pack(snap: &SnapshotRef) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let json = serde_json::to_vec(snap).expect("a graph is valid JSON");
    gz.write_all(&json).and_then(|()| gz.finish()).expect("writing to memory does not fail")
}

fn unpack(bytes: &[u8]) -> Option<Snapshot> {
    #[derive(Deserialize)]
    struct Version {
        v: u32,
    }
    let mut json = Vec::with_capacity(bytes.len() * 6);
    flate2::read::GzDecoder::new(bytes).read_to_end(&mut json).ok()?;
    if serde_json::from_slice::<Version>(&json).ok()?.v != SNAPSHOT_VERSION {
        return None;
    }
    serde_json::from_slice(&json).ok().filter(|s: &Snapshot| s.v == SNAPSHOT_VERSION)
}

/// Downloads the whole history. Only for a first load or a confirmed replaced
/// history; never a fallback after an incremental error. Nothing is visible to
/// callers until every page decoded and applied.
async fn rebuild(client: &ThingsClient, history: String, cred: String) -> Result<Bound, String> {
    let mut cursor = Cursor { id: history, ..Cursor::default() };
    let mut state = State::default();
    loop {
        let start = cursor.loaded_server_index;
        let (items, more) = client.items(&mut cursor, start).await.map_err(|e| format!("fetch items: {e}"))?;
        state.update(items).map_err(|e| format!("rebuild state: {e}"))?;
        if !more {
            return Ok(Bound { cred, cursor, state: Arc::new(state) });
        }
    }
}

/// An incremental sync failure, keeping what caused it.
struct SyncError {
    message: String,
    /// The old cursor no longer fits: the history may have been replaced.
    stale_cursor: bool,
}

impl Session {
    fn bound(&mut self) -> &mut Bound {
        self.bound.as_mut().expect("bind ran first")
    }

    fn state(&self) -> &Arc<State> {
        &self.bound.as_ref().expect("bind ran first").state
    }

    fn client(&self) -> Arc<ThingsClient> {
        self.client.clone().expect("bind ran first")
    }

    /// History entries the stored copy lacks.
    fn unsaved(&self) -> i64 {
        match (&self.bound, &self.saved) {
            (None, _) => 0,
            (Some(b), Some((id, index))) if *id == b.cursor.id => b.cursor.loaded_server_index - index,
            _ => i64::MAX,
        }
    }

    fn is_fresh(&self) -> bool {
        self.last_sync.is_some_and(|t| t.elapsed() < SYNC_DEBOUNCE)
    }

    async fn sync_if_stale(&mut self) -> Result<(), String> {
        if self.is_fresh() { Ok(()) } else { self.sync_or_recover().await }
    }

    /// Incremental sync, except when the account's history was replaced (a
    /// Things Cloud account reset): Things Cloud then answers 404 for the old
    /// cursor, or a current index below it. Only if Verify confirms a different
    /// history key, or a head below our cursor, is the graph rebuilt from
    /// scratch; any other error stays an error.
    async fn sync_or_recover(&mut self) -> Result<(), String> {
        if let Err(e) = self.incremental_sync(&[]).await {
            if !e.stale_cursor {
                return Err(e.message);
            }
            let client = self.client();
            let key = client.verify().await.map_err(|e| e.to_string())?.history_key;
            let head = client.history(&key).await.map_err(|e| e.to_string())?;
            let b = self.bound();
            if key == b.cursor.id && head.latest_server_index >= b.cursor.loaded_server_index {
                return Err(e.message);
            }
            let cred = b.cred.clone();
            *b = rebuild(&client, key, cred).await?;
            self.saved = None;
        }
        self.last_sync = Some(Instant::now());
        Ok(())
    }

    /// Fetches into a cloned cursor; the live cursor and graph advance only
    /// after every page decoded and the whole delta validated. Returns whether
    /// the delta holds all of `expected`.
    async fn incremental_sync(&mut self, expected: &[RawItem]) -> Result<bool, SyncError> {
        let client = self.client();
        let b = self.bound();
        let mut cursor = b.cursor.clone();
        let mut delta = Vec::new();
        loop {
            let start = cursor.loaded_server_index;
            let (items, more) = client.items(&mut cursor, start).await.map_err(|e| SyncError {
                message: format!("incremental fetch at index {start}: {e}"),
                stale_cursor: matches!(e, Error::Api { status: 404, .. } | Error::Regressed { .. }),
            })?;
            delta.extend(items);
            if !more {
                break;
            }
        }
        State::validate(&delta).map_err(|e| SyncError { message: format!("apply incremental state: {e}"), stale_cursor: false })?;
        let landed = expected.iter().all(|x| delta.iter().any(|d| d.uuid == x.uuid && d.e == x.e && d.t == x.t));
        if !delta.is_empty() {
            Arc::make_mut(&mut b.state).apply_valid(delta);
        }
        b.cursor = cursor;
        Ok(landed)
    }

    async fn write(&mut self, w: Write) -> ToolResult {
        self.commit(w.items).await.map(|()| w.result.to_string()).map_err(|e| format!("{}: {e}", w.what))
    }

    async fn commit(&mut self, items: Vec<RawItem>) -> Result<(), String> {
        if items.iter().any(|i| i.uuid.is_empty()) {
            return Err("validate commit: item UUID is required".into());
        }
        State::validate(&items).map_err(|e| format!("validate commit payload: {e}"))?;
        let client = self.client();
        let mut attempt = 0;
        loop {
            // The call synced a moment ago. If another device committed since,
            // Things Cloud answers 409 OutdatedAncestor, because the commit
            // carries our cursor as its ancestor; then sync and resend.
            if attempt > 0 || !self.is_fresh() {
                self.sync_or_recover().await.map_err(|e| format!("pre-write sync: {e}"))?;
            }
            let mut cursor = self.bound().cursor.clone();
            match client.commit(&mut cursor, &items).await {
                Ok(()) => {
                    // A confirmed commit advances exactly one index: apply the
                    // same events locally, so a later read failure cannot turn
                    // success into failure.
                    cursor.loaded_server_index = cursor.latest_server_index;
                    let b = self.bound();
                    Arc::make_mut(&mut b.state).apply_valid(items);
                    b.cursor = cursor;
                    self.last_sync = Some(Instant::now());
                    return Ok(());
                }
                Err(Error::Api { status: 409, .. }) if attempt < OUTDATED_ANCESTOR_RETRIES => attempt += 1,
                Err(e @ Error::Uncertain(_)) => {
                    // Never retry: read the authoritative history to see whether it landed.
                    return match self.incremental_sync(&items).await {
                        Ok(true) => Ok(()),
                        _ => Err(format!("{e}; reconciliation did not confirm the commit, do not retry automatically")),
                    };
                }
                Err(e) => return Err(format!("commit rejected: {e}")),
            }
        }
    }
}

/// Runs a tool to the end even if the caller goes away, so a write is never
/// abandoned between its commit and the local update.
pub async fn run(accounts: Arc<Accounts>, email: String, password: String, tool: Tool, args: Args) -> ToolResult {
    let (a, e) = (accounts.clone(), email.clone());
    let task = tokio::spawn(async move { a.call(&e, &password, tool, &args).await });
    task.await.unwrap_or_else(|_| {
        // Whatever it left in memory is suspect: start again from the stored copy.
        accounts.forget(&email);
        Err("internal error: the tool stopped unexpectedly".into())
    })
}
