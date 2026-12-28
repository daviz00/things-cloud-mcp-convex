//! things_diagnose: a read-only walk through the whole sync pipeline with a
//! fresh client, reported step by step.

use crate::things::{Cursor, State, ThingsClient};
use crate::tools::active_counts;
use crate::util::{date_str, iso_str, now_ts, ymd};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::time::Instant;

const STEPS: [(&str, &str); 7] = [
    ("credential_verification", "Verify Things Cloud credentials and account status"),
    ("fetch_history", "Resolve the authoritative account history and inspect other keys"),
    ("sync_history", "Sync the authoritative history to get latest server index"),
    ("paginated_fetch", "Fetch all items via paginated API"),
    ("rebuild_state", "Rebuild in-memory state from items"),
    ("data_integrity", "Check data completeness and integrity"),
    ("query_tests", "Test basic list/query operations"),
];
const TASK_KINDS: [&str; 5] = ["Task6", "Task7", "Task4", "Task3", "Task"];

pub fn mask_email(email: &str) -> String {
    match email.find('@') {
        Some(at) if at > 0 => format!("{}***@{}", email.chars().next().unwrap_or('*'), &email[at + 1..]),
        _ => "***".into(),
    }
}

/// A recognizable part of a history key. Things Cloud asks for no password with
/// a history key, so a whole one never goes into a report.
fn short(key: &str) -> String {
    format!("{}…", key.chars().take(8).collect::<String>())
}

struct Step {
    n: usize,
    description: &'static str,
    status: &'static str,
    ms: u64,
    details: Value,
    log: Vec<String>,
}

impl Step {
    fn new(n: usize) -> Self {
        Self { n, description: STEPS[n - 1].1, status: "pass", ms: 0, details: Value::Null, log: Vec::new() }
    }

    fn end(&mut self, started: Instant) {
        self.ms = started.elapsed().as_millis() as u64;
    }
}

#[derive(Default)]
pub struct Report {
    steps: Vec<Step>,
    warnings: Vec<String>,
    errors: Vec<String>,
}

impl Report {
    /// Whether the walk got as far as the last step.
    pub fn complete(&self) -> bool {
        self.steps.len() == STEPS.len() - 1
    }

    fn warn(&mut self, s: &mut Step, w: String) {
        s.log.push(format!("Warning: {w}"));
        self.warnings.push(format!("Step {}: {w}", s.n));
    }

    /// Ends the walk: `s` failed, so the steps after it are skipped.
    fn fail(mut self, mut s: Step, what: &str, details: Value, error: String) -> Self {
        s.status = "fail";
        s.details = details;
        self.errors.push(format!("Step {}: {error}", s.n));
        let next = s.n + 1;
        s.log.push(what.to_owned());
        self.steps.push(s);
        for n in next..=STEPS.len() {
            self.steps.push(Step { status: "skipped", details: json!({ "reason": "previous step failed" }), ..Step::new(n) });
        }
        self
    }

    /// Step 7: the account's own graph.
    pub fn finish(&mut self, started: Instant, synced: Result<(), String>, state: &State) {
        let mut s = Step { description: "Run sample queries against rebuilt state", ..Step::new(7) };
        let mut results = Vec::new();
        let (tasks, projects) = match &synced {
            Ok(()) => {
                s.log.push("syncAndRebuild succeeded".into());
                results.push(json!({ "name": "syncAndRebuild", "ok": true, "count": 0 }));
                active_counts(state)
            }
            Err(e) => {
                s.log.push(format!("syncAndRebuild failed: {e}"));
                results.push(json!({ "name": "syncAndRebuild", "ok": false, "count": 0, "error": e }));
                s.status = "fail";
                self.errors.push(format!("Step 7: syncAndRebuild failed: {e}"));
                (0, 0)
            }
        };
        let counts = [
            ("activeTasks", "Active tasks", tasks),
            ("activeProjects", "Active projects", projects),
            ("areas", "Areas", state.areas.len()),
            ("tags", "Tags", state.tags.len()),
        ];
        for (name, label, count) in counts {
            results.push(json!({ "name": name, "ok": true, "count": count }));
            s.log.push(format!("{label}: {count}"));
        }
        s.details = json!({ "queryResults": results });
        s.end(started);
        self.steps.push(s);
    }

    pub fn into_json(self) -> Value {
        let count = |status: &str| self.steps.iter().filter(|s| s.status == status).count();
        let summary = json!({
            "totalSteps": self.steps.len(), "passed": count("pass"), "warnings": count("warn"), "failed": count("fail"), "skipped": count("skipped"),
            "totalDurationMs": self.steps.iter().map(|s| s.ms).sum::<u64>(),
        });
        let steps: Vec<Value> = self
            .steps
            .into_iter()
            .map(|s| json!({ "step": s.n, "name": STEPS[s.n - 1].0, "description": s.description, "status": s.status, "durationMs": s.ms, "details": s.details, "log": s.log }))
            .collect();
        json!({ "steps": steps, "summary": summary, "warnings": self.warnings, "errors": self.errors })
    }
}

fn or_null(v: Vec<Value>) -> Value {
    if v.is_empty() { Value::Null } else { Value::Array(v) }
}

/// Steps 1 to 6. `finish` adds the last one.
pub async fn walk(email: &str, client: &ThingsClient) -> Report {
    let mut r = Report::default();

    // Step 1
    let mut s = Step::new(1);
    s.log.push(format!("Verifying credentials for {}", mask_email(email)));
    let t = Instant::now();
    let verified = client.verify().await;
    s.end(t);
    let verified = match verified {
        Ok(v) => v,
        Err(e) => {
            return r.fail(
                s,
                &format!("Credential verification failed: {e}"),
                json!({ "error": e.to_string() }),
                format!("credential verification failed: {e}"),
            );
        }
    };
    let own_id = verified.history_key;
    let own_short = short(&own_id);
    s.details = json!({ "accountStatus": verified.status, "historyKey": own_short, "email": mask_email(&verified.email) });
    s.log.push(format!("Account status: {}", verified.status));
    s.log.push(format!("History key from /verify: {own_short}"));
    r.steps.push(s);

    // Step 2
    let mut s = Step::new(2);
    let t = Instant::now();
    let mut history = match client.history(&own_id).await {
        Ok(h) => h,
        Err(e) => {
            s.end(t);
            let e = format!("bestHistory failed: fetch authoritative history {own_short}: {e}");
            return r.fail(s, &e, json!({ "error": e }), e.clone());
        }
    };
    let keys = match client.own_history_keys().await {
        Ok(k) => {
            if k.is_empty() {
                r.warn(&mut s, "own-history-keys returned 0 keys; falling back to account history key from /verify".into());
            }
            k
        }
        Err(e) => {
            r.warn(&mut s, format!("Histories() returned error: {e}"));
            Vec::new()
        }
    };
    let mut all = Vec::new();
    let mut own_found = false;
    for id in &keys {
        let id_short = short(id);
        let mut full = match client.history(id).await {
            Ok(h) => h,
            Err(e) => {
                s.log.push(format!("History {id_short}: failed to fetch metadata: {e}"));
                continue;
            }
        };
        let index = full.latest_server_index;
        let own = *id == own_id;
        own_found |= own;
        let mut info = json!({ "id": id_short, "latestServerIndex": index, "isOwnHistory": own, "selected": own });
        let mut line = format!("History {id_short}: serverIndex={index}, isOwnHistory={own}, selected={own}");
        if index > 0 {
            match client.items(&mut full, (index - 5).max(0)).await {
                Ok((items, _)) => {
                    let dates = items.iter().filter(|i| TASK_KINDS.contains(&i.e.as_str())).filter_map(|i| i.p.get("cd")?.as_f64());
                    if let Some(newest) = dates.max_by(f64::total_cmp).map(date_str) {
                        line += &format!(", newestItemDate={newest}");
                        info["newestItemDate"] = newest.as_str().into();
                    }
                }
                Err(e) => s.log.push(format!("History {id_short}: failed to peek items: {e}")),
            }
        }
        all.push(info);
        s.log.push(line);
    }
    if !keys.is_empty() && !own_found {
        r.warn(&mut s, format!("Account history key ({own_short}) not found in own-history-keys list"));
    }
    s.end(t);
    s.details = json!({
        "historyCount": keys.len(), "selectedHistory": own_short, "selectedServerIndexMeta": history.latest_server_index, "ownHistoryKey": own_short,
        "selectedIsSameAsOwn": true, "allHistories": or_null(all),
    });
    s.log.push(format!("Selected history: {own_short} (serverIndex={})", history.latest_server_index));
    r.steps.push(s);

    // Step 3: read the head index again.
    let mut s = Step::new(3);
    let before = history.latest_server_index;
    let t = Instant::now();
    let probe = client.items(&mut history, before).await;
    s.end(t);
    if let Err(e) = probe {
        return r.fail(s, &format!("History sync failed: {e}"), json!({ "error": e.to_string() }), format!("history sync failed: {e}"));
    }
    s.details = json!({ "preSyncServerIndex": before, "postSyncServerIndex": history.latest_server_index });
    s.log.push(format!("Server index: {before} → {} (after sync)", history.latest_server_index));
    r.steps.push(s);

    // Step 4. Pages are applied as they arrive (reported as step 5) instead of
    // holding a long history in memory.
    let mut s = Step::new(4);
    let mut state = State::default();
    let mut rebuilt: Result<(), String> = Ok(());
    let mut rebuild_ms = 0;
    let (mut total, mut pages, mut tail) = (0, Vec::new(), Vec::new());
    let mut kinds: Map<String, Value> = Map::new();
    let mut cursor = Cursor { id: own_id, ..Cursor::default() };
    let t = Instant::now();
    loop {
        let start = cursor.loaded_server_index;
        let n = pages.len() + 1;
        let (items, more) = match client.items(&mut cursor, start).await {
            Ok(p) => p,
            Err(e) => {
                s.end(t);
                let details = json!({ "error": e.to_string(), "totalItemsFetched": total, "paginationPages": n, "pages": or_null(pages), "finalServerIndex": cursor.latest_server_index });
                return r.fail(s, &format!("Page {n} failed at startIndex {start}: {e}"), details, format!("paginated fetch failed on page {n}: {e}"));
            }
        };
        if items.is_empty() {
            break;
        }
        total += items.len();
        let index = cursor.latest_server_index;
        pages.push(json!({ "page": n, "startIndex": start, "itemsFetched": items.len(), "serverIndexAfter": index }));
        s.log.push(format!("Page {n}: startIndex={start}, fetched={}, serverIndex={index}", items.len()));
        for i in &items {
            let c = kinds.entry(i.e.clone()).or_insert(json!(0));
            *c = json!(c.as_u64().unwrap_or(0) + 1);
        }
        tail.extend(items.iter().skip(items.len().saturating_sub(5)).map(|i| tail_item(&i.e, i.t, &i.p)));
        tail.drain(..tail.len().saturating_sub(5));
        if rebuilt.is_ok() {
            let t = Instant::now();
            rebuilt = state.update(items);
            rebuild_ms += t.elapsed().as_micros() as u64;
        }
        if !more {
            break;
        }
    }
    s.end(t);
    s.log.push(format!("Total items fetched: {total} across {} pages", pages.len()));
    let mut names: Vec<_> = kinds.iter().collect();
    names.sort_by_key(|(k, _)| k.to_string());
    let names: Vec<String> = names.into_iter().map(|(k, n)| format!("{k}:{n}")).collect();
    s.log.push(format!("Item types: map[{}]", names.join(" ")));
    for i in &tail {
        let text = |k: &str, label: &str| i.get(k).and_then(Value::as_str).map_or(String::new(), |v| format!(" {label}={v}"));
        s.log.push(format!(
            "Tail item: {}{}{} (action={})",
            i["kind"].as_str().unwrap_or(""),
            text("creationDate", "created"),
            text("title", "title"),
            i["action"]
        ));
    }
    s.details = json!({
        "totalItemsFetched": total, "paginationPages": pages.len(), "pages": or_null(pages),
        "finalServerIndex": if total == 0 { 0 } else { cursor.latest_server_index }, "itemTypes": kinds, "tailItems": or_null(tail),
    });
    r.steps.push(s);

    // Step 5
    let mut s = Step { ms: rebuild_ms / 1000, ..Step::new(5) };
    if let Err(e) = rebuilt {
        return r.fail(s, &format!("State rebuild failed: {e}"), json!({ "error": e }), format!("state rebuild failed: {e}"));
    }
    let (tasks, areas, tags, checklist) = (state.tasks.len(), state.areas.len(), state.tags.len(), state.checklist.len());
    s.details = json!({ "tasks": tasks, "areas": areas, "tags": tags, "checklistItems": checklist });
    s.log.push(format!("State rebuilt: {tasks} tasks, {areas} areas, {tags} tags, {checklist} checklist items"));
    r.steps.push(s);

    let s = integrity(&state, &mut r);
    r.steps.push(s);
    r
}

fn tail_item(kind: &str, action: i64, p: &Value) -> Value {
    let mut out = json!({ "kind": kind, "action": action });
    if TASK_KINDS.contains(&kind) {
        if let Some(cd) = p.get("cd").and_then(Value::as_f64) {
            out["creationDate"] = iso_str(cd).as_str().into();
        }
        if let Some(t) = p.get("tt").and_then(Value::as_str) {
            let short = if t.len() > 30 { format!("{}...", String::from_utf8_lossy(&t.as_bytes()[..30])) } else { t.to_owned() };
            out["title"] = short.into();
        }
    }
    out
}

/// Step 6
fn integrity(state: &State, r: &mut Report) -> Step {
    let mut s = Step { description: "Check data integrity and referential consistency", ..Step::new(6) };
    let started = Instant::now();
    let (mut active, mut completed, mut canceled, mut trashed) = (0, 0, 0, 0);
    let mut years: BTreeMap<i64, u64> = BTreeMap::new();
    let mut range: Option<(f64, f64)> = None;
    for t in state.tasks.values().filter(|t| t.kind == 0) {
        match t.status {
            _ if t.in_trash => trashed += 1,
            3 => completed += 1,
            2 => canceled += 1,
            _ => active += 1,
        }
        if let Some((cd, y)) = t.creation.map(|cd| (cd, ymd(cd).y)).filter(|(_, y)| *y >= 2000) {
            *years.entry(y).or_default() += 1;
            range = Some(range.map_or((cd, cd), |(a, b)| (a.min(cd), b.max(cd))));
        }
    }
    s.log.push(format!("Task status counts — active={active}, completed={completed}, canceled={canceled}, trashed={trashed}"));
    if let Some((oldest, newest)) = range {
        s.log.push(format!("Oldest task: {}", date_str(oldest)));
        s.log.push(format!("Newest task: {}", date_str(newest)));
    }
    s.log.push(format!("Year distribution: {}", years.iter().map(|(y, n)| format!("{y}={n}")).collect::<Vec<_>>().join(", ")));
    let distribution: Map<String, Value> = years.iter().map(|(y, n)| (y.to_string(), json!(n))).collect();
    s.details = json!({ "active": active, "completed": completed, "canceled": canceled, "trashed": trashed, "yearDistribution": distribution });
    let mut found = Vec::new();
    if let Some((oldest, newest)) = range {
        let days = ((now_ts() - newest) / 86_400.0) as i64;
        s.log.push(format!("Days since newest task: {days}"));
        s.details["oldestTask"] = date_str(oldest).as_str().into();
        s.details["newestTask"] = date_str(newest).as_str().into();
        s.details["daysSinceNewest"] = days.into();
        if days > 3 {
            found.push(format!("Newest task created {days} days ago ({})", date_str(newest)));
        }
    }
    for (a, b) in years.keys().zip(years.keys().skip(1)) {
        match b - a {
            ..=1 => {}
            2 => found.push(format!("Gap detected: no tasks in year {}", a + 1)),
            _ => found.push(format!("Gap detected: no tasks in years {}–{}", a + 1, b - 1)),
        }
    }
    if !found.is_empty() {
        s.status = "warn";
        s.details["warnings"] = json!(found);
    }
    for w in found {
        r.warn(&mut s, w);
    }
    s.end(started);
    s
}
