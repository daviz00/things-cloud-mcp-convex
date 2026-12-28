//! The 23 MCP tools (`things_diagnose` lives in diagnose.rs). A handler reads
//! the account's `State` and returns its result as compact JSON text. A write
//! handler returns the envelopes to commit instead; account.rs validates,
//! syncs, commits and applies them.

use crate::things::{Ids, RawItem, State, Task, midnight, new_uuid, next_occurrence_after, recurrence_end};
use crate::util::{Id, Js, Num, Ymd, date_str, days_in_month, iso_str, js_trim, now_ts, num, utc_midnight, ymd};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

pub type Args = Map<String, Value>;
type Res<T> = Result<T, String>;

/// Tool definitions exactly as served by tools/list, minified.
pub static DEFINITIONS: LazyLock<String> = LazyLock::new(|| {
    let v: Value = serde_json::from_str(include_str!("tools.json")).expect("tools.json is valid");
    v.to_string()
});

/// A write: the events to commit and the result to report once they landed.
pub struct Write {
    /// Prefix for a failure, such as "create task".
    pub what: &'static str,
    pub items: Vec<RawItem>,
    pub result: Value,
}

type Read = fn(&Graph, &Args) -> Res<String>;
type Plan = fn(&Graph, &Args) -> Res<Write>;

#[derive(Clone, Copy)]
pub enum Tool {
    Read(Read),
    Write(Plan),
    Diagnose,
}

pub fn find(name: &str) -> Option<Tool> {
    Some(match name {
        "things_find_tasks" => Tool::Read(find_tasks),
        "things_show_task" => Tool::Read(show_task),
        "things_show_project" => Tool::Read(show_project),
        "things_find_projects" => Tool::Read(find_projects),
        "things_find_headings" => Tool::Read(find_headings),
        "things_find_areas" => Tool::Read(find_areas),
        "things_find_tags" => Tool::Read(|g, _| out(&g.tag_list())),
        "things_overview" => Tool::Read(overview),
        "things_debug_raw" => Tool::Read(debug_raw),
        "things_create_task" => Tool::Write(create_task),
        "things_create_heading" => Tool::Write(create_heading),
        "things_create_project" => Tool::Write(create_project),
        "things_create_area" => Tool::Write(create_area),
        "things_create_tag" => Tool::Write(create_tag),
        "things_edit_area" => Tool::Write(edit_area),
        "things_delete_area" => Tool::Write(delete_area),
        "things_edit_tag" => Tool::Write(edit_tag),
        "things_delete_tag" => Tool::Write(delete_tag),
        "things_edit_item" => Tool::Write(edit_item),
        "things_add_checklist_item" => Tool::Write(add_checklist_item),
        "things_edit_checklist_item" => Tool::Write(edit_checklist_item),
        "things_delete_checklist_item" => Tool::Write(delete_checklist_item),
        "things_diagnose" => Tool::Diagnose,
        _ => return None,
    })
}

fn out<T: Serialize>(v: &T) -> Res<String> {
    serde_json::to_string(v).map_err(|e| format!("encode result: {e}"))
}

// ---------------------------------------------------------------------------
// Argument access. Models send loosely typed values, so booleans and integers
// are also accepted as strings.
// ---------------------------------------------------------------------------

fn string<'a>(a: &'a Args, k: &str) -> &'a str {
    a.get(k).and_then(Value::as_str).unwrap_or("")
}

fn string_or<'a>(a: &'a Args, k: &str, default: &'a str) -> &'a str {
    a.get(k).and_then(Value::as_str).unwrap_or(default)
}

fn boolean(a: &Args, k: &str) -> bool {
    match a.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        _ => false,
    }
}

/// A plain decimal integer with an optional sign.
fn parse_int(s: &str) -> Option<i64> {
    s.parse().ok()
}

fn integer(a: &Args, k: &str, default: i64) -> i64 {
    match a.get(k) {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(default),
        Some(Value::String(s)) => parse_int(s).unwrap_or(default),
        _ => default,
    }
}

fn require<'a>(a: &'a Args, k: &str) -> Res<&'a str> {
    a.get(k).and_then(Value::as_str).ok_or_else(|| format!("{k} is required"))
}

fn require_non_empty<'a>(a: &'a Args, k: &str) -> Res<&'a str> {
    let v = js_trim(string(a, k));
    if v.is_empty() { Err(format!("{k} is required and must not be empty")) } else { Ok(v) }
}

fn require_confirm(a: &Args, what: &str) -> Res<()> {
    if boolean(a, "confirm") { Ok(()) } else { Err(format!("confirm=true is required for permanent {what} deletion")) }
}

// ---------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedDate {
    sec: i64,
    /// The calendar date in its own offset.
    local: Ymd,
}

fn digits(b: &[u8]) -> Option<i64> {
    b.iter().try_fold(0, |n, c| c.is_ascii_digit().then(|| n * 10 + i64::from(c - b'0')))
}

/// RFC 3339, or YYYY-MM-DD as UTC midnight.
fn parse_date(s: &str) -> Option<ParsedDate> {
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, m, d) = (digits(&b[..4])?, digits(&b[5..7])?, digits(&b[8..10])?);
    if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return None;
    }
    let day = utc_midnight(y, m, d);
    let local = ymd(day as f64);
    let Some((t, time)) = b[10..].split_first() else { return Some(ParsedDate { sec: day, local }) };
    if !matches!(t, b'T' | b't') || time.len() < 9 || time[2] != b':' || time[5] != b':' {
        return None;
    }
    let (h, mi, se) = (digits(&time[..2])?, digits(&time[3..5])?, digits(&time[6..8])?);
    if h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let mut rest = &time[8..];
    if rest[0] == b'.' {
        let n = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return None;
        }
        rest = &rest[1 + n..];
    }
    let offset = match rest {
        b"Z" | b"z" => 0,
        [sign @ (b'+' | b'-'), hh @ .., b':', m1, m2] if hh.len() == 2 => {
            let (oh, om) = (digits(hh)?, digits(&[*m1, *m2])?);
            if oh > 23 || om > 59 {
                return None;
            }
            (oh * 60 + om) * if *sign == b'-' { -1 } else { 1 }
        }
        _ => return None,
    };
    Some(ParsedDate { sec: day + h * 3600 + mi * 60 + se - offset * 60, local })
}

/// HH:MM as seconds after midnight.
fn parse_time(s: &str) -> Option<i64> {
    let (h, m) = s.split_once(':')?;
    let (h, m) = (parse_int(h)?, parse_int(m)?);
    ((0..=23).contains(&h) && (0..=59).contains(&m)).then_some(h * 3600 + m * 60)
}

fn offset_to_time(secs: i64) -> Id {
    compact_str::format_compact!("{:0>2}:{:0>2}", (secs / 3600).to_string(), (secs % 3600 / 60).to_string())
}

fn today() -> Ymd {
    ymd(now_ts())
}

fn today_midnight() -> i64 {
    midnight(today())
}

fn today_end() -> f64 {
    (today_midnight() + 86_399) as f64
}

fn after_1970(sec: Option<f64>) -> Option<f64> {
    sec.filter(|s| ymd(*s).y > 1970)
}

// ---------------------------------------------------------------------------
// Wire payloads
// ---------------------------------------------------------------------------

fn text_note(s: &str) -> Value {
    let mut crc = flate2::Crc::new();
    crc.update(s.as_bytes());
    json!({ "_t": "tx", "ch": crc.sum(), "v": s, "t": 1 })
}

fn extension() -> Value {
    json!({ "sn": {}, "_t": "oo" })
}

/// A repeating rule in Things' wire format, or None for "none".
fn parse_recurrence(input: &str, from: Ymd) -> Res<Option<Value>> {
    let s = js_trim(input).to_lowercase();
    if s.is_empty() || s == "none" {
        return Ok(None);
    }
    let every = |unit: &str| s.strip_prefix("every ").and_then(|r| r.strip_suffix(unit));
    let count = |n: &str| parse_int(n).filter(|n| *n >= 1).ok_or_else(|| format!("invalid recurrence: {s}"));
    let (fu, fa, of) = if s == "daily" {
        (16, 1, json!([{ "dy": 0 }]))
    } else if let Some(n) = every(" days") {
        (16, count(n)?, json!([{ "dy": 0 }]))
    } else if s == "weekly" {
        (256, 1, json!([{ "wd": from.wd }]))
    } else if let Some(days) = s.strip_prefix("weekly:") {
        (256, 1, parse_weekdays(days)?)
    } else if let Some(n) = every(" weeks") {
        (256, count(n)?, json!([{ "wd": from.wd }]))
    } else if s == "monthly" {
        (8, 1, json!([{ "dy": 0 }]))
    } else if s == "monthly:last" {
        (8, 1, json!([{ "dy": -1 }]))
    } else if let Some(day) = s.strip_prefix("monthly:") {
        let d = parse_int(day).filter(|d| (1..=31).contains(d)).ok_or_else(|| format!("invalid monthly day: {day}"))?;
        (8, 1, json!([{ "dy": d - 1 }]))
    } else if s == "yearly" {
        (4, 1, json!([{ "dy": 0, "mo": 0 }]))
    } else {
        return Err(format!(
            "unsupported recurrence format: {s} (try: daily, weekly, weekly:mon,wed, monthly, monthly:15, monthly:last, yearly, every N days, every N weeks)"
        ));
    };
    let start = midnight(from);
    Ok(Some(json!({ "rrv": 4, "tp": 0, "rc": 0, "ts": 0, "ed": 64_092_211_200_i64, "ia": start, "sr": start, "fu": fu, "fa": fa, "of": of })))
}

fn parse_weekdays(s: &str) -> Res<Value> {
    const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
    let mut days = Vec::new();
    for p in s.split(',').map(js_trim) {
        let wd = DAYS.iter().position(|d| *d == p).ok_or_else(|| format!("unknown weekday: {p} (use: sun,mon,tue,wed,thu,fri,sat)"))?;
        days.push(json!({ "wd": wd }));
    }
    Ok(Value::Array(days))
}

fn split_uuids(csv: &str) -> Vec<&str> {
    csv.split(',').map(js_trim).filter(|s| !s.is_empty()).collect()
}

fn item(uuid: &str, t: i64, e: &str, p: Value) -> RawItem {
    RawItem { uuid: uuid.to_owned(), p, e: e.to_owned(), t }
}

fn task6(uuid: &str, t: i64, p: Value) -> RawItem {
    item(uuid, t, "Task6", p)
}

/// Shallow `Object.assign`.
fn assign(target: &mut Value, from: Value) {
    if let (Value::Object(t), Value::Object(f)) = (target, from) {
        t.extend(f);
    }
}

fn with(base: &Value, changes: Value) -> Value {
    let mut v = base.clone();
    assign(&mut v, changes);
    v
}

/// The non-empty string arguments a write uses.
struct Opts<'a>(Vec<(&'static str, &'a str)>);

impl<'a> Opts<'a> {
    fn collect(a: &'a Args, keys: &[&'static str]) -> Self {
        Self(keys.iter().map(|k| (*k, string(a, k))).filter(|(_, v)| !v.is_empty()).collect())
    }

    fn get(&self, k: &str) -> Option<&'a str> {
        self.0.iter().find(|(key, _)| *key == k).map(|(_, v)| *v)
    }
}

const TASK: i64 = 0;
const PROJECT: i64 = 1;
const HEADING: i64 = 2;

/// Payload for a new task, project or heading. `opts` were validated before.
fn new_payload(kind: i64, title: &str, opts: &Opts, ix: i64) -> Res<Value> {
    let (mut st, mut sb) = (i64::from(kind != TASK), 0);
    let mut start: Option<i64> = None;
    match opts.get("schedule") {
        None | Some("inbox") => {}
        Some("today") => (st, start) = (1, Some(today_midnight())),
        Some("tonight") => (st, start, sb) = (1, Some(today_midnight()), 1),
        Some("anytime") => st = 1,
        Some("someday") => st = 2,
        Some(v) => (st, start) = (2, parse_date(v).map(|d| d.sec)),
    }
    if opts.get("schedule") == Some("inbox") {
        st = 0;
    }
    let list = |k: &str| opts.get(k).map_or_else(|| json!([]), |v| json!([v]));
    if opts.get("schedule").is_none() && ["project_uuid", "heading_uuid", "area_uuid"].iter().any(|k| opts.get(k).is_some()) {
        st = 1;
    }
    let reminder = opts.get("reminder_date").and_then(parse_date).zip(opts.get("reminder_time").and_then(parse_time));
    let rr = match opts.get("recurrence") {
        Some(r) => parse_recurrence(r, opts.get("schedule").and_then(parse_date).map_or_else(today, |d| d.local))?,
        None => None,
    };
    Ok(json!({
        "tp": kind, "sr": start, "dds": null, "rt": [], "rmd": reminder.map(|r| r.0.sec), "ss": 0, "tr": false, "dl": [], "icp": false,
        "st": st, "ar": list("area_uuid"), "tt": title, "do": 0, "lai": null, "tir": start, "tg": split_uuids(opts.get("tags").unwrap_or("")),
        "agr": list("heading_uuid"), "ix": ix, "cd": num(now_ts()), "lt": false, "icc": 0, "md": null, "ti": 0,
        "dd": opts.get("deadline").and_then(parse_date).map(|d| d.sec), "ato": reminder.map(|r| r.1),
        "nt": opts.get("note").map_or_else(|| json!({ "_t": "tx", "ch": 0, "v": "", "t": 1 }), text_note),
        "icsd": rr.as_ref().map(|_| today_midnight()), "pr": list("project_uuid"), "rp": null, "acrd": null, "sp": null,
        "sb": sb, "rr": rr, "xx": extension(),
    }))
}

/// A recurring item is one commit holding a hidden template and its visible instance.
fn create_items(uuid: &str, payload: Value) -> Res<Vec<RawItem>> {
    if payload["rr"].is_null() {
        return Ok(vec![task6(uuid, 0, payload)]);
    }
    let from = payload["tir"].as_i64().map_or_else(today, |t| ymd(t as f64));
    let next = next_occurrence_after(&payload["rr"], from).ok_or("could not compute next recurrence date")?;
    let template_uuid = new_uuid();
    let template = with(&payload, json!({ "icsd": today_midnight(), "rt": [], "sr": next, "tir": next, "st": 1, "sb": 0 }));
    let instance = with(&payload, json!({ "rr": null, "icsd": null, "rt": [template_uuid] }));
    Ok(vec![task6(&template_uuid, 0, template), task6(uuid, 0, instance)])
}

/// The new template when an existing task starts to repeat.
fn template_for_edit(task: &Task, a: &Args, rr: Value, next: i64) -> Value {
    let or = |k: &str, current: &str| -> String { Some(string(a, k)).filter(|s| !s.is_empty()).unwrap_or(current).to_owned() };
    let list = |l: &Ids| l.as_ref().filter(|l| !l.is_empty()).map_or(Value::Null, |l| json!(l));
    let (mut areas, mut projects, mut headings) = (list(&task.areas), list(&task.parents), list(&task.action_groups));
    for (i, k) in ["area_uuid", "project_uuid", "heading_uuid"].into_iter().enumerate() {
        let v = string(a, k);
        if !v.is_empty() {
            let slot = |j: usize| if i == j { json!([v]) } else { json!([]) };
            (areas, projects, headings) = (slot(0), slot(1), slot(2));
        }
    }
    let tags = match string(a, "tags") {
        "" => list(&task.tags),
        csv => json!(split_uuids(csv)),
    };
    let deadline = match string(a, "deadline") {
        "none" => None,
        v => parse_date(v).map(|d| d.sec).or_else(|| task.deadline.map(|d| d.floor() as i64)),
    };
    json!({
        "tp": task.kind, "sr": next, "dds": null, "rt": [], "rmd": null, "ss": 0, "tr": false, "dl": list(&task.delegates), "icp": false, "st": 1,
        "ar": areas, "tt": or("title", &task.title), "do": task.due_order, "lai": null, "tir": next, "tg": tags, "agr": headings, "ix": task.index,
        "cd": num(now_ts()), "lt": false, "icc": 0, "md": null, "ti": 0, "dd": deadline, "ato": task.alarm_offset, "nt": text_note(&or("note", &task.note)),
        "icsd": today_midnight(), "pr": projects, "rp": null, "acrd": null, "sp": null, "sb": 0, "rr": rr, "xx": extension(),
    })
}

// ---------------------------------------------------------------------------
// Graph helpers
// ---------------------------------------------------------------------------

fn list(ids: &Ids) -> &[Id] {
    ids.as_deref().unwrap_or(&[])
}

fn contains(ids: &Ids, s: &str) -> bool {
    list(ids).iter().any(|x| x == s)
}

impl Task {
    fn is_template(&self) -> bool {
        self.repeater.is_some()
    }

    /// The shell of a task created and abandoned without typing anything. A
    /// blank title with a note (a link saved from a share sheet) is a real task.
    fn is_untitled(&self) -> bool {
        js_trim(&self.title).is_empty() && js_trim(&self.note).is_empty()
    }

    fn effective_scheduled(&self) -> Option<f64> {
        self.today_ref.or(self.scheduled)
    }

    fn scheduled_for_today_or_past(&self) -> bool {
        matches!(self.schedule, 1 | 2) && self.effective_scheduled().is_some_and(|d| d <= today_end())
    }

    fn schedule_str(&self) -> &'static str {
        let evening = self.start_bucket == 1;
        let date = self.effective_scheduled();
        if self.status == 0 && self.scheduled_for_today_or_past() {
            return if evening { "tonight" } else { "today" };
        }
        match self.schedule {
            1 if date.is_some_and(|d| midnight(ymd(d)) == today_midnight()) => {
                if evening {
                    "tonight"
                } else {
                    "today"
                }
            }
            1 => "anytime",
            2 if date.is_some() => "upcoming",
            2 => "someday",
            _ => "inbox",
        }
    }
}

fn status_str(s: i64) -> &'static str {
    match s {
        3 => "completed",
        2 => "canceled",
        _ => "pending",
    }
}

#[derive(Serialize)]
struct Named<'a> {
    uuid: &'a str,
    name: &'a str,
}

#[derive(Serialize)]
struct Titled<'a> {
    uuid: &'a str,
    title: &'a str,
}

#[derive(Serialize)]
struct TagOut<'a> {
    uuid: &'a str,
    title: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    shorthand: &'a str,
    #[serde(rename = "parentIds", skip_serializing_if = "<[Id]>::is_empty")]
    parents: &'a [Id],
}

#[derive(Serialize)]
struct CheckOut<'a> {
    uuid: &'a str,
    title: &'a str,
    status: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TaskOut<'a> {
    uuid: &'a str,
    r#type: &'static str,
    title: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    note: &'a str,
    status: &'static str,
    schedule: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scheduled_date: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deadline_date: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reminder_time: Option<Id>,
    is_recurring: bool,
    /// Only present, as false, on a projected occurrence.
    #[serde(skip_serializing_if = "Option::is_none")]
    materialized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    creation_date: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    modification_date: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    completion_date: Option<Id>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    areas: Vec<Named<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<Named<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<Named<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    checklist: Vec<CheckOut<'a>>,
}

pub struct Graph<'s> {
    pub s: &'s State,
}

/// A task to list, and whether it is a projected occurrence.
type Candidate<'t> = (&'t Task, bool);

fn sort_by_index(v: &mut [Candidate]) {
    v.sort_by_key(|(t, _)| t.index);
}

fn equal_fold(a: &str, b: &str) -> bool {
    a == b || a.to_lowercase() == b.to_lowercase() || a.to_uppercase() == b.to_uppercase()
}

/// `needle` is already lowercase.
fn contains_fold(hay: &str, needle: &str) -> bool {
    if hay.is_ascii() {
        let n = needle.as_bytes();
        return hay.as_bytes().windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
    }
    hay.to_lowercase().contains(needle)
}

impl<'s> Graph<'s> {
    pub fn new(s: &'s State) -> Self {
        Self { s }
    }

    fn template_for(&self, t: &Task) -> Option<&'s Task> {
        self.s.tasks.get(list(&t.recurrence).first()?).filter(|t| t.is_template())
    }

    fn effective_tags<'a>(&self, t: &'a Task) -> &'a [Id]
    where
        's: 'a,
    {
        match list(&t.tags) {
            [] => self.template_for(t).map_or(&[], |t| list(&t.tags)),
            ids => ids,
        }
    }

    fn effective_areas<'a>(&self, t: &'a Task) -> &'a [Id]
    where
        's: 'a,
    {
        match list(&t.areas) {
            [] => self.template_for(t).map_or(&[], |t| list(&t.areas)),
            ids => ids,
        }
    }

    fn heading_of(&self, t: &Task) -> Option<&'s Task> {
        self.s.tasks.get(list(&t.action_groups).first()?)
    }

    /// The project a task is in, directly or through its heading.
    fn project_id<'a>(&self, t: &'a Task) -> Option<&'a Id>
    where
        's: 'a,
    {
        match list(&t.parents) {
            [first, ..] => Some(first),
            [] => list(&self.heading_of(t)?.parents).first(),
        }
    }

    fn matches_project(&self, t: &Task, project: &str) -> bool {
        contains(&t.parents, project) || self.heading_of(t).is_some_and(|h| contains(&h.parents, project))
    }

    fn matches_area(&self, t: &Task, area: &str) -> bool {
        self.effective_areas(t).iter().any(|a| a == area) || self.project_id(t).and_then(|p| self.s.tasks.get(p)).is_some_and(|p| contains(&p.areas, area))
    }

    /// Every container in the chain must be pending (and outside Trash unless
    /// `include_trash`). Missing references and cycles fail closed.
    fn has_pending_ancestors(&self, task: &Task, include_trash: bool) -> bool {
        fn visit(s: &State, item: &Task, trash: bool, path: &mut Vec<Id>) -> bool {
            list(&item.parents).iter().chain(list(&item.action_groups)).all(|id| {
                let Some(c) = s.tasks.get(id) else { return false };
                if c.status != 0 || (!trash && c.in_trash) || path.contains(id) {
                    return false;
                }
                path.push(id.clone());
                let ok = visit(s, c, trash, path);
                path.pop();
                ok
            })
        }
        if list(&task.parents).is_empty() && list(&task.action_groups).is_empty() {
            return true;
        }
        visit(self.s, task, include_trash, &mut vec![task.uuid.clone()])
    }

    fn is_effectively_active(&self, t: &Task) -> bool {
        t.status == 0 && !t.in_trash && self.has_pending_ancestors(t, false)
    }

    /// Templates that already have an open, visible occurrence.
    fn templates_with_open_occurrence(&self) -> HashSet<&'s str> {
        let open = |t: &&Task| t.status == 0 && !t.in_trash && !t.is_template();
        self.s.tasks.values().filter(open).flat_map(|t| list(&t.recurrence)).map(Id::as_str).collect()
    }

    /// The next occurrence of a repeating to-do that Things has not created yet.
    fn projected_occurrence(&self, tpl: &Task, open: &HashSet<&str>) -> Option<Task> {
        if !tpl.is_template() || tpl.in_trash || tpl.is_untitled() || open.contains(tpl.uuid.as_str()) {
            return None;
        }
        let next = tpl.today_ref?;
        if recurrence_end(tpl.repeater.as_ref()?).is_some_and(|end| end < next) {
            return None;
        }
        Some(Task { repeater: None, recurrence: Some(vec![tpl.uuid.clone()]), status: 0, schedule: 2, scheduled: Some(next), completion: None, ..tpl.clone() })
    }

    fn projected_occurrences(&self) -> Vec<Task> {
        let open = self.templates_with_open_occurrence();
        self.s.tasks.values().filter_map(|t| self.projected_occurrence(t, &open)).collect()
    }

    /// Every task, then the projected occurrences.
    fn candidates<'a>(&self, projected: &'a [Task]) -> impl Iterator<Item = Candidate<'a>>
    where
        's: 'a,
    {
        let s: &'a State = self.s;
        s.tasks.values().map(|t| (t, false)).chain(projected.iter().map(|t| (t, true)))
    }

    fn named<'a, T: 'a>(ids: &'a [Id], get: impl Fn(&str) -> Option<&'a T>, title: impl Fn(&'a T) -> &'a str) -> Vec<Named<'a>> {
        ids.iter().filter_map(|id| get(id).map(|x| Named { uuid: id, name: title(x) })).collect()
    }

    fn output<'a>(&self, (t, projected): Candidate<'a>) -> TaskOut<'a>
    where
        's: 'a,
    {
        let s: &'a State = self.s;
        let area_names = |ids: &'a [Id]| Self::named(ids, |id| s.areas.get(id), |a| a.title.as_str());
        let project = self.project_id(t).and_then(|id| s.tasks.get(id).map(|p| (id, p)));
        let mut areas = area_names(self.effective_areas(t));
        if let (true, Some((_, p))) = (areas.is_empty(), project) {
            areas = area_names(list(&p.areas));
        }
        TaskOut {
            uuid: &t.uuid,
            r#type: if t.kind == PROJECT { "project" } else { "task" },
            title: &t.title,
            note: &t.note,
            status: status_str(t.status),
            schedule: t.schedule_str(),
            scheduled_date: after_1970(t.effective_scheduled()).map(date_str),
            deadline_date: after_1970(t.deadline).map(date_str),
            reminder_time: t.alarm_offset.map(offset_to_time),
            is_recurring: !list(&t.recurrence).is_empty() || t.is_template(),
            materialized: projected.then_some(false),
            creation_date: after_1970(t.creation).map(iso_str),
            modification_date: after_1970(t.modification).map(iso_str),
            completion_date: after_1970(t.completion).map(iso_str),
            areas,
            project: project.map(|(id, p)| Named { uuid: id, name: &p.title }),
            tags: Self::named(self.effective_tags(t), |id| s.tags.get(id), |t| t.title.as_str()),
            checklist: Vec::new(),
        }
    }

    fn outputs<'a>(&self, tasks: &[Candidate<'a>]) -> Vec<TaskOut<'a>>
    where
        's: 'a,
    {
        tasks.iter().map(|c| self.output(*c)).collect()
    }

    fn tag_list(&self) -> Vec<TagOut<'s>> {
        self.s.tags.values().map(|t| TagOut { uuid: &t.uuid, title: &t.title, shorthand: &t.shorthand, parents: list(&t.parents) }).collect()
    }

    /// The index that puts a new item above the ones that match.
    fn top_index(&self, matches: impl Fn(&Task) -> bool) -> i64 {
        let min = self.s.tasks.values().filter(|t| matches(t)).map(|t| t.index).min().unwrap_or(1);
        min.saturating_sub(1).max(1)
    }

    // validation -------------------------------------------------------------

    fn validate_task(&self, uuid: &str) -> Res<&'s Task> {
        self.s.tasks.get(uuid).filter(|t| !t.in_trash).ok_or_else(|| format!("task not found: {uuid}"))
    }

    fn validate_container(&self, uuid: &str, kind: i64, name: &str) -> Res<&'s Task> {
        let t = self.s.tasks.get(uuid).filter(|t| t.kind == kind).ok_or_else(|| format!("{name} not found: {uuid}"))?;
        if t.in_trash {
            return Err(format!("{name} is in trash: {uuid}"));
        }
        if t.status != 0 {
            return Err(format!("{name} is {}: {uuid}", status_str(t.status)));
        }
        Ok(t)
    }

    fn validate_area(&self, uuid: &str) -> Res<()> {
        if self.s.areas.contains(uuid) { Ok(()) } else { Err(format!("area not found: {uuid}")) }
    }

    fn validate_tag(&self, uuid: &str) -> Res<()> {
        if self.s.tags.contains(uuid) { Ok(()) } else { Err(format!("tag not found: {uuid}")) }
    }

    fn validate_checklist(&self, uuid: &str) -> Res<()> {
        if self.s.checklist.contains(uuid) { Ok(()) } else { Err(format!("checklist item not found: {uuid}")) }
    }

    fn validate_tag_parent(&self, tag: &str, parent: &str) -> Res<()> {
        if tag == parent {
            return Err(format!("tag cannot be its own parent: {tag}"));
        }
        self.validate_tag(parent)?;
        let mut visited: Vec<&str> = Vec::new();
        let mut cur = parent;
        loop {
            if cur == tag {
                return Err(format!("tag parent would create a cycle involving {tag}"));
            }
            if visited.contains(&cur) {
                return Err(format!("existing tag hierarchy contains a cycle at {cur}"));
            }
            visited.push(cur);
            match self.s.tags.get(cur).and_then(|t| list(&t.parents).first()) {
                Some(next) if !next.is_empty() => cur = next,
                _ => return Ok(()),
            }
        }
    }

    fn validate_opts(&self, o: &Opts) -> Res<()> {
        let (area, project, heading) = (o.get("area_uuid"), o.get("project_uuid"), o.get("heading_uuid"));
        if area.is_some() && (project.is_some() || heading.is_some()) {
            return Err("area_uuid cannot be combined with project_uuid or heading_uuid".into());
        }
        if let Some(p) = project {
            self.validate_container(p, PROJECT, "project")?;
        }
        if let Some(h) = heading {
            let t = self.validate_container(h, HEADING, "heading")?;
            if !self.has_pending_ancestors(t, false) {
                return Err(format!("heading is inside an inactive project: {h}"));
            }
            if let Some(p) = project.filter(|p| !contains(&t.parents, p)) {
                return Err(format!("heading {h} does not belong to project {p}"));
            }
        }
        if let Some(a) = area {
            self.validate_area(a)?;
        }
        if let Some(csv) = o.get("tags") {
            let ids = split_uuids(csv);
            if ids.is_empty() {
                return Err("at least one tag UUID is required".into());
            }
            ids.into_iter().try_for_each(|id| self.validate_tag(id))?;
        }
        if let Some(s) = o.get("schedule").filter(|s| !matches!(*s, "today" | "tonight" | "anytime" | "someday" | "inbox") && parse_date(s).is_none()) {
            return Err(format!("invalid schedule: {s}"));
        }
        if let Some(d) = o.get("deadline").filter(|d| parse_date(d).is_none()) {
            return Err(format!("invalid deadline: {d}"));
        }
        match (o.get("reminder_date"), o.get("reminder_time")) {
            (None, None) => Ok(()),
            (Some(d), Some(_)) if parse_date(d).is_none() => Err(format!("invalid reminder_date: {d}")),
            (Some(_), Some(t)) if parse_time(t).is_none() => Err(format!("invalid reminder_time: {t}")),
            (Some(_), Some(_)) => Ok(()),
            _ => Err("reminder_date and reminder_time must be provided together".into()),
        }
    }
}

// ---------------------------------------------------------------------------
// Read handlers
// ---------------------------------------------------------------------------

/// The filters things_find_tasks and things_find_projects share.
struct Filters<'a> {
    schedule: &'a str,
    status: &'a str,
    in_trash: bool,
    scheduled: Range,
    deadline: Range,
    created: Range,
    text: String,
    area: Option<&'a str>,
    project: Option<&'a str>,
    tag: Option<&'a str>,
}

struct Range {
    before: Option<f64>,
    after: Option<f64>,
}

impl Range {
    fn read(a: &Args, before: &str, after: &str) -> Res<Self> {
        let date = |k: &str| match string(a, k) {
            "" => Ok(None),
            v => parse_date(v).map(|d| Some(d.sec as f64)).ok_or_else(|| format!("invalid date: {v}")),
        };
        Ok(Self { before: date(before)?, after: date(after)? })
    }

    fn accepts(&self, v: Option<f64>) -> bool {
        self.before.is_none_or(|b| v.is_some_and(|v| v < b)) && self.after.is_none_or(|a| v.is_some_and(|v| v > a))
    }
}

/// Whether a status filter other than "pending" accepts the task.
fn status_matches(t: &Task, filter: &str) -> Option<bool> {
    match filter {
        "completed" => Some(t.status == 3),
        "canceled" => Some(t.status == 2),
        _ => None,
    }
}

impl<'a> Filters<'a> {
    fn read(g: &Graph<'a>, a: &'a Args, with_project: bool) -> Res<Self> {
        let (scheduled, deadline, created) = (
            Range::read(a, "scheduled_before", "scheduled_after")?,
            Range::read(a, "deadline_before", "deadline_after")?,
            Range::read(a, "created_before", "created_after")?,
        );
        let find = |kind: &str, hit: &dyn Fn(&str) -> Option<&'a Id>| match string(a, kind) {
            "" => Ok(None),
            name => hit(name).map(|id| Some(id.as_str())).ok_or_else(|| format!("{kind} not found: {name}")),
        };
        let s = g.s;
        let area = find("area", &|n| s.areas.values().find(|x| equal_fold(&x.title, n)).map(|x| &x.uuid))?;
        let project =
            if with_project { find("project", &|n| s.tasks.values().find(|x| x.kind == PROJECT && equal_fold(&x.title, n)).map(|x| &x.uuid))? } else { None };
        let tag = find("tag", &|n| s.tags.values().find(|x| equal_fold(&x.title, n)).map(|x| &x.uuid))?;
        Ok(Self {
            schedule: string(a, "schedule"),
            status: string_or(a, "status", "pending"),
            in_trash: boolean(a, "in_trash"),
            scheduled,
            deadline,
            created,
            text: string(a, "contains_text").to_lowercase(),
            area,
            project,
            tag,
        })
    }

    fn accepts(&self, g: &Graph, t: &Task) -> bool {
        let schedule = match self.schedule {
            "" => true,
            "today" => t.scheduled_for_today_or_past(),
            "tonight" => t.scheduled_for_today_or_past() && t.start_bucket == 1,
            s => t.schedule_str() == s,
        };
        schedule
            && self.scheduled.accepts(t.effective_scheduled())
            && self.deadline.accepts(t.deadline)
            && self.created.accepts(Some(t.creation.unwrap_or(f64::NEG_INFINITY)))
            && self.tag.is_none_or(|tag| g.effective_tags(t).iter().any(|x| x == tag))
            && (self.text.is_empty() || contains_fold(&t.title, &self.text) || contains_fold(&t.note, &self.text))
    }
}

fn find_tasks(g: &Graph, a: &Args) -> Res<String> {
    let f = Filters::read(g, a, true)?;
    let projected = g.projected_occurrences();
    let mut hits: Vec<Candidate> = g
        .candidates(&projected)
        .filter(|(t, _)| {
            !matches!(t.kind, PROJECT | HEADING)
                && !t.is_template()
                && (f.in_trash || !t.in_trash)
                && status_matches(t, f.status).unwrap_or_else(|| t.status == 0 && g.has_pending_ancestors(t, f.in_trash))
                && !t.is_untitled()
                && f.accepts(g, t)
                && f.area.is_none_or(|x| g.matches_area(t, x))
                && f.project.is_none_or(|x| g.matches_project(t, x))
        })
        .collect();
    if matches!(f.schedule, "today" | "tonight") {
        // The Today list's own order: This Evening last, then the newest reference date first.
        hits.sort_by(|(x, _), (y, _)| {
            let by_date = match (x.today_ref, y.today_ref) {
                (Some(i), Some(j)) => j.total_cmp(&i),
                (None, None) => Ordering::Equal,
                (None, _) => Ordering::Greater,
                (_, None) => Ordering::Less,
            };
            x.start_bucket.cmp(&y.start_bucket).then(by_date).then(x.today_index.cmp(&y.today_index))
        });
    } else {
        sort_by_index(&mut hits);
    }
    out(&g.outputs(&hits))
}

fn find_projects(g: &Graph, a: &Args) -> Res<String> {
    let f = Filters::read(g, a, false)?;
    let mut hits: Vec<Candidate> = g
        .candidates(&[])
        .filter(|(t, _)| {
            t.kind == PROJECT
                && !t.is_template()
                && !t.is_untitled()
                && (f.in_trash || !t.in_trash)
                && status_matches(t, f.status).unwrap_or(t.status == 0)
                && f.accepts(g, t)
                && f.area.is_none_or(|x| contains(&t.areas, x))
        })
        .collect();
    sort_by_index(&mut hits);
    out(&g.outputs(&hits))
}

fn by_prefix<'s>(g: &Graph<'s>, a: &Args) -> Res<&'s Task> {
    let prefix = require(a, "uuid")?;
    g.s.tasks.values().find(|t| t.uuid.starts_with(prefix)).ok_or_else(|| format!("task not found: {prefix}"))
}

fn show_task(g: &Graph, a: &Args) -> Res<String> {
    let t = by_prefix(g, a)?;
    let projected;
    let shown = if t.is_template() {
        projected = g
            .projected_occurrence(t, &g.templates_with_open_occurrence())
            .ok_or_else(|| format!("{} is a recurring template; query its open occurrence via things_find_tasks instead", t.uuid))?;
        (&projected, true)
    } else {
        (t, false)
    };
    let mut o = g.output(shown);
    let items = g.s.checklist.values().filter(|c| contains(&c.tasks, &t.uuid));
    o.checklist = items.map(|c| CheckOut { uuid: &c.uuid, title: &c.title, status: status_str(c.status) }).collect();
    out(&o)
}

fn show_project(g: &Graph, a: &Args) -> Res<String> {
    #[derive(Serialize)]
    struct Heading<'a> {
        uuid: &'a str,
        title: &'a str,
        tasks: Vec<TaskOut<'a>>,
    }
    #[derive(Serialize)]
    struct Project<'a> {
        #[serde(flatten)]
        project: TaskOut<'a>,
        headings: Vec<Heading<'a>>,
        #[serde(rename = "unfiledTasks")]
        unfiled: Vec<TaskOut<'a>>,
    }
    let uuid = require(a, "uuid")?;
    let status = string_or(a, "status", "pending");
    let project = g.s.tasks.get(uuid).filter(|t| t.kind == PROJECT).ok_or_else(|| format!("project not found: {uuid}"))?;
    let mut headings: Vec<(&Task, Vec<Candidate>)> = g.headings(uuid).map(|t| (t, Vec::new())).collect();
    headings.sort_by_key(|(t, _)| t.index);
    let place: HashMap<&str, usize> = headings.iter().enumerate().map(|(i, (t, _))| (t.uuid.as_str(), i)).collect();
    let projected = g.projected_occurrences();
    let mut unfiled: Vec<Candidate> = Vec::new();
    for (t, p) in g.candidates(&projected) {
        if t.in_trash || matches!(t.kind, PROJECT | HEADING) || t.is_template() || !g.matches_project(t, uuid) || t.is_untitled() {
            continue;
        }
        if status_matches(t, status).unwrap_or(t.status == 0) {
            match list(&t.action_groups).iter().find_map(|id| place.get(id.as_str())) {
                Some(&i) => headings[i].1.push((t, p)),
                None => unfiled.push((t, p)),
            }
        }
    }
    sort_by_index(&mut unfiled);
    out(&Project {
        project: g.output((project, false)),
        headings: headings
            .into_iter()
            .map(|(h, mut tasks)| {
                sort_by_index(&mut tasks);
                Heading { uuid: &h.uuid, title: &h.title, tasks: g.outputs(&tasks) }
            })
            .collect(),
        unfiled: g.outputs(&unfiled),
    })
}

impl<'s> Graph<'s> {
    fn headings(&self, project: &str) -> impl Iterator<Item = &'s Task> {
        self.s.tasks.values().filter(move |t| t.kind == HEADING && !t.in_trash && contains(&t.parents, project))
    }
}

fn find_headings(g: &Graph, a: &Args) -> Res<String> {
    out(&g.headings(require(a, "project_uuid")?).map(|t| Titled { uuid: &t.uuid, title: &t.title }).collect::<Vec<_>>())
}

fn find_areas(g: &Graph, _: &Args) -> Res<String> {
    out(&g.s.areas.values().map(|x| Titled { uuid: &x.uuid, title: &x.title }).collect::<Vec<_>>())
}

fn overview(g: &Graph, a: &Args) -> Res<String> {
    #[derive(Serialize)]
    struct AreaOut<'a> {
        uuid: &'a str,
        title: &'a str,
        projects: Vec<TaskOut<'a>>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Overview<'a> {
        tags: Vec<TagOut<'a>>,
        areas: Vec<AreaOut<'a>>,
        today_tasks: Vec<TaskOut<'a>>,
        upcoming_tasks: Vec<TaskOut<'a>>,
    }
    let lookahead = match integer(a, "lookahead_days", 7) {
        n if n <= 0 => 7,
        n => n,
    };
    let mut areas: Vec<(&str, &str, Vec<Candidate>)> = g.s.areas.values().map(|x| (x.uuid.as_str(), x.title.as_str(), Vec::new())).collect();
    areas.sort_by(|x, y| x.1.encode_utf16().cmp(y.1.encode_utf16()));
    let place: HashMap<&str, usize> = areas.iter().enumerate().map(|(i, x)| (x.0, i)).collect();
    let mut no_area = Vec::new();
    for t in g.s.tasks.values().filter(|t| t.kind == PROJECT && t.status == 0 && !t.in_trash) {
        match list(&t.areas).iter().find_map(|id| place.get(id.as_str())) {
            Some(&i) => areas[i].2.push((t, false)),
            None => no_area.push((t, false)),
        }
    }
    if !no_area.is_empty() {
        areas.push(("", "(No Area)", no_area));
    }

    let end = today_end();
    let cutoff = end + lookahead as f64 * 86_400.0;
    let soon = |d: Option<f64>| d.is_some_and(|d| d > end && d <= cutoff);
    let projected = g.projected_occurrences();
    let (mut today, rest): (Vec<Candidate>, Vec<Candidate>) = g
        .candidates(&projected)
        .filter(|(t, _)| t.kind != HEADING && !t.is_template() && t.status == 0 && !t.is_untitled() && g.is_effectively_active(t))
        .partition(|(t, _)| t.scheduled_for_today_or_past());
    sort_by_index(&mut today);
    let due = |t: &Task| t.scheduled.into_iter().chain(t.deadline).fold(f64::INFINITY, f64::min);
    let mut upcoming: Vec<Candidate> = rest.into_iter().filter(|(t, _)| soon(t.scheduled) || soon(t.deadline)).collect();
    upcoming.sort_by(|(x, _), (y, _)| due(x).total_cmp(&due(y)));
    out(&Overview {
        tags: g.tag_list(),
        areas: areas
            .into_iter()
            .map(|(uuid, title, mut projects)| {
                sort_by_index(&mut projects);
                AreaOut { uuid, title, projects: g.outputs(&projects) }
            })
            .collect(),
        today_tasks: g.outputs(&today),
        upcoming_tasks: g.outputs(&upcoming),
    })
}

fn debug_raw(g: &Graph, a: &Args) -> Res<String> {
    #[derive(Serialize)]
    struct Raw<'a> {
        uuid: &'a str,
        tt: &'a str,
        tp: i64,
        ss: i64,
        st: i64,
        ix: i64,
        ti: i64,
        r#do: i64,
        sb: i64,
        tr: bool,
        ar: &'a Ids,
        pr: &'a Ids,
        agr: &'a Ids,
        tg: &'a Ids,
        rt: &'a Ids,
        dl: &'a Ids,
        nt: &'a str,
        cd: Num,
        md: Option<Num>,
        sr: Option<Num>,
        dd: Option<Num>,
        sp: Option<Num>,
        tir: Option<Num>,
        ato: Option<i64>,
        rr: Option<Js<'a>>,
    }
    let t = by_prefix(g, a)?;
    out(&Raw {
        uuid: &t.uuid,
        tt: &t.title,
        tp: t.kind,
        ss: t.status,
        st: t.schedule,
        ix: t.index,
        ti: t.today_index,
        r#do: t.due_order,
        sb: t.start_bucket,
        tr: t.in_trash,
        ar: &t.areas,
        pr: &t.parents,
        agr: &t.action_groups,
        tg: &t.tags,
        rt: &t.recurrence,
        dl: &t.delegates,
        nt: &t.note,
        cd: Num(t.creation.unwrap_or(-62_135_596_800.0)),
        md: t.modification.map(Num),
        sr: t.scheduled.map(Num),
        dd: t.deadline.map(Num),
        sp: t.completion.map(Num),
        tir: t.today_ref.map(Num),
        ato: t.alarm_offset,
        rr: t.repeater.as_deref().map(Js),
    })
}

// ---------------------------------------------------------------------------
// Write handlers
// ---------------------------------------------------------------------------

fn write(what: &'static str, items: Vec<RawItem>, result: Value) -> Res<Write> {
    Ok(Write { what, items, result })
}

fn create_task(g: &Graph, a: &Args) -> Res<Write> {
    let title = require_non_empty(a, "title")?;
    let opts = Opts::collect(
        a,
        &["note", "schedule", "deadline", "project_uuid", "heading_uuid", "area_uuid", "tags", "checklist", "reminder_date", "reminder_time", "recurrence"],
    );
    g.validate_opts(&opts)?;
    let checklist: Vec<&str> = opts.get("checklist").map_or(Vec::new(), |c| c.split(',').map(js_trim).collect());
    let ix = g.top_index(|t| {
        t.kind == TASK
            && !t.in_trash
            && t.status == 0
            && opts.get("project_uuid").is_none_or(|p| contains(&t.parents, p))
            && opts.get("heading_uuid").is_none_or(|h| contains(&t.action_groups, h))
    });
    let uuid = new_uuid();
    let mut items = create_items(&uuid, new_payload(TASK, title, &opts, ix)?)?;
    if checklist.contains(&"") {
        return Err("checklist items must not be empty".into());
    }
    items.extend(checklist.iter().enumerate().map(|(i, title)| new_checklist_item(&new_uuid(), title, i as i64, &uuid)));
    write("create task", items, json!({ "status": "created", "uuid": uuid, "title": title }))
}

fn new_checklist_item(uuid: &str, title: &str, ix: i64, task: &str) -> RawItem {
    let p = json!({ "cd": num(now_ts()), "md": null, "tt": title, "ss": 0, "sp": null, "ix": ix, "ts": [task], "lt": false, "xx": extension() });
    item(uuid, 0, "ChecklistItem3", p)
}

fn create_project(g: &Graph, a: &Args) -> Res<Write> {
    let title = require_non_empty(a, "title")?;
    let opts = Opts::collect(a, &["note", "schedule", "deadline", "area_uuid", "tags", "reminder_date", "reminder_time", "recurrence"]);
    g.validate_opts(&opts)?;
    let ix = g.top_index(|t| t.kind == PROJECT && !t.in_trash && t.status == 0 && opts.get("area_uuid").is_none_or(|x| contains(&t.areas, x)));
    let uuid = new_uuid();
    let items = create_items(&uuid, new_payload(PROJECT, title, &opts, ix)?)?;
    write("create project", items, json!({ "status": "created", "uuid": uuid, "title": title }))
}

fn create_heading(g: &Graph, a: &Args) -> Res<Write> {
    let title = require_non_empty(a, "title")?;
    let project = require_non_empty(a, "project_uuid").map_err(|_| "project_uuid is required")?;
    let opts = Opts(vec![("project_uuid", project)]);
    g.validate_opts(&opts)?;
    let ix = g.top_index(|t| t.kind == HEADING && !t.in_trash && t.status == 0 && contains(&t.parents, project));
    let uuid = new_uuid();
    write("create heading", vec![task6(&uuid, 0, new_payload(HEADING, title, &opts, ix)?)], json!({ "status": "created", "uuid": uuid, "title": title }))
}

fn create_area(_: &Graph, a: &Args) -> Res<Write> {
    let name = require_non_empty(a, "name")?;
    let uuid = new_uuid();
    let p = json!({ "tt": name, "ix": 0, "tg": [], "xx": extension() });
    write("create area", vec![item(&uuid, 0, "Area3", p)], json!({ "status": "created", "uuid": uuid, "name": name }))
}

fn create_tag(g: &Graph, a: &Args) -> Res<Write> {
    let name = require_non_empty(a, "name")?;
    let shorthand = Some(string(a, "shorthand")).filter(|s| !s.is_empty());
    let parent = Some(string(a, "parent_uuid")).filter(|s| !s.is_empty());
    if let Some(p) = parent {
        g.validate_tag_parent("", p)?;
    }
    let uuid = new_uuid();
    let p = json!({ "tt": name, "ix": -1237, "sh": shorthand, "pn": parent.into_iter().collect::<Vec<_>>(), "xx": extension() });
    write("create tag", vec![item(&uuid, 0, "Tag4", p)], json!({ "status": "created", "uuid": uuid, "name": name }))
}

fn updated(uuid: &str) -> Value {
    json!({ "status": "updated", "uuid": uuid })
}

fn deleted(uuid: &str) -> Value {
    json!({ "status": "deleted", "uuid": uuid })
}

fn edit_area(g: &Graph, a: &Args) -> Res<Write> {
    let uuid = require(a, "uuid")?;
    g.validate_area(uuid)?;
    let name = require_non_empty(a, "name")?;
    write("edit area", vec![item(uuid, 1, "Area3", json!({ "tt": name }))], updated(uuid))
}

fn delete_area(g: &Graph, a: &Args) -> Res<Write> {
    require_confirm(a, "area")?;
    let uuid = require(a, "uuid")?;
    g.validate_area(uuid)?;
    write("delete area", vec![item(uuid, 2, "Area3", json!({}))], deleted(uuid))
}

fn edit_tag(g: &Graph, a: &Args) -> Res<Write> {
    let uuid = require(a, "uuid")?;
    g.validate_tag(uuid)?;
    let mut p = Map::new();
    for (arg, field) in [("name", "tt"), ("shorthand", "sh")] {
        let v = string(a, arg);
        if !v.is_empty() {
            p.insert(field.into(), v.into());
        }
    }
    let parent = string(a, "parent_uuid");
    if !parent.is_empty() {
        g.validate_tag_parent(uuid, parent)?;
        p.insert("pn".into(), json!([parent]));
    }
    if p.is_empty() {
        return Err("at least one field (name, shorthand, parent_uuid) must be provided".into());
    }
    write("edit tag", vec![item(uuid, 1, "Tag4", Value::Object(p))], updated(uuid))
}

fn delete_tag(g: &Graph, a: &Args) -> Res<Write> {
    require_confirm(a, "tag")?;
    let uuid = require(a, "uuid")?;
    g.validate_tag(uuid)?;
    write("delete tag", vec![item(uuid, 2, "Tag4", json!({}))], deleted(uuid))
}

fn edit_item(g: &Graph, a: &Args) -> Res<Write> {
    let uuid = require(a, "uuid")?;
    // Only a restore may name an item in the Trash.
    let target = match g.s.tasks.get(uuid) {
        Some(t) if string(a, "status") == "restored" => t,
        _ => g.validate_task(uuid)?,
    };
    if target.is_template() {
        return Err(format!(
            "{uuid} is the projected next occurrence of a recurring to-do (materialized:false); it cannot be completed or edited until Things materializes the real occurrence on next app sync. To change the repeating rule, edit an existing occurrence with the recurrence parameter."
        ));
    }
    g.validate_opts(&Opts::collect(a, &["project_uuid", "heading_uuid", "area_uuid", "tags"]))?;
    const FIELDS: [&str; 12] = [
        "title",
        "note",
        "schedule",
        "deadline",
        "area_uuid",
        "project_uuid",
        "heading_uuid",
        "tags",
        "reminder_date",
        "reminder_time",
        "recurrence",
        "status",
    ];
    if !FIELDS.iter().any(|k| a.contains_key(*k)) {
        return Err("at least one editable field must be provided".into());
    }

    let mut u = json!({ "md": num(now_ts()) });
    let mut items = Vec::new();
    if a.contains_key("title") {
        let v = js_trim(string(a, "title"));
        if v.is_empty() {
            return Err("title must not be empty".into());
        }
        u["tt"] = v.into();
    }
    if a.contains_key("note") {
        u["nt"] = text_note(string(a, "note"));
    }
    let schedule = string(a, "schedule");
    let planned = |st: i64, start: Option<i64>| json!({ "st": st, "sr": start, "tir": start });
    match schedule {
        "" => {}
        "today" => assign(&mut u, with(&planned(1, Some(today_midnight())), json!({ "sb": 0 }))),
        "tonight" => assign(&mut u, with(&planned(1, Some(today_midnight())), json!({ "sb": 1 }))),
        "anytime" => assign(&mut u, with(&planned(1, None), json!({ "sb": 0 }))),
        "someday" => assign(&mut u, with(&planned(2, None), json!({ "sb": 0 }))),
        "inbox" => assign(&mut u, with(&planned(0, None), json!({ "sb": 0 }))),
        v => assign(&mut u, planned(2, Some(parse_date(v).ok_or_else(|| format!("invalid schedule: {v}"))?.sec))),
    }
    match string(a, "deadline") {
        "" => {}
        "none" => u["dd"] = Value::Null,
        v => u["dd"] = parse_date(v).ok_or_else(|| format!("invalid deadline: {v}"))?.sec.into(),
    }
    // A move sets one container and clears the others.
    for (i, k) in ["area_uuid", "project_uuid", "heading_uuid"].into_iter().enumerate() {
        let v = string(a, k);
        if !v.is_empty() {
            let slot = |j: usize| if i == j { json!([v]) } else { json!([]) };
            assign(&mut u, json!({ "ar": slot(0), "pr": slot(1), "agr": slot(2) }));
            if schedule.is_empty() {
                assign(&mut u, planned(1, None));
            }
        }
    }
    if a.contains_key("tags") {
        u["tg"] = json!(split_uuids(string(a, "tags")));
    }
    match string(a, "reminder_date") {
        "" if a.contains_key("reminder_time") => return Err("reminder_date and reminder_time must be provided together".into()),
        "" => {}
        "none" => assign(&mut u, json!({ "rmd": null, "ato": null })),
        v => {
            let (d, t) = parse_date(v).zip(parse_time(string(a, "reminder_time"))).ok_or("valid reminder_date and reminder_time must be provided together")?;
            assign(&mut u, json!({ "rmd": d.sec, "ato": t }));
        }
    }

    let recurrence = string(a, "recurrence");
    if !recurrence.is_empty() {
        let old = list(&target.recurrence).first();
        if let Some(id) = old.filter(|id| !g.s.tasks.get(id).is_some_and(Task::is_template)) {
            return Err(format!("recurring template not found or invalid: {id}"));
        }
        if recurrence == "none" {
            if !boolean(a, "confirm_destructive") {
                return Err("confirm_destructive=true is required to permanently stop recurrence".into());
            }
            assign(&mut u, json!({ "rt": [], "rr": null, "icsd": null }));
        } else {
            let from = if schedule.is_empty() { target.effective_scheduled().map(ymd) } else { parse_date(schedule).map(|d| d.local) }.unwrap_or_else(today);
            let rr = parse_recurrence(recurrence, from)?.ok_or("invalid recurrence")?;
            let next = next_occurrence_after(&rr, from).ok_or("could not compute next recurrence date")?;
            let template = new_uuid();
            items.push(task6(&template, 0, template_for_edit(target, a, rr, next)));
            assign(&mut u, json!({ "rt": [template], "rr": null, "icsd": null }));
        }
        if let Some(id) = old {
            items.push(task6(id, 1, json!({ "md": num(now_ts()), "tr": true })));
        }
    }
    match string(a, "status") {
        "" => {}
        "completed" => assign(&mut u, json!({ "ss": 3, "sp": num(now_ts()) })),
        "canceled" => assign(&mut u, json!({ "ss": 2, "sp": num(now_ts()) })),
        "pending" => assign(&mut u, json!({ "ss": 0, "sp": null })),
        "trashed" => u["tr"] = true.into(),
        "restored" => u["tr"] = false.into(),
        s => return Err(format!("invalid status: {s}")),
    }
    items.push(task6(uuid, 1, u));
    write("edit task", items, updated(uuid))
}

fn add_checklist_item(g: &Graph, a: &Args) -> Res<Write> {
    let task = require(a, "task_uuid")?;
    let title = require_non_empty(a, "title")?;
    g.validate_task(task)?;
    let uuid = new_uuid();
    let items = vec![new_checklist_item(&uuid, title, integer(a, "index", 0), task)];
    write("add checklist item", items, json!({ "status": "created", "uuid": uuid, "task_uuid": task }))
}

fn edit_checklist_item(g: &Graph, a: &Args) -> Res<Write> {
    let uuid = require(a, "uuid")?;
    g.validate_checklist(uuid)?;
    let mut p = json!({ "md": num(now_ts()) });
    let title = string(a, "title");
    if !title.is_empty() {
        p["tt"] = title.into();
    }
    let ix = integer(a, "index", -1);
    if ix >= 0 {
        p["ix"] = ix.into();
    }
    if let Some(done) = a.get("completed") {
        assign(&mut p, if *done == Value::Bool(true) { json!({ "ss": 3, "sp": num(now_ts()) }) } else { json!({ "ss": 0, "sp": null }) });
    }
    if p.as_object().is_some_and(|p| p.len() == 1) {
        return Err("at least one field (title, index, completed) must be provided".into());
    }
    write("edit checklist item", vec![item(uuid, 1, "ChecklistItem3", p)], updated(uuid))
}

fn delete_checklist_item(g: &Graph, a: &Args) -> Res<Write> {
    require_confirm(a, "checklist item")?;
    let uuid = require(a, "uuid")?;
    g.validate_checklist(uuid)?;
    write("delete checklist item", vec![item(uuid, 2, "ChecklistItem3", json!({}))], deleted(uuid))
}

/// Active tasks and projects, for things_diagnose.
pub fn active_counts(s: &State) -> (usize, usize) {
    let g = Graph::new(s);
    let tasks = s.tasks.values().filter(|t| t.kind == TASK && g.is_effectively_active(t)).count();
    (tasks, s.tasks.values().filter(|t| t.kind == PROJECT && t.status == 0 && !t.in_trash).count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions_and_handlers_agree() {
        let defs: Vec<Value> = serde_json::from_str(&DEFINITIONS).unwrap();
        assert_eq!(defs.len(), 23);
        for d in &defs {
            let name = d["name"].as_str().unwrap();
            let read_only = d["annotations"]["readOnlyHint"] == true;
            match find(name).unwrap_or_else(|| panic!("no handler for {name}")) {
                Tool::Write(_) => assert!(!read_only, "{name}"),
                _ => assert!(read_only, "{name}"),
            }
        }
    }

    #[test]
    fn dates() {
        let d = parse_date("2024-02-29").unwrap();
        assert_eq!((d.sec, d.local.wd), (1_709_164_800, 4));
        let t = parse_date("2024-03-01T01:30:00.5+05:30").unwrap();
        assert_eq!((t.sec, t.local.d), (1_709_236_800, 1));
        assert_eq!(parse_date("2024-03-01t00:00:00z").unwrap().sec, 1_709_251_200);
        for bad in [
            "",
            "2023-02-29",
            "2024-13-01",
            "2024-1-1",
            "2024-01-00",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00+0530",
            "2024-01-01T00:00:00.Z",
            "2024-01-01 ",
            "2024-01-01T00:00:00+24:00",
            "２024-01-01",
        ] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
        assert_eq!(parse_time("9:05"), Some(32_700));
        assert_eq!(parse_time("24:00"), None);
        assert_eq!(offset_to_time(32_700), "09:05");
    }

    #[test]
    fn recurrence_rules() {
        let from = parse_date("2024-01-31").unwrap().local; // a Wednesday
        let next = |rule: &str| date_str(next_occurrence_after(&parse_recurrence(rule, from).unwrap().unwrap(), from).unwrap() as f64);
        assert_eq!(next("daily"), "2024-02-01");
        assert_eq!(next("Every 3 days"), "2024-02-03");
        assert_eq!(next("weekly"), "2024-02-07");
        assert_eq!(next("weekly:mon, fri"), "2024-02-02");
        assert_eq!(next("weekly:mon,tue"), "2024-02-05");
        assert_eq!(next("every 2 weeks"), "2024-02-14");
        assert_eq!(next("monthly"), "2024-03-02"); // 31 February carries over
        assert_eq!(next("yearly"), "2025-01-31");
        for bad in ["every 0 days", "every x weeks", "monthly:32", "weekly:", "weekly:foo", "hourly"] {
            assert!(parse_recurrence(bad, from).is_err(), "{bad}");
        }
        assert_eq!(parse_recurrence(" None ", from), Ok(None));
    }
}
