//! Replays calls recorded from the TypeScript server this one replaced and
//! compares every answer and every committed event, byte for byte.
//!
//! `tests/golden.jsonl` holds one randomly generated history per line, with the
//! clock and the calls. `GOLDEN=<file>` replays another recording instead.

use crate::things::{RawItem, State};
use crate::tools::{self, Graph, Tool};
use crate::util::clock::FIXED_MS;
use serde_json::{Value, json};

fn raw(v: &Value) -> RawItem {
    RawItem { uuid: v["uuid"].as_str().unwrap().into(), t: v["t"].as_i64().unwrap(), e: v["e"].as_str().unwrap().into(), p: v["p"].clone() }
}

/// New identifiers are random: number them in the order they were committed.
fn normalize(text: &str, commit: &str) -> String {
    let events: Vec<Value> = serde_json::from_str(commit).unwrap();
    let new = events.iter().filter(|e| e["t"] == 0).map(|e| e["uuid"].as_str().unwrap().to_owned());
    new.enumerate().fold(text.to_owned(), |s, (i, id)| s.replace(&id, &format!("<new {i}>")))
}

#[test]
fn answers_match_the_typescript_server() {
    let path = std::env::var("GOLDEN").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden.jsonl").into());
    let text = std::fs::read_to_string(path).unwrap();
    let (mut calls, mut wrong) = (0, Vec::new());
    for (n, line) in text.lines().enumerate() {
        let sc: Value = serde_json::from_str(line).unwrap();
        FIXED_MS.set(sc["now"].as_i64());
        let mut state = State::default();
        state.update(sc["items"].as_array().unwrap().iter().map(raw).collect()).unwrap();
        if let Some(bad) = sc["bad"].as_array() {
            let got = State::validate(&bad.iter().map(raw).collect::<Vec<_>>()).err();
            if json!(got) != sc["badError"] {
                wrong.push(format!("#{n} {bad:?}\n  want {}\n  got  {got:?}", sc["badError"]));
            }
        }
        for call in sc["calls"].as_array().unwrap() {
            calls += 1;
            let args = call["args"].as_object().unwrap();
            let graph = Graph::new(&state);
            let (result, commit) = match tools::find(call["name"].as_str().unwrap()).unwrap() {
                Tool::Read(f) => (f(&graph, args), None),
                Tool::Write(f) => match f(&graph, args) {
                    Ok(w) => (Ok(w.result.to_string()), Some(w.items)),
                    Err(e) => (Err(e), None),
                },
                Tool::Diagnose => unreachable!(),
            };
            let events: Vec<Value> = commit.iter().flatten().map(|i| json!({ "uuid": i.uuid, "t": i.t, "e": i.e, "p": i.p })).collect();
            let ours = json!(events).to_string();
            let theirs = call["commit"].as_str().unwrap_or("[]");
            let got = match &result {
                Ok(out) => normalize(out, &ours),
                Err(e) => format!("error: {e}"),
            };
            let want = match call["out"].as_str() {
                Some(out) => normalize(out, theirs),
                None => format!("error: {}", call["err"].as_str().unwrap()),
            };
            let (ours, theirs_n) = (normalize(&ours, &ours), normalize(theirs, theirs));
            for (what, want, got) in [("answer", &want, &got), ("commit", &theirs_n, &ours)] {
                if want != got {
                    let at = want.bytes().zip(got.bytes()).take_while(|(a, b)| a == b).count().saturating_sub(60);
                    let cut = |s: &str| String::from_utf8_lossy(&s.as_bytes()[at.min(s.len())..(at + 200).min(s.len())]).into_owned();
                    wrong.push(format!("#{n} {} {} {what}\n  want {}\n  got  {}", call["name"], call["args"], cut(want), cut(got)));
                }
            }
            // Continue from what the old server committed, so both stay alike.
            let events: Vec<Value> = serde_json::from_str(theirs).unwrap();
            state.update(events.iter().map(raw).collect()).unwrap();
        }
    }
    FIXED_MS.set(None);
    assert!(calls > 0);
    assert!(wrong.is_empty(), "{} of {calls} calls differ:\n{}", wrong.len(), wrong[..wrong.len().min(15)].join("\n"));
}
