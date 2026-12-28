//! The sync and write lifecycle, end to end: HTTP in, a fake Things Cloud and a
//! fake Cloud Storage behind the server.

use crate::support::*;
use serde_json::{Value, json};
use std::time::Instant;
use tokio::time::sleep;

#[tokio::test]
async fn first_load_write_and_restart() {
    let (things, gcs, server) = setup().await;
    let found = server.call("things_find_tasks", json!({ "area": "work" })).await.unwrap();
    assert_eq!(sorted(&found, "title"), ["Write report"]);
    assert_eq!(gcs.names("").len(), 1, "the first load is saved");

    let created = server.call("things_create_task", json!({ "title": "New one", "schedule": "today", "area_uuid": AREA })).await.unwrap();
    let (uuid, event) = only_entry(things.lock().maps.last().unwrap());
    assert_eq!(
        (created["uuid"].as_str(), &event["e"], &event["p"]["tt"], &event["p"]["ar"]),
        (Some(uuid.as_str()), &json!("Task6"), &json!("New one"), &json!([AREA]))
    );

    // A new instance starts from the saved graph and fetches only what is newer.
    things.lock().reads.clear();
    let restarted = Server::start(&things, &gcs).await;
    let shown = restarted.call("things_show_task", json!({ "uuid": uuid })).await.unwrap();
    assert_eq!(shown["title"], "New one");
    assert_eq!(things.lock().reads, [3]);
    assert_eq!(things.lock().verified, 1, "a known credential is not verified again");

    // On shutdown the new entries are saved.
    restarted.app.accounts().save_all().await;
    things.lock().reads.clear();
    Server::start(&things, &gcs).await.call("things_find_tags", json!({})).await.unwrap();
    assert_eq!(things.lock().reads, [4]);
}

#[tokio::test]
async fn a_wrong_password_never_reads_the_cached_graph() {
    let (things, gcs, server) = setup().await;
    server.call("things_find_areas", json!({})).await.unwrap();
    for s in [&server, &Server::start(&things, &gcs).await] {
        let e = s.call_as(&basic("wrong"), "things_find_areas", json!({})).await.unwrap_err();
        assert!(e.starts_with("login: "), "{e}");
    }
    assert!(server.call("things_find_areas", json!({})).await.is_ok(), "the right one still works");
    // A changed password is verified, then keeps the graph.
    things.lock().reads.clear();
    server.call_as(&basic("new-pw"), "things_find_areas", json!({})).await.unwrap();
    assert!(!things.lock().reads.contains(&0));
}

#[tokio::test]
async fn parallel_reads_share_one_sync() {
    let (things, _gcs, server) = setup().await;
    server.call("things_find_tasks", json!({})).await.unwrap();
    things.push(TASK, 1, "Task6", json!({ "tt": "Renamed on the Mac", "md": now() }));
    let reads = things.lock().reads.len();
    assert_eq!(server.call("things_show_task", json!({ "uuid": TASK })).await.unwrap()["title"], "Write report", "within the debounce");
    assert_eq!(things.lock().reads.len(), reads);
    sleep(STALE).await;
    let call = || server.call("things_show_task", json!({ "uuid": TASK }));
    let (a, b, c, d) = tokio::join!(call(), call(), call(), call());
    for r in [a, b, c, d] {
        assert_eq!(r.unwrap()["title"], "Renamed on the Mac");
    }
    assert_eq!(things.lock().reads.len(), reads + 1);
}

#[tokio::test]
async fn sync_fails_closed() {
    let (things, _gcs, server) = setup().await;
    server.call("things_find_tasks", json!({})).await.unwrap();
    things.push("X", 0, "Mystery9", json!({}));
    sleep(STALE).await;
    let e = server.call("things_find_tasks", json!({})).await.unwrap_err();
    assert!(e.starts_with("sync: ") && e.contains("unsupported kind \"Mystery9\""), "{e}");
    let e = server.call("things_create_task", json!({ "title": "x" })).await.unwrap_err();
    assert!(e.starts_with("sync: "), "{e}");
    assert_eq!(things.lock().posts, 0);

    // The cursor did not move past the bad entry, and an index that goes
    // backwards in the same history is an error, not a reason to rebuild.
    things.lock().maps.pop();
    things.lock().head = Some(1);
    things.lock().reads.clear();
    let e = server.call("things_find_tasks", json!({})).await.unwrap_err();
    assert!(e.starts_with("sync: ") && e.contains("regressed"), "{e}");
    assert!(!things.lock().reads.contains(&0));
    things.lock().head = None;
    assert!(server.call("things_find_tasks", json!({})).await.is_ok());
}

#[tokio::test]
async fn an_uncertain_commit_is_reconciled_and_never_resent() {
    let (things, _gcs, server) = setup().await;
    server.call("things_find_tasks", json!({})).await.unwrap();
    things.lock().next = Next::DropAfter;
    server.call("things_edit_item", json!({ "uuid": TASK, "title": "Edited" })).await.unwrap();
    assert_eq!(things.lock().posts, 1);
    assert_eq!(server.call("things_show_task", json!({ "uuid": TASK })).await.unwrap()["title"], "Edited");

    things.lock().next = Next::DropBefore;
    let e = server.call("things_edit_item", json!({ "uuid": TASK, "title": "Lost" })).await.unwrap_err();
    assert!(e.starts_with("edit task: ") && e.ends_with("reconciliation did not confirm the commit, do not retry automatically"), "{e}");
    assert_eq!(things.lock().posts, 2);
    assert_eq!(server.call("things_show_task", json!({ "uuid": TASK })).await.unwrap()["title"], "Edited");
}

#[tokio::test]
async fn a_conflict_resyncs_and_resends_and_a_throttled_read_waits() {
    let (things, _gcs, server) = setup().await;
    server.call("things_find_tasks", json!({})).await.unwrap();
    things.lock().next = Next::Conflict;
    server.call("things_edit_item", json!({ "uuid": TASK, "title": "After conflict" })).await.unwrap();
    assert_eq!(things.lock().posts, 2);
    things.lock().throttle = true;
    sleep(STALE).await;
    assert_eq!(server.call("things_show_task", json!({ "uuid": TASK })).await.unwrap()["title"], "After conflict");
}

#[tokio::test]
async fn destructive_calls_need_confirmation() {
    let (things, _gcs, server) = setup().await;
    let e = server.call("things_delete_area", json!({ "uuid": AREA, "confirm": false })).await.unwrap_err();
    assert_eq!(e, "confirm=true is required for permanent area deletion");
    assert_eq!(things.lock().posts, 0);
    server.call("things_delete_area", json!({ "uuid": AREA, "confirm": true })).await.unwrap();
    assert_eq!(server.call("things_find_areas", json!({})).await.unwrap(), json!([]));
}

#[tokio::test]
async fn an_item_can_be_restored_from_the_trash() {
    let (_things, _gcs, server) = setup().await;
    server.call("things_edit_item", json!({ "uuid": TASK, "status": "trashed" })).await.unwrap();
    assert!(server.call("things_edit_item", json!({ "uuid": TASK, "title": "x" })).await.is_err());
    server.call("things_edit_item", json!({ "uuid": TASK, "status": "restored" })).await.unwrap();
    assert_eq!(sorted(&server.call("things_find_tasks", json!({})).await.unwrap(), "title"), ["Write report"]);
}

#[tokio::test]
async fn mail_queue_records_and_legacy_kinds_load() {
    let (things, _gcs, server) = setup().await;
    things.push("8F63FEC2-1202-43D8-80D7-55B4AC4FCA37", 0, "Command", json!({ "cd": now(), "if": { "tt": "Fwd: hello" } }));
    things.push("457jbco4TLEAXyjgnrgE6X", 2, "Command3", json!({}));
    things.push("legacy-task-id", 0, "Task2", task("Old task", json!({})));
    things.push("legacy-tag-id", 0, "Tag2", json!({ "tt": "oldtag", "ix": 0 }));
    things.push("4WfT7Xc9RdWkqhYbm5fQmA", 0, "Task6", task("", json!({ "nt": { "_t": "tx", "t": 1, "ch": 0, "v": "https://example.com" } })));
    things.push("4WfT7Xc9RdWkqhYbm5fQmB", 0, "Task6", task("", json!({})));
    let r = server.call("things_find_tasks", json!({})).await.unwrap();
    assert_eq!(sorted(&r, "title"), ["", "Old task", "Write report"]);
    assert_eq!(sorted(&server.call("things_find_tags", json!({})).await.unwrap(), "title"), ["oldtag"]);
}

#[tokio::test]
async fn a_replaced_history_is_loaded_again() {
    let (things, gcs, server) = setup().await;
    server.call("things_find_tasks", json!({})).await.unwrap();
    {
        let mut c = things.lock();
        c.history = "new-history".into();
        c.maps = vec![json!({ TASK: { "t": 0, "e": "Task6", "p": task("Recreated", json!({})) } })];
    }
    sleep(STALE).await;
    for s in [&server, &Server::start(&things, &gcs).await] {
        assert_eq!(sorted(&s.call("things_find_tasks", json!({})).await.unwrap(), "title"), ["Recreated"]);
    }
}

#[tokio::test]
async fn concurrent_writes_run_one_at_a_time() {
    let (things, _gcs, server) = setup().await;
    server.call("things_find_tasks", json!({})).await.unwrap();
    sleep(STALE).await;
    let started = Instant::now();
    let create = |title: &'static str| server.call("things_create_task", json!({ "title": title }));
    let (a, b, c) = tokio::join!(create("One"), create("Two"), create("Three"));
    assert!(a.is_ok() && b.is_ok() && c.is_ok(), "{a:?} {b:?} {c:?}");
    assert!(started.elapsed().as_millis() < 900, "the request rate limiter must not slow a write down");
    assert_eq!(things.lock().posts, 3);
    let all = server.call("things_find_tasks", json!({ "schedule": "inbox" })).await.unwrap();
    assert_eq!(sorted(&all, "title"), ["One", "Three", "Two"]);
}

#[tokio::test]
async fn an_abandoned_call_still_finishes() {
    let (things, _gcs, server) = setup().await;
    server.call("things_find_tasks", json!({})).await.unwrap();
    sleep(STALE).await;
    things.lock().throttle = true; // the pre-write sync waits a second
    let call = server.call("things_create_task", json!({ "title": "Kept" }));
    assert!(tokio::time::timeout(std::time::Duration::from_millis(300), call).await.is_err());
    sleep(STALE).await;
    assert_eq!(things.lock().posts, 1);
    let all = server.call("things_find_tasks", json!({ "schedule": "inbox" })).await.unwrap();
    assert_eq!(sorted(&all, "title"), ["Kept"]);
}

#[tokio::test]
async fn a_long_history_survives_a_restart_and_is_saved_again_as_it_grows() {
    let (things, gcs, server) = setup().await;
    things.lock().page = 500;
    for i in 0..1500 {
        things.push(&format!("T{i:021}"), 0, "Task6", task(&format!("Task {i}"), json!({ "nt": "x".repeat(400) })));
    }
    let count = |v: Value| v.as_array().unwrap().len();
    assert_eq!(count(server.call("things_find_tasks", json!({ "contains_text": "TASK 14" })).await.unwrap()), 111);
    assert_eq!(gcs.lock().puts, 1);
    for i in 0..250 {
        things.push(&format!("U{i:021}"), 0, "Task6", task("More", json!({})));
    }
    sleep(STALE).await;
    assert_eq!(count(server.call("things_find_tasks", json!({})).await.unwrap()), 1751);
    assert_eq!(gcs.lock().puts, 2);
    things.lock().reads.clear();
    let restarted = Server::start(&things, &gcs).await;
    assert_eq!(count(restarted.call("things_find_tasks", json!({})).await.unwrap()), 1751);
    assert_eq!(things.lock().reads, [1753]);
}

#[tokio::test]
async fn storage_trouble_and_damaged_objects() {
    let (things, gcs, server) = setup().await;
    server.call("things_find_tasks", json!({})).await.unwrap();
    // Short trouble is retried.
    gcs.lock().failures = 2;
    assert!(Server::start(&things, &gcs).await.call("things_find_tasks", json!({})).await.is_ok());
    // A graph that does not decrypt is built again from Things Cloud.
    let name = gcs.names("accounts/").remove(0);
    gcs.lock().objects.get_mut(&name).unwrap().0 = "garbage garbage garbage garbage".into();
    things.lock().reads.clear();
    assert!(Server::start(&things, &gcs).await.call("things_find_tasks", json!({})).await.is_ok());
    assert_eq!(things.lock().reads[0], 0);
    assert_ne!(gcs.lock().objects[&name].0, "garbage garbage garbage garbage");
}

#[tokio::test]
async fn diagnose_reports_every_step_and_is_shared() {
    let (things, _gcs, server) = setup().await;
    let r = server.call("things_diagnose", json!({})).await.unwrap();
    let steps = r["steps"].as_array().unwrap();
    assert_eq!(steps.iter().map(|s| s["status"].as_str().unwrap()).collect::<Vec<_>>(), ["pass"; 7], "{r}");
    assert_eq!(steps[3]["details"]["totalItemsFetched"], 3);
    assert_eq!(steps[4]["details"], json!({ "tasks": 1, "areas": 1, "tags": 0, "checklistItems": 0 }));
    let url = r["shareUrl"].as_str().unwrap();
    let shared = server.http.get(url).send().await.unwrap();
    assert_eq!(shared.status(), 200);
    let shared: Value = serde_json::from_slice(&shared.bytes().await.unwrap()).unwrap();
    assert_eq!(shared["steps"], r["steps"]);
    let other = url.replace(&url[url.len() - 4..], "0000");
    assert_eq!(server.http.get(other).send().await.unwrap().status(), 404);

    things.push("X", 0, "Mystery9", json!({}));
    let r = server.call("things_diagnose", json!({})).await.unwrap();
    let statuses: Vec<_> = r["steps"].as_array().unwrap().iter().map(|s| s["status"].as_str().unwrap()).collect();
    assert_eq!(statuses, ["pass", "pass", "pass", "pass", "fail", "skipped", "skipped"]);
}
