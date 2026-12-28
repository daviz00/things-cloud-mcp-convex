# AGENTS.md

Things Cloud MCP: a remote, multi-user MCP server for Things 3. One Rust binary on Google Cloud Run, with one Cloud Storage bucket as its only store.

## Build, test, deploy

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt
PROJECT=<gcp project> ./deploy.sh
```

CI runs the first three on every pull request. Deploying is manual.

## Layout

- `src/things.rs`: Things Cloud client, wire decoding and validation, the in-memory task graph (`State`), recurrence.
- `src/account.rs`: one account's sync / validate / write lifecycle and when its graph is saved.
- `src/tools.rs`: the tool handlers; `src/tools.json`: their definitions as served by tools/list. A read handler returns JSON text, a write handler returns the events to commit.
- `src/diagnose.rs`: `things_diagnose`.
- `src/mcp.rs`: the MCP endpoint, for both protocol styles (up to 2025-11-25 with `initialize`, and the stateless 2026-07-28).
- `src/oauth.rs`: the OAuth 2.1 server and the sign-in page (`src/pages/`).
- `src/http.rs`: routes, CORS, the outgoing HTTP client. `src/store.rs`: Cloud Storage. `src/crypto.rs`: encryption, tokens, digests. `src/util.rs`: calendar, JavaScript-style numbers, ordered map.
- `src/golden.rs` with `tests/golden.jsonl`: answers recorded from the TypeScript version (last at commit 36271bb), replayed byte for byte. `tests/e2e/`: the real server between a fake Things Cloud and a fake Cloud Storage.

## State

- Objects are listed at the top of `src/store.rs`. Each is AES-256-GCM sealed with its own name as associated data, and names hold only hashes. Lifecycle rules in `deploy.sh` delete expired codes and refresh tokens.
- One-time use (authorization codes, refresh tokens) relies on Cloud Storage generation preconditions.
- `accounts/*` is a cache. Losing one costs a full download of the history. Changing `State` or its fields incompatibly needs a new `SNAPSHOT_VERSION`.
- Secrets: `JWT_SECRET` and `CREDENTIALS_KEY` (base64url, 32 bytes). Rotating either signs everyone out.
- `THINGS_ENDPOINT`, `GCS_ENDPOINT`, `METADATA_ENDPOINT` and `STORAGE=memory` are for tests and local runs.

The service runs with at most one instance. During a deployment two can overlap: Things Cloud then rejects a stale write with 409, and the saved graphs are both valid.

## Safety invariants

Syncs and writes for one account run alone (the lock in `Account`), and the cursor and task graph advance together. Reads work on an immutable copy taken under that lock. Do not break this up.

Synchronization is fail-closed:

- Use the history key returned by Verify; never pick a history by size.
- A credential different from the last verified one is verified against Things Cloud before the cached graph is read.
- Initial load builds the whole graph first; incremental sync fetches into a cloned cursor and applies the validated delta atomically.
- Never fall back to a full rebuild after an incremental error. The one exception is a replaced history (Things Cloud account reset): a 404 or a regressed cursor, confirmed by Verify returning a different history key or a head below our cursor.
- Reject unknown schema versions, entity kinds, actions, malformed payloads, cursor regression and no-progress pagination. `Settings<digits>` records and the Mail to Things queue (`Command`, `Command3`, exact versions only) are ignored on purpose.

Writes:

- Validate envelopes, UUIDs, relationships, dates, recurrence and destructive confirmations before POST.
- Active lists inherit container state: a pending child of a completed, canceled or trashed heading/project is not active. Creating or moving into an inactive destination is rejected before POST.
- A transport failure or malformed response after POST is an uncertain commit: reconcile by reading history, never retry.
- 409 OutdatedAncestor is a clean rejection: sync again and resend, up to 3 times.
- 429 AbusePrevention on a GET backs off and retries up to 3 times; commits never retry on 429.
- After a confirmed commit, apply the exact events locally.
- Recurring creation is one commit with the template and its visible instance; templates stay hidden from read tools.
- Permanent area, tag and checklist deletion needs `confirm=true`; stopping recurrence needs `confirm_destructive=true`.
- A tool call runs to its end even if the client disconnects.

Never log credentials, bearer tokens, keys, emails or Things response bodies.

A Things Cloud history key works like a password: with it alone, anyone can read and write the account. Never return a whole one from a tool, put it in an error message or store it unsealed.

## Testing against production

Do not use the deployed MCP tools to test uncommitted code; use `cargo test` or a local run. Production checks are read-only unless a write to a disposable account is explicitly authorized.
