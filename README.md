# Things Cloud MCP — Convex edition

A self-hostable MCP server that lets AI assistants (Claude, ChatGPT, or any MCP client) read and manage your **Things 3** to-dos through **Things Cloud**. No Mac needs to be running.

This is a port of [wbopan/things-cloud-mcp](https://github.com/wbopan/things-cloud-mcp) (MIT) from Cloudflare Workers to [Convex](https://convex.dev). The Things Cloud client, sync engine and all 23 tools in `src/` come from upstream; the hosting layer was rewritten, and `src/` has two small, commented performance changes (see below).

## How it runs on Convex

| Cloudflare original | Convex port |
| --- | --- |
| Worker router + OAuth 2.1 server | HTTP action (`convex/http.ts`) |
| D1 tables (clients, codes, tokens, credentials, diagnoses) | Convex tables (`convex/schema.ts`, `convex/db.ts`) |
| One Durable Object per account (serialized ops, SQLite graph) | One account row (lease lock, version, cursor) + the task graph as chunked JSON rows, guarded by a version compare-and-swap (`convex/db.ts`) |
| Things sync / tools | Same code in `src/`, driven by `convex/engine.ts` straight from the HTTP action in the default Convex runtime (no cold starts). Only an account's first full download runs in a Node action (`convex/account.ts`) for the extra memory. |

How a tool call runs:

- **One query** loads the encrypted credential, the account state and (for read-only tools) the snapshot.
- **Read-only tools run lock-free and in parallel.** They sync with Things Cloud only if the last sync is older than 2 s, and persist what they learned only if nobody changed the account meanwhile and no write holds the lock.
- **Writes take the account lock**, so they run one at a time as on a Durable Object, and persist with a compare-and-swap. This preserves the upstream fail-closed sync guarantees (see `AGENTS.md`).
- Nothing is written when nothing changed.

Measured on a real account (≈620 KB graph), server-side:

| Call | Time |
| --- | --- |
| Read, sequential | ~0.15–0.19 s (≈30 ms inside the 2 s sync window) |
| Five parallel reads, cold | 0.16–0.58 s |
| Write (sync + commit + persist) | ~0.4–0.5 s |

Changes to upstream `src/`, both for latency: the request rate limiter is a token bucket (burst 2, one per second) instead of a fixed one-second gap, and a write skips its pre-write sync when the session synced within the last 2 s (a stale cursor still gets a 409 OutdatedAncestor, which resyncs and resends).

## Deploy your own

```bash
npm install
npx convex deploy                                    # creates/uses your Convex project
npx convex env set --prod JWT_SECRET "$(openssl rand -base64 48)"
npx convex env set --prod CREDENTIALS_KEY "$(openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n')"
```

Your MCP URL is `https://<your-deployment>.convex.site/mcp`.

## Connect a client

- **Claude.ai / Claude desktop:** Settings → Connectors → Add custom connector → paste the MCP URL. Sign in with your Things Cloud email and password on the page that opens.
- **Claude Code:** `claude mcp add --transport http things https://<your-deployment>.convex.site/mcp`, then `/mcp` to sign in.
- **Other MCP clients:** use the URL with OAuth, or send `Authorization: Basic base64(email:password)`.

## Caveats

This writes through a reverse-engineered, unofficial Things Cloud protocol. Keep a Things backup. Your Things password is stored AES-GCM encrypted in your own Convex deployment; refresh tokens are stored only as hashes.

## Development

```bash
npm run dev     # convex dev against your dev deployment
npm run check   # typecheck + upstream session tests + end-to-end Convex tests, all against a fake Things Cloud
```
