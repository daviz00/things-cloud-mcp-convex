# Things Cloud MCP

A self-hostable MCP server that lets AI assistants (Claude, ChatGPT, or any MCP client) read and manage your **Things 3** to-dos through **Things Cloud**. No Mac needs to be running.

It is one small Rust program on Google Cloud Run. It starts when a request arrives and stops when nobody uses it, so personal use normally stays inside Google Cloud's free tier.

The Things Cloud protocol, the safety rules and the 23 tools come from [wbopan/things-cloud-mcp](https://github.com/wbopan/things-cloud-mcp) (MIT). Earlier versions of this repository ran the TypeScript code on Convex; it is in the git history.

## Deploy your own

You need a Google Cloud project with billing enabled and the [gcloud CLI](https://cloud.google.com/sdk/docs/install), signed in.

```bash
PROJECT=my-gcp-project ./deploy.sh
```

The script turns on the APIs it needs and creates a storage bucket, a service account that can reach only that bucket, two random secrets, and the Cloud Run service. It ends by printing your MCP URL. Run it again to ship a new version.

## Connect a client

- **Claude.ai / Claude desktop:** Settings → Connectors → Add custom connector → paste the MCP URL. Sign in with your Things Cloud email and password on the page that opens.
- **Claude Code:** `claude mcp add --transport http things <MCP URL>`, then `/mcp` to sign in.
- **Other MCP clients:** use the URL with OAuth, or send `Authorization: Basic base64(email:password)`.

All MCP protocol versions from 2024-11-05 to 2026-07-28 work, over Streamable HTTP with JSON answers.

## How it works

- **Things Cloud is the source of truth.** The server keeps your task graph in memory and, before answering, fetches only what changed since the last call (at most once every 2 seconds).
- **After a restart** it loads the graph from Cloud Storage and catches up from there. The stored copy is saved now and then, not after every change: an older one only means a slightly longer catch-up.
- **Writes run one at a time per account.** An uncertain write is checked against Things Cloud's history and never sent twice.
- **One instance, scale to zero:** 1 vCPU, 256 MiB, billed only while it answers requests.

## Caveats

This writes through a reverse-engineered, unofficial Things Cloud protocol. Keep a Things backup.

The server needs your Things password to talk to Things Cloud. The password and the task graph are stored in your own bucket, encrypted with AES-256-GCM. Access and refresh tokens are never stored in readable form.

## Development

```bash
cargo test                        # unit tests, recorded answers, end-to-end tests with fake clouds
cargo clippy --all-targets
```

To run it locally, with nothing kept after it stops:

```bash
PORT=8080 PUBLIC_URL=http://localhost:8080 STORAGE=memory JWT_SECRET=$(openssl rand -hex 32) \
  CREDENTIALS_KEY=$(openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=') cargo run
```
