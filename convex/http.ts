// Things Cloud MCP on Convex: HTTP router, OAuth 2.1 authorization server and
// the stateless MCP endpoint (JSON-RPC over POST /mcp, JSON responses).
// Ported from the Cloudflare Worker (docs/original-cloudflare-index.ts.txt); behaviour is kept
// the same, storage moved from D1 / Durable Objects to Convex.

import { httpRouter } from "convex/server";
import { httpAction, ActionCtx } from "./_generated/server";
import { internal } from "./_generated/api";
import { LOGIN_PAGE, SUCCESS_PAGE } from "../src/pages";
import TOOLS from "../src/tools.json";
import { ThingsClient } from "../src/things";
import { runOperation, needsBootstrap, OperationResult, thingsEndpoint } from "./engine";
import type { AccountView } from "./db";

const SERVER_INFO = { name: "Things Cloud MCP", version: "2.0.0-convex" };
const INSTRUCTIONS =
  "Things Cloud MCP server for managing Things 3 tasks, projects, areas, and tags. " +
  "Use things_find_tasks with filters (area, project, status, tag) to find tasks, and things_overview for a quick summary. " +
  "Use things_edit_item to modify a task or project's title, notes, dates, tags, or status " +
  "(status=completed to complete, status=canceled to cancel), and to move items between projects and areas. " +
  "Use things_create_task, things_create_project, things_create_area, or things_create_tag to create new items. " +
  "All changes sync to Things 3 apps (Mac, iPhone, iPad) in real-time via Things Cloud.";
const PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const TOOL_NAMES = new Set((TOOLS as any[]).map((t) => t.name));
// Tools annotated readOnlyHint run lock-free and in parallel (see engine.ts).
const READ_ONLY = new Set((TOOLS as any[]).filter((t) => t.annotations?.readOnlyHint === true).map((t) => t.name));
const INLINE_LEASE_MS = 3 * 60_000;

const SCOPE = "things:manage";
const ACCESS_TTL = 3600;
const REFRESH_TTL = 30 * 86400;
const CODE_TTL = 600;
const DIAGNOSIS_TTL = 7 * 86400;

// ---------------------------------------------------------------------------
// Encoding and crypto helpers
// ---------------------------------------------------------------------------

const enc = new TextEncoder();

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function unb64url(s: string): Uint8Array<ArrayBuffer> {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

const randomToken = (n: number) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s: string) => new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const nowSec = () => Math.floor(Date.now() / 1000);

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

const refreshKey = async (token: string) => "sha256:" + hex(await sha256(token));

// Things passwords at rest: AES-256-GCM (same format as the upstream server).
const CRED_PREFIX = "enc:v1:";
const CRED_AAD = enc.encode("things-cloud-mcp/oauth-password/v1");

function credentialKey(): Promise<CryptoKey> {
  const raw = unb64url((process.env.CREDENTIALS_KEY ?? "").trim());
  if (raw.length !== 32) throw new Error("CREDENTIALS_KEY must be 32 bytes, base64url encoded");
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function encryptPassword(password: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: CRED_AAD }, await credentialKey(), enc.encode(password)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return CRED_PREFIX + b64url(out);
}

async function decryptPassword(stored: string): Promise<string> {
  if (!stored.startsWith(CRED_PREFIX)) throw new Error("credential is not encrypted");
  const payload = unb64url(stored.slice(CRED_PREFIX.length));
  if (payload.length < 12) throw new Error("encrypted credential is truncated");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: payload.slice(0, 12), additionalData: CRED_AAD }, await credentialKey(), payload.slice(12));
  return new TextDecoder().decode(pt);
}

async function jwtSign(input: string): Promise<string> {
  const secret = process.env.JWT_SECRET;
  if (!secret) throw new Error("JWT_SECRET is not set");
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(input))));
}

async function createJWT(claims: Record<string, any>): Promise<string> {
  const input = b64url(enc.encode('{"alg":"HS256","typ":"JWT"}')) + "." + b64url(enc.encode(JSON.stringify(claims)));
  return input + "." + (await jwtSign(input));
}

async function parseJWT(token: string): Promise<Record<string, any> | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  if (!timingSafeEqual(parts[2], await jwtSign(parts[0] + "." + parts[1]))) return null;
  let claims: any;
  try {
    claims = JSON.parse(new TextDecoder().decode(unb64url(parts[1])));
  } catch {
    return null;
  }
  if (!claims || typeof claims !== "object") return null;
  if (typeof claims.exp === "number" && nowSec() > claims.exp) return null;
  return claims;
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

function json(status: number, body: any, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}
const oauthError = (status: number, error: string, desc: string) => json(status, { error, error_description: desc });
const html = (body: string) => new Response(body, { headers: { "Content-Type": "text/html; charset=utf-8" } });
const methodNotAllowed = () => new Response("Method not allowed\n", { status: 405 });
const escapeHTML = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

async function formOf(req: Request): Promise<URLSearchParams> {
  try {
    return new URLSearchParams(await req.text());
  } catch {
    return new URLSearchParams();
  }
}

// ---------------------------------------------------------------------------
// OAuth clients (registered, or Client ID Metadata Documents)
// ---------------------------------------------------------------------------

interface Client {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
}

function isCIMD(clientID: string): boolean {
  try {
    const u = new URL(clientID);
    return u.protocol === "https:" && !!u.host && u.pathname !== "" && u.pathname !== "/";
  } catch {
    return false;
  }
}

async function lookupClient(ctx: ActionCtx, clientID: string): Promise<Client | null> {
  if (!clientID) return null;
  const row = await ctx.runQuery(internal.db.getClient, { clientId: clientID });
  if (row) return row;
  return isCIMD(clientID) ? ctx.runAction(internal.account.fetchClientMetadata, { clientId: clientID }) : null;
}

// Exact match, or a loopback URI registered without a port against any port (RFC 8252).
function redirectAllowed(client: Client, redirectURI: string): boolean {
  let bare = redirectURI;
  try {
    const u = new URL(redirectURI);
    if (u.protocol === "http:" && u.port && (u.hostname === "localhost" || u.hostname === "127.0.0.1")) bare = redirectURI.replace(":" + u.port, "");
  } catch {}
  return client.redirect_uris.some((uri) => uri === redirectURI || uri === bare);
}

// ---------------------------------------------------------------------------
// OAuth endpoints
// ---------------------------------------------------------------------------

const protectedResourceMetadata = (base: string) =>
  json(200, { resource: base, authorization_servers: [base], scopes_supported: [SCOPE], bearer_methods_supported: ["header"] });

const authServerMetadata = (base: string) =>
  json(200, {
    issuer: base,
    authorization_endpoint: base + "/authorize",
    token_endpoint: base + "/token",
    registration_endpoint: base + "/register",
    scopes_supported: [SCOPE],
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_basic"],
    code_challenge_methods_supported: ["S256"],
    client_id_metadata_document_supported: true,
  });

async function register(ctx: ActionCtx, req: Request): Promise<Response> {
  let body: any;
  try {
    body = await req.json();
  } catch {
    return oauthError(400, "invalid_request", "invalid JSON body");
  }
  const list = (v: any) => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);
  const redirectURIs = list(body?.redirect_uris);
  if (redirectURIs.length === 0) return oauthError(400, "invalid_request", "redirect_uris is required");
  const name = typeof body.client_name === "string" && body.client_name ? body.client_name : "Unknown Client";
  const grantTypes = list(body.grant_types).length ? list(body.grant_types) : ["authorization_code"];
  const responseTypes = list(body.response_types).length ? list(body.response_types) : ["code"];
  const clientID = randomToken(24);
  await ctx.runMutation(internal.db.insertClient, { clientId: clientID, clientName: name, redirectUris: redirectURIs, grantTypes, responseTypes, createdAt: nowSec() });
  return json(201, { client_id: clientID, client_name: name, redirect_uris: redirectURIs, grant_types: grantTypes, response_types: responseTypes, token_endpoint_auth_method: "none" });
}

function loginPage(clientName: string, error: string, query: string): Response {
  const subtitle = clientName ? `<strong>${escapeHTML(clientName)}</strong> wants to access your tasks` : "Authorize access to your tasks";
  const err = error ? `<div class="auth-error">${escapeHTML(error)}</div>` : "";
  return html(LOGIN_PAGE.replace("{{subtitle}}", () => subtitle).replace("{{error}}", () => err).replace("{{query}}", () => escapeHTML(query)));
}

async function authorize(ctx: ActionCtx, req: Request, url: URL): Promise<Response> {
  const q = url.searchParams;
  const query = q.toString();
  const clientID = q.get("client_id") ?? "";
  const redirectURI = q.get("redirect_uri") ?? "";
  const state = q.get("state") ?? "";
  const challenge = q.get("code_challenge") ?? "";
  if (q.get("response_type") !== "code") return loginPage("", "Unsupported response_type. Must be 'code'.", query);
  if (!clientID || !redirectURI || !state) return loginPage("", "Missing required parameters: client_id, redirect_uri, state.", query);
  if (!challenge || q.get("code_challenge_method") !== "S256") return loginPage("", "PKCE required: code_challenge and code_challenge_method=S256.", query);
  const client = await lookupClient(ctx, clientID);
  if (!client) return loginPage("", "Unknown client_id.", query);
  if (!redirectAllowed(client, redirectURI)) return loginPage("", "Invalid redirect_uri.", query);
  if (req.method === "GET") return loginPage(client.client_name, "", query);

  const form = await formOf(req);
  const email = form.get("email") ?? "";
  const password = form.get("password") ?? "";
  if (!email || !password) return loginPage(client.client_name, "Email and password are required.", query);
  try {
    await new ThingsClient(email, password, thingsEndpoint()).verify();
  } catch {
    return loginPage(client.client_name, "Invalid Things Cloud credentials.", query);
  }
  const code = randomToken(32);
  await ctx.runMutation(internal.db.insertAuthCode, { code, clientId: clientID, redirectUri: redirectURI, email, password: await encryptPassword(password), codeChallenge: challenge, expiresAt: nowSec() + CODE_TTL });
  const location = redirectURI + (redirectURI.includes("?") ? "&" : "?") + "code=" + encodeURIComponent(code) + "&state=" + encodeURIComponent(state);
  return html(SUCCESS_PAGE.replace('"{{redirect_url}}"', () => JSON.stringify(location).replace(/</g, "\\u003c")));
}

async function issueTokens(base: string, email: string, refresh: string): Promise<Response> {
  const now = nowSec();
  const access = await createJWT({ exp: now + ACCESS_TTL, iat: now, iss: base, scope: SCOPE, sub: email });
  return json(200, { access_token: access, expires_in: ACCESS_TTL, refresh_token: refresh, scope: SCOPE, token_type: "Bearer" }, { "Cache-Control": "no-store" });
}

async function token(ctx: ActionCtx, req: Request, base: string): Promise<Response> {
  const form = await formOf(req);
  const grant = form.get("grant_type");
  const now = nowSec();
  if (grant === "authorization_code") {
    const code = form.get("code") ?? "";
    const clientID = form.get("client_id") ?? "";
    const redirectURI = form.get("redirect_uri") ?? "";
    const verifier = form.get("code_verifier") ?? "";
    if (!code || !clientID || !redirectURI || !verifier) return oauthError(400, "invalid_request", "missing required parameters: code, client_id, redirect_uri, code_verifier");
    const ac = await ctx.runQuery(internal.db.getAuthCode, { code });
    if (!ac) return oauthError(400, "invalid_grant", "unknown authorization code");
    if (ac.used) return oauthError(400, "invalid_grant", "authorization code already used");
    if (now > ac.expiresAt) return oauthError(400, "invalid_grant", "authorization code expired");
    if (ac.clientId !== clientID) return oauthError(400, "invalid_grant", "client_id mismatch");
    if (ac.redirectUri !== redirectURI) return oauthError(400, "invalid_grant", "redirect_uri mismatch");
    if (!timingSafeEqual(b64url(await sha256(verifier)), ac.codeChallenge)) return oauthError(400, "invalid_grant", "PKCE verification failed");
    const refresh = randomToken(32);
    const claimed = await ctx.runMutation(internal.db.redeemAuthCode, { code, refreshKey: await refreshKey(refresh), refreshExpiresAt: now + REFRESH_TTL, now });
    if (!claimed) return oauthError(400, "invalid_grant", "authorization code already used");
    return issueTokens(base, ac.email, refresh);
  }
  if (grant === "refresh_token") {
    const old = form.get("refresh_token") ?? "";
    if (!old) return oauthError(400, "invalid_request", "missing refresh_token");
    const refresh = randomToken(32);
    const r = await ctx.runMutation(internal.db.rotateRefreshToken, { oldKey: await refreshKey(old), newKey: await refreshKey(refresh), now, refreshExpiresAt: now + REFRESH_TTL });
    if ("error" in r) return oauthError(400, "invalid_grant", r.error!);
    return issueTokens(base, r.email!, refresh);
  }
  return oauthError(400, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token");
}

// ---------------------------------------------------------------------------
// MCP endpoint
// ---------------------------------------------------------------------------

function unauthorized(base: string, error?: string): Response {
  const challenge = `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource"` + (error ? `, error="invalid_token", error_description="${error}"` : "");
  return new Response(null, { status: 401, headers: { "WWW-Authenticate": challenge } });
}

interface Credential {
  email: string;
  password: string;
  account: AccountView | null; // loaded only for tool calls
}

// Authenticates the request. For a tool call the same query also returns the
// account state (and, for read-only tools, the snapshot): one round trip.
async function credentialsFor(ctx: ActionCtx, header: string, tool: { readOnly: boolean } | null): Promise<Credential | string> {
  const accountArgs = (email: string) => (tool ? { accountEmail: email.trim().toLowerCase(), withSnapshot: tool.readOnly } : {});
  if (header.startsWith("Basic ")) {
    let email: string, password: string;
    try {
      const decoded = new TextDecoder().decode(Uint8Array.from(atob(header.slice(6).trim()), (c) => c.charCodeAt(0)));
      const i = decoded.indexOf(":");
      if (i < 0) return "malformed basic credentials";
      email = decoded.slice(0, i);
      password = decoded.slice(i + 1);
    } catch {
      return "malformed basic credentials";
    }
    const account = tool ? (await ctx.runQuery(internal.db.load, accountArgs(email))).account : null;
    return { email, password, account };
  }
  if (header.startsWith("Bearer ")) {
    const claims = await parseJWT(header.slice(7).trim());
    if (!claims || typeof claims.sub !== "string" || !claims.sub) return "invalid or expired token";
    const { credential, account } = await ctx.runQuery(internal.db.load, { credentialEmail: claims.sub, ...accountArgs(claims.sub) });
    if (!credential) return "no credentials found for user";
    try {
      return { email: claims.sub, password: await decryptPassword(credential), account };
    } catch {
      return "stored credential is unreadable";
    }
  }
  return "unsupported authorization scheme";
}

const rpcResult = (id: any, result: any) => ({ jsonrpc: "2.0", id, result });
const rpcError = (id: any, code: number, message: string) => ({ jsonrpc: "2.0", id, error: { code, message } });

function toolResult(r: { data?: any; error?: string }) {
  if (r.error !== undefined) return { content: [{ type: "text", text: r.error }], isError: true };
  // Compact JSON: the same data as structuredContent, without indentation tokens.
  return { content: [{ type: "text", text: JSON.stringify(r.data) }], structuredContent: { data: r.data } };
}

const maskEmail = (email: string) => {
  const i = email.indexOf("@");
  return i <= 0 ? "***" : email[0] + "***@" + email.slice(i + 1);
};

async function callTool(ctx: ActionCtx, base: string, cred: Credential, name: string, args: Record<string, any>, started: number) {
  try {
    const op = name === "things_diagnose" ? "diagnose" : "tool";
    const readOnly = READ_ONLY.has(name);
    let r: OperationResult;
    if (needsBootstrap(cred.account)) {
      // First full download: Node runtime for the extra memory.
      r = JSON.parse(await ctx.runAction(internal.account.bootstrap, { email: cred.email, password: cred.password, op, name, argsJson: JSON.stringify(args) }));
    } else {
      r = await runOperation(ctx, { email: cred.email, password: cred.password, op, name, args, readOnly, preloaded: readOnly ? cred.account : null, leaseMs: INLINE_LEASE_MS });
    }
    const boot = needsBootstrap(cred.account) ? " bootstrap" : "";
    console.log(`perf ${name} mode=${r.perf.mode}${boot} synced=${r.perf.synced} persisted=${r.perf.persisted} waited=${r.perf.waitedMs}ms total=${Date.now() - started}ms`);
    if (op === "diagnose" && r.error === undefined) {
      const id = crypto.randomUUID();
      try {
        await ctx.runMutation(internal.db.insertDiagnosis, { token: id, reportJson: JSON.stringify(r.data), email: maskEmail(cred.email), now: nowSec(), ttl: DIAGNOSIS_TTL });
        r.data.shareUrl = base + "/d/" + id;
      } catch {}
    }
    return toolResult(r);
  } catch (e: any) {
    console.error(`tool ${name} failed: ${e?.message ?? e}`);
    return toolResult({ error: `internal error: ${e?.message ?? e}` });
  }
}

async function mcp(ctx: ActionCtx, req: Request, base: string): Promise<Response> {
  if (req.method !== "POST") return methodNotAllowed();
  const started = Date.now();
  const header = req.headers.get("Authorization") ?? "";
  if (!header) return unauthorized(base);
  let msg: any;
  let parseError = false;
  try {
    msg = await req.json();
  } catch {
    parseError = true;
  }
  const toolName = !parseError && msg?.method === "tools/call" && msg?.id != null && TOOL_NAMES.has(msg?.params?.name) ? (msg.params.name as string) : null;
  const cred = await credentialsFor(ctx, header, toolName ? { readOnly: READ_ONLY.has(toolName) } : null);
  if (typeof cred === "string") return unauthorized(base, cred);
  if (parseError) return json(400, rpcError(null, -32700, "Parse error"));
  if (!msg || typeof msg !== "object" || Array.isArray(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return json(400, rpcError(msg?.id ?? null, -32600, "Invalid Request"));
  }
  if (msg.id === undefined || msg.id === null) return new Response(null, { status: 202 }); // notification
  const id = msg.id;
  const params = msg.params ?? {};
  switch (msg.method) {
    case "initialize": {
      const requested = params.protocolVersion;
      const protocolVersion = PROTOCOL_VERSIONS.includes(requested) ? requested : "2025-06-18";
      return json(200, rpcResult(id, { protocolVersion, capabilities: { tools: {} }, serverInfo: SERVER_INFO, instructions: INSTRUCTIONS }));
    }
    case "ping":
      return json(200, rpcResult(id, {}));
    case "tools/list":
      return json(200, rpcResult(id, { tools: TOOLS }));
    case "tools/call": {
      const name = params.name;
      if (typeof name !== "string" || !TOOL_NAMES.has(name)) return json(200, rpcError(id, -32602, `tool '${name}' not found: tool not found`));
      const args = params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments) ? params.arguments : {};
      return json(200, rpcResult(id, await callTool(ctx, base, cred, name, args, started)));
    }
    default:
      return json(200, rpcError(id, -32601, "Method not found"));
  }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

const handle = httpAction(async (ctx, req) => {
  const url = new URL(req.url);
  const base = (process.env.CONVEX_SITE_URL ?? url.origin).replace(/\/$/, "");
  const path = url.pathname;
  const get = (fn: () => Response | Promise<Response>) => (req.method === "GET" ? fn() : methodNotAllowed());
  const post = (fn: () => Response | Promise<Response>) => (req.method === "POST" ? fn() : methodNotAllowed());

  switch (path) {
    case "/":
      return get(() => new Response("Things Cloud MCP (Convex). MCP endpoint: " + base + "/mcp\n", { headers: { "Content-Type": "text/plain; charset=utf-8" } }));
    case "/mcp":
      return mcp(ctx, req, base);
    case "/.well-known/oauth-protected-resource":
    case "/.well-known/oauth-protected-resource/mcp":
      return get(() => protectedResourceMetadata(base));
    case "/.well-known/oauth-authorization-server":
    case "/.well-known/oauth-authorization-server/mcp":
      return get(() => authServerMetadata(base));
    case "/register":
      return post(() => register(ctx, req));
    case "/authorize":
      return req.method === "GET" || req.method === "POST" ? authorize(ctx, req, url) : methodNotAllowed();
    case "/token":
      return post(() => token(ctx, req, base));
  }
  const m = path.match(/^\/d\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i);
  if (m && req.method === "GET") {
    const report = await ctx.runQuery(internal.db.getDiagnosis, { token: m[1].toLowerCase(), since: nowSec() - DIAGNOSIS_TTL });
    if (report) return new Response(report, { headers: { "Content-Type": "application/json; charset=utf-8" } });
  }
  return new Response("404 page not found\n", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } });
});

const http = httpRouter();
for (const method of ["GET", "POST", "DELETE"] as const) http.route({ pathPrefix: "/", method, handler: handle });
export default http;
