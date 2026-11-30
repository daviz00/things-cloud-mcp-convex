// Internal queries and mutations: OAuth state and the per-account lock.

import { internalMutation, internalQuery } from "./_generated/server";
import { v } from "convex/values";

// ---------------------------------------------------------------------------
// OAuth clients, codes, tokens, credentials, diagnoses
// ---------------------------------------------------------------------------

export const getClient = internalQuery({
  args: { clientId: v.string() },
  handler: async (ctx, { clientId }) => {
    const c = await ctx.db.query("clients").withIndex("by_client_id", (q) => q.eq("clientId", clientId)).unique();
    return c ? { client_id: c.clientId, client_name: c.clientName, redirect_uris: c.redirectUris } : null;
  },
});

export const insertClient = internalMutation({
  args: { clientId: v.string(), clientName: v.string(), redirectUris: v.array(v.string()), grantTypes: v.array(v.string()), responseTypes: v.array(v.string()), createdAt: v.number() },
  handler: async (ctx, args) => {
    await ctx.db.insert("clients", args);
  },
});

export const insertAuthCode = internalMutation({
  args: { code: v.string(), clientId: v.string(), redirectUri: v.string(), email: v.string(), password: v.string(), codeChallenge: v.string(), expiresAt: v.number() },
  handler: async (ctx, args) => {
    await ctx.db.insert("authCodes", { ...args, used: false });
  },
});

export const getAuthCode = internalQuery({
  args: { code: v.string() },
  handler: async (ctx, { code }) => ctx.db.query("authCodes").withIndex("by_code", (q) => q.eq("code", code)).unique(),
});

// Atomically claims the code and stores the credential + new refresh token.
export const redeemAuthCode = internalMutation({
  args: { code: v.string(), refreshKey: v.string(), refreshExpiresAt: v.number(), now: v.number() },
  handler: async (ctx, { code, refreshKey, refreshExpiresAt, now }) => {
    const ac = await ctx.db.query("authCodes").withIndex("by_code", (q) => q.eq("code", code)).unique();
    if (!ac || ac.used) return false;
    await ctx.db.patch(ac._id, { used: true });
    await upsertCredential(ctx, ac.email, ac.password);
    await ctx.db.insert("refreshTokens", { token: refreshKey, email: ac.email, password: ac.password, clientId: ac.clientId, expiresAt: refreshExpiresAt });
    for (const old of await ctx.db.query("authCodes").withIndex("by_expires", (q) => q.lt("expiresAt", now - 86400)).take(100)) await ctx.db.delete(old._id);
    for (const old of await ctx.db.query("refreshTokens").withIndex("by_expires", (q) => q.lt("expiresAt", now)).take(100)) await ctx.db.delete(old._id);
    return true;
  },
});

// One-time refresh token rotation: deleting the old row claims it.
export const rotateRefreshToken = internalMutation({
  args: { oldKey: v.string(), newKey: v.string(), now: v.number(), refreshExpiresAt: v.number() },
  handler: async (ctx, { oldKey, newKey, now, refreshExpiresAt }) => {
    const rt = await ctx.db.query("refreshTokens").withIndex("by_token", (q) => q.eq("token", oldKey)).unique();
    if (!rt) return { error: "unknown refresh token" };
    await ctx.db.delete(rt._id);
    if (now > rt.expiresAt) return { error: "refresh token expired" };
    await upsertCredential(ctx, rt.email, rt.password);
    await ctx.db.insert("refreshTokens", { token: newKey, email: rt.email, password: rt.password, clientId: rt.clientId, expiresAt: refreshExpiresAt });
    return { email: rt.email };
  },
});

async function upsertCredential(ctx: any, email: string, password: string) {
  const existing = await ctx.db.query("credentials").withIndex("by_email", (q: any) => q.eq("email", email)).unique();
  if (existing) await ctx.db.patch(existing._id, { password });
  else await ctx.db.insert("credentials", { email, password });
}

export const insertDiagnosis = internalMutation({
  args: { token: v.string(), reportJson: v.string(), email: v.string(), now: v.number(), ttl: v.number() },
  handler: async (ctx, { token, reportJson, email, now, ttl }) => {
    await ctx.db.insert("diagnoses", { token, reportJson, email, createdAt: now });
    for (const old of await ctx.db.query("diagnoses").withIndex("by_created", (q) => q.lt("createdAt", now - ttl)).take(100)) await ctx.db.delete(old._id);
  },
});

export const getDiagnosis = internalQuery({
  args: { token: v.string(), since: v.number() },
  handler: async (ctx, { token, since }) => {
    const d = await ctx.db.query("diagnoses").withIndex("by_token", (q) => q.eq("token", token)).unique();
    return d && d.createdAt >= since ? d.reportJson : null;
  },
});

// ---------------------------------------------------------------------------
// Per-account state (replaces the Durable Object)
// ---------------------------------------------------------------------------

// Characters per chunk. JSON from the graph is mostly ASCII; even at 3 bytes per
// character this stays below the 1 MiB document limit.
const CHUNK_CHARS = 256 * 1024;

const accountView = v.object({
  exists: v.boolean(),
  version: v.number(),
  metaJson: v.union(v.string(), v.null()),
  hasSnapshot: v.boolean(),
  snapshot: v.union(v.string(), v.null()), // only when requested
  blob: v.union(v.id("_storage"), v.null()),
  syncedAt: v.number(),
  locked: v.boolean(),
});
export type AccountView = typeof accountView.type;

const commitArg = v.optional(v.object({ metaJson: v.string(), snapshot: v.optional(v.string()) }));

async function accountByEmail(ctx: any, email: string) {
  return ctx.db.query("accounts").withIndex("by_email", (q: any) => q.eq("email", email)).unique();
}

async function chunkRows(ctx: any, email: string, snapshotId: string) {
  return ctx.db.query("snapshotChunks").withIndex("by_snapshot", (q: any) => q.eq("email", email).eq("snapshotId", snapshotId)).collect();
}

async function view(ctx: any, acc: any, now: number, withSnapshot = true): Promise<AccountView> {
  if (!acc) return { exists: false, version: 0, metaJson: null, hasSnapshot: false, snapshot: null, blob: null, syncedAt: 0, locked: false };
  let snapshot: string | null = null;
  if (withSnapshot && acc.snapshotId) snapshot = (await chunkRows(ctx, acc.email, acc.snapshotId)).map((r: any) => r.data).join("");
  return {
    exists: true,
    version: acc.version,
    metaJson: acc.metaJson ?? null,
    hasSnapshot: !!acc.snapshotId || !!acc.blob,
    snapshot,
    blob: acc.snapshotId ? null : (acc.blob ?? null),
    syncedAt: acc.syncedAt ?? 0,
    locked: !!acc.lockHolder && acc.lockUntil > now,
  };
}

// Applies a commit to `patch` (already CAS-checked): bumps the version, stores
// the meta and, when given, replaces the snapshot chunks.
async function applyCommit(ctx: any, acc: any, commit: { metaJson: string; snapshot?: string }, patch: Record<string, any>) {
  patch.version = acc.version + 1;
  patch.metaJson = commit.metaJson;
  if (commit.snapshot === undefined) return;
  const snapshotId = "v" + patch.version; // versions only grow, so ids never repeat
  for (let i = 0, n = 0; i < commit.snapshot.length || n === 0; i += CHUNK_CHARS, n++) {
    await ctx.db.insert("snapshotChunks", { email: acc.email, snapshotId, index: n, data: commit.snapshot.slice(i, i + CHUNK_CHARS) });
  }
  if (acc.snapshotId) for (const r of await chunkRows(ctx, acc.email, acc.snapshotId)) await ctx.db.delete(r._id);
  if (acc.blob) {
    await ctx.storage.delete(acc.blob);
    patch.blob = undefined;
  }
  patch.snapshotId = snapshotId;
}

// Everything a call needs in one round trip: the stored (encrypted) credential
// and, for tool calls, the account state with its snapshot.
export const load = internalQuery({
  args: { credentialEmail: v.optional(v.string()), accountEmail: v.optional(v.string()), withSnapshot: v.optional(v.boolean()) },
  handler: async (ctx, { credentialEmail, accountEmail, withSnapshot }) => {
    let credential: string | null = null;
    if (credentialEmail !== undefined) {
      const c = await ctx.db.query("credentials").withIndex("by_email", (q) => q.eq("email", credentialEmail)).unique();
      credential = c?.password ?? null;
    }
    const account = accountEmail !== undefined ? await view(ctx, await accountByEmail(ctx, accountEmail), Date.now(), withSnapshot ?? true) : null;
    return { credential, account };
  },
});

export const acquire = internalMutation({
  args: { email: v.string(), holder: v.string(), leaseMs: v.number() },
  handler: async (ctx, { email, holder, leaseMs }) => {
    const now = Date.now();
    const acc = await accountByEmail(ctx, email);
    if (!acc) {
      await ctx.db.insert("accounts", { email, lockHolder: holder, lockUntil: now + leaseMs, version: 0 });
      return { ok: true as const, account: { ...(await view(ctx, null, now)), exists: true } };
    }
    if (acc.lockHolder && acc.lockHolder !== holder && acc.lockUntil > now) return { ok: false as const };
    await ctx.db.patch(acc._id, { lockHolder: holder, lockUntil: now + leaseMs });
    return { ok: true as const, account: { ...(await view(ctx, acc, now)), locked: false } };
  },
});

// Ends a locked operation in one round trip: optionally persists (CAS on the
// lock holder and version), records the last sync time and releases the lock.
export const finish = internalMutation({
  args: { email: v.string(), holder: v.string(), version: v.number(), commit: commitArg, syncedAt: v.optional(v.number()) },
  handler: async (ctx, { email, holder, version, commit, syncedAt }) => {
    const acc = await accountByEmail(ctx, email);
    if (!acc || acc.lockHolder !== holder) return { committed: false };
    const patch: Record<string, any> = { lockHolder: undefined, lockUntil: 0 };
    const current = acc.version === version;
    if (current && syncedAt !== undefined && syncedAt > (acc.syncedAt ?? 0)) patch.syncedAt = syncedAt;
    if (current && commit) await applyCommit(ctx, acc, commit, patch);
    await ctx.db.patch(acc._id, patch);
    return { committed: current && !!commit };
  },
});

// Ends a lock-free read: persists what the read's sync learned only if nobody
// changed the account meanwhile and no write holds the lock. Reads never
// conflict with each other in a harmful way: each one's graph equals Things
// Cloud history at some cursor, and the version CAS keeps cursor and graph
// together.
export const commitRead = internalMutation({
  args: { email: v.string(), version: v.number(), commit: commitArg, syncedAt: v.optional(v.number()) },
  handler: async (ctx, { email, version, commit, syncedAt }) => {
    const acc = await accountByEmail(ctx, email);
    if (!acc || acc.version !== version) return { committed: false };
    const locked = !!acc.lockHolder && acc.lockUntil > Date.now();
    const patch: Record<string, any> = {};
    if (commit && !locked) await applyCommit(ctx, acc, commit, patch);
    // The sync time is only meaningful for the state at this version: record it
    // when nothing changed, or when this read's changes were just persisted.
    if (syncedAt !== undefined && syncedAt > (acc.syncedAt ?? 0) && (!commit || !locked)) patch.syncedAt = syncedAt;
    if (Object.keys(patch).length) await ctx.db.patch(acc._id, patch);
    return { committed: !!commit && !locked };
  },
});
