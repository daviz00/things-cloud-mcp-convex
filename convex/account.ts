"use node";
// Runs one Things account's sync / validate / write lifecycle (src/session.ts,
// unchanged from the Cloudflare version) inside a Node action.
//
// The Durable Object of the original gave every account a single-threaded
// home. Here, a lease lock in the `accounts` table makes every operation on an
// account run alone, and the task graph is persisted as one JSON snapshot in
// file storage, guarded by a version compare-and-swap.
//
// Performance:
// - A warm Node instance keeps the last graph it saw per account, keyed by the
//   snapshot version, so a call skips downloading and parsing the snapshot
//   when nobody else changed it.
// - The snapshot is only re-uploaded when entities changed; a cursor-only
//   change persists just the meta; a no-op read persists nothing.
// - The last Things Cloud sync time is stored on the account row so a fresh
//   Session keeps the upstream 2 s sync debounce across calls.
// - Lock waits poll on a short, gently growing interval.

import { internalAction } from "./_generated/server";
import { internal } from "./_generated/api";
import { v } from "convex/values";
import { Session, Meta, Store } from "../src/session";
import { State, EntityKind, ThingsClient, API_ENDPOINT } from "../src/things";

const KINDS: EntityKind[] = ["task", "area", "tag", "checklist"];
const LEASE_MS = 11 * 60_000; // longer than the 10 minute action limit
const ACQUIRE_TIMEOUT_MS = 90_000;
const POLL_START_MS = 25;
const POLL_MAX_MS = 200;
const CACHE_MAX_ACCOUNTS = 16;

// Warm-instance cache: account -> graph at a given snapshot version.
const cache = new Map<string, { version: number; meta: Meta; state: State }>();

function remember(key: string, entry: { version: number; meta: Meta; state: State }) {
  cache.delete(key);
  cache.set(key, entry);
  while (cache.size > CACHE_MAX_ACCOUNTS) cache.delete(cache.keys().next().value!);
}

// In-memory Store: Session writes synchronously; one persist happens at the end.
class SnapshotStore implements Store {
  entitiesDirty = false;
  latestMeta: Meta | null;
  latestState: State | null;
  private readonly initialMetaJson: string | null;

  constructor(meta: Meta | null, state: State | null, private raw: string | null) {
    this.latestMeta = meta;
    this.latestState = state;
    this.initialMetaJson = meta ? JSON.stringify(meta) : null;
  }
  loadMeta(): Meta | null {
    return this.latestMeta;
  }
  loadState(): State {
    if (this.latestState) return this.latestState;
    const state = new State();
    if (this.raw) {
      const snap = JSON.parse(this.raw) as Record<string, [string, any][]>;
      for (const kind of KINDS) for (const [uuid, e] of snap[kind] ?? []) state.mapFor(kind).set(uuid, e);
      this.raw = null;
    }
    this.latestState = state;
    return state;
  }
  save(meta: Meta, state: State, changed: { kind: EntityKind; uuid: string }[]): void {
    this.latestMeta = meta;
    this.latestState = state;
    if (changed.length > 0) this.entitiesDirty = true;
  }
  replaceAll(meta: Meta, state: State): void {
    this.latestMeta = meta;
    this.latestState = state;
    this.entitiesDirty = true;
  }
  get metaDirty(): boolean {
    return !!this.latestMeta && JSON.stringify(this.latestMeta) !== this.initialMetaJson;
  }
  serialize(): string {
    const out: Record<string, [string, any][]> = {};
    for (const kind of KINDS) out[kind] = [...this.latestState!.mapFor(kind)];
    return JSON.stringify(out);
  }
}

export const run = internalAction({
  args: { email: v.string(), password: v.string(), op: v.union(v.literal("tool"), v.literal("diagnose")), name: v.string(), argsJson: v.string() },
  handler: async (ctx, { email, password, op, name, argsJson }): Promise<string> => {
    const key = email.trim().toLowerCase();
    const holder = crypto.randomUUID();

    let lock: any;
    const deadline = Date.now() + ACQUIRE_TIMEOUT_MS;
    for (let wait = POLL_START_MS; ; wait = Math.min(Math.ceil(wait * 1.5), POLL_MAX_MS)) {
      lock = await ctx.runMutation(internal.db.acquire, { email: key, holder, leaseMs: LEASE_MS });
      if (lock.ok) break;
      if (Date.now() > deadline) return JSON.stringify({ error: "account is busy with another operation; try again shortly" });
      await new Promise((r) => setTimeout(r, wait));
    }

    let store: SnapshotStore | null = null;
    let session: Session | null = null;
    let healthy = false;
    let commit: { blob?: any; metaJson: string } | undefined;
    try {
      const hit = cache.get(key);
      if (hit && hit.version === lock.version) {
        store = new SnapshotStore(hit.meta, hit.state, null);
      } else {
        cache.delete(key);
        let raw: string | null = null;
        if (lock.blob) {
          const blob = await ctx.storage.get(lock.blob);
          if (!blob) throw new Error("account snapshot missing from storage");
          raw = await blob.text();
        }
        store = new SnapshotStore(lock.metaJson ? JSON.parse(lock.metaJson) : null, null, raw);
      }
      session = new Session(store, API_ENDPOINT);
      // Carry the last sync time across calls (Session keeps it in memory only).
      (session as any).lastSyncAt = lock.syncedAt ?? 0;

      let result: { data?: any; error?: string };
      try {
        result = op === "tool" ? await session.callTool(email, password, name, JSON.parse(argsJson)) : await session.runDiagnose(email, password);
        healthy = result.error === undefined;
      } finally {
        // Persist whatever the session confirmed, even if the tool then threw:
        // a confirmed commit must not be lost from the local graph.
        if (store.latestMeta && (store.entitiesDirty || store.metaDirty)) {
          commit = { metaJson: JSON.stringify(store.latestMeta) };
          if (store.entitiesDirty && store.latestState) {
            commit.blob = await ctx.storage.store(new Blob([store.serialize()], { type: "application/json" }));
          }
        }
      }
      return JSON.stringify(result);
    } finally {
      const syncedAt = session ? (session as any).lastSyncAt : undefined;
      const done = await ctx.runMutation(internal.db.finish, { email: key, holder, version: lock.version, commit, syncedAt: syncedAt || undefined });
      // Keep the graph warm only after a clean operation whose result is
      // exactly what is persisted; anything else reloads from storage next time.
      const persisted = commit ? done.committed : done.version === lock.version;
      if (healthy && persisted && store?.latestMeta && store.latestState) remember(key, { version: done.version, meta: store.latestMeta, state: store.latestState });
      else cache.delete(key);
    }
  },
});

// Verifies Things Cloud credentials during the OAuth sign-in.
export const verify = internalAction({
  args: { email: v.string(), password: v.string() },
  handler: async (_ctx, { email, password }): Promise<boolean> => {
    try {
      await new ThingsClient(email, password, API_ENDPOINT).verify();
      return true;
    } catch {
      return false;
    }
  },
});

// Fetches an OAuth Client ID Metadata Document (clients identified by an https URL).
export const fetchClientMetadata = internalAction({
  args: { clientId: v.string() },
  handler: async (_ctx, { clientId }): Promise<{ client_id: string; client_name: string; redirect_uris: string[] } | null> => {
    try {
      const resp = await fetch(clientId, { headers: { Accept: "application/json" }, redirect: "manual", signal: AbortSignal.timeout(10_000) });
      if (resp.status !== 200) return null;
      const body = await resp.text();
      if (body.length > 64 << 10) return null;
      const doc = JSON.parse(body);
      if (doc?.client_id !== clientId || !Array.isArray(doc.redirect_uris) || doc.redirect_uris.length === 0) return null;
      return { client_id: clientId, client_name: typeof doc.client_name === "string" && doc.client_name ? doc.client_name : "Unknown Client", redirect_uris: doc.redirect_uris.map(String) };
    } catch {
      return null;
    }
  },
});
