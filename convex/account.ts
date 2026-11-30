"use node";
// Runs one Things account's sync / validate / write lifecycle (src/session.ts,
// unchanged from the Cloudflare version) inside a Node action.
//
// The Durable Object of the original gave every account a single-threaded
// home. Here, a lease lock in the `accounts` table makes every operation on an
// account run alone, and the task graph is persisted as one JSON snapshot in
// file storage, guarded by a version compare-and-swap.

import { internalAction } from "./_generated/server";
import { internal } from "./_generated/api";
import { v } from "convex/values";
import { Session, Meta, Store } from "../src/session";
import { State, EntityKind, ThingsClient, API_ENDPOINT } from "../src/things";

const KINDS: EntityKind[] = ["task", "area", "tag", "checklist"];
const LEASE_MS = 11 * 60_000; // longer than the 10 minute action limit
const ACQUIRE_TIMEOUT_MS = 90_000;

// In-memory Store: Session writes synchronously; we flush one snapshot at the end.
class SnapshotStore implements Store {
  dirty = false;
  latestMeta: Meta | null;
  latestState: State | null = null;
  constructor(meta: Meta | null, private raw: string | null) {
    this.latestMeta = meta;
  }
  loadMeta(): Meta | null {
    return this.latestMeta;
  }
  loadState(): State {
    const state = new State();
    if (this.raw) {
      const snap = JSON.parse(this.raw) as Record<string, [string, any][]>;
      for (const kind of KINDS) for (const [uuid, e] of snap[kind] ?? []) state.mapFor(kind).set(uuid, e);
    }
    this.latestState = state;
    return state;
  }
  save(meta: Meta, state: State): void {
    this.latestMeta = meta;
    this.latestState = state;
    this.dirty = true;
  }
  replaceAll(meta: Meta, state: State): void {
    this.save(meta, state);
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
    for (let wait = 100; ; wait = Math.min(wait * 2, 2000)) {
      lock = await ctx.runMutation(internal.db.acquire, { email: key, holder, leaseMs: LEASE_MS });
      if (lock.ok) break;
      if (Date.now() > deadline) return JSON.stringify({ error: "account is busy with another operation; try again shortly" });
      await new Promise((r) => setTimeout(r, wait));
    }

    try {
      let raw: string | null = null;
      if (lock.blob) {
        const blob = await ctx.storage.get(lock.blob);
        if (!blob) throw new Error("account snapshot missing from storage");
        raw = await blob.text();
      }
      const store = new SnapshotStore(lock.metaJson ? JSON.parse(lock.metaJson) : null, raw);
      const session = new Session(store, API_ENDPOINT);
      let result: { data?: any; error?: string };
      try {
        result = op === "tool" ? await session.callTool(email, password, name, JSON.parse(argsJson)) : await session.runDiagnose(email, password);
      } finally {
        // Persist whatever the session confirmed, even if the tool then threw:
        // a confirmed commit must not be lost from the local graph.
        if (store.dirty && store.latestMeta && store.latestState) {
          const id = await ctx.storage.store(new Blob([store.serialize()], { type: "application/json" }));
          const ok = await ctx.runMutation(internal.db.commitSnapshot, { email: key, holder, version: lock.version, blob: id, metaJson: JSON.stringify(store.latestMeta) });
          if (!ok) console.error("snapshot commit lost the lock; next call resyncs from the stored cursor");
        }
      }
      return JSON.stringify(result);
    } finally {
      await ctx.runMutation(internal.db.release, { email: key, holder });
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
