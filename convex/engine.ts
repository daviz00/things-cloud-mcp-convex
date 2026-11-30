// Runs one operation of the upstream sync / validate / write lifecycle
// (src/session.ts, unchanged) against an account's persisted state.
//
// Runs in the default Convex runtime (no cold starts), straight from the HTTP
// action. The Node action in account.ts only handles an account's very first
// full download, which can need more than the default runtime's 64 MiB.
//
// - Read-only tools run lock-free: they load the state, sync with Things Cloud
//   if the last sync is older than the upstream 2 s debounce, and persist what
//   they learned only if nobody changed the account meanwhile and no write
//   holds the lock (`commitRead`).
// - Writes take the account lock, so writes run one at a time exactly as on a
//   Durable Object, and persist with a compare-and-swap (`finish`).

import { ActionCtx } from "./_generated/server";
import { internal } from "./_generated/api";
import type { AccountView } from "./db";
import { Session, Meta, Store } from "../src/session";
import { State, EntityKind, API_ENDPOINT } from "../src/things";

// Things Cloud base URL. THINGS_ENDPOINT exists only so tests can point the
// engine at a fake Things Cloud; production leaves it unset.
export const thingsEndpoint = () => process.env.THINGS_ENDPOINT || API_ENDPOINT;

const KINDS: EntityKind[] = ["task", "area", "tag", "checklist"];
const POLL_START_MS = 25;
const POLL_MAX_MS = 200;
const ACQUIRE_TIMEOUT_MS = 90_000;

// In-memory Store: Session writes synchronously; one persist happens at the end.
class SnapshotStore implements Store {
  entitiesDirty = false;
  latestMeta: Meta | null;
  latestState: State | null = null;
  private readonly initialMetaJson: string | null;

  constructor(metaJson: string | null, private raw: string | null) {
    this.latestMeta = metaJson ? JSON.parse(metaJson) : null;
    this.initialMetaJson = metaJson;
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
  // What to persist, if anything: the meta whenever it changed (cursor or
  // credential digest), plus the snapshot when entities changed.
  commit(): { metaJson: string; snapshot?: string } | undefined {
    if (!this.latestMeta) return undefined;
    const metaJson = JSON.stringify(this.latestMeta);
    if (!this.entitiesDirty && metaJson === this.initialMetaJson) return undefined;
    if (!this.entitiesDirty || !this.latestState) return { metaJson };
    const out: Record<string, [string, any][]> = {};
    for (const kind of KINDS) out[kind] = [...this.latestState.mapFor(kind)];
    return { metaJson, snapshot: JSON.stringify(out) };
  }
}

export interface OperationResult {
  data?: any;
  error?: string;
  perf: { mode: "read" | "locked"; synced: boolean; persisted: "none" | "meta" | "snapshot" | "lost"; waitedMs: number };
}

// True when the account has no persisted graph yet and needs a full download.
export function needsBootstrap(acc: AccountView | null): boolean {
  return !acc || !acc.exists || !acc.metaJson || !acc.hasSnapshot;
}

async function snapshotText(ctx: ActionCtx, acc: AccountView): Promise<string | null> {
  if (acc.snapshot !== null) return acc.snapshot;
  if (acc.blob === null) return null;
  const blob = await ctx.storage.get(acc.blob);
  if (!blob) throw new Error("account snapshot missing from storage");
  return blob.text();
}

async function execute(session: Session, email: string, password: string, op: "tool" | "diagnose", name: string, args: Record<string, any>) {
  return op === "tool" ? session.callTool(email, password, name, args) : session.runDiagnose(email, password);
}

function persistedKind(commit: { snapshot?: string } | undefined, committed: boolean): OperationResult["perf"]["persisted"] {
  if (!commit) return "none";
  if (!committed) return "lost";
  return commit.snapshot !== undefined ? "snapshot" : "meta";
}

export async function runOperation(
  ctx: ActionCtx,
  p: { email: string; password: string; op: "tool" | "diagnose"; name: string; args: Record<string, any>; readOnly: boolean; preloaded?: AccountView | null; leaseMs: number },
): Promise<OperationResult> {
  const key = p.email.trim().toLowerCase();

  if (p.readOnly) {
    const acc = p.preloaded ?? (await ctx.runQuery(internal.db.load, { accountEmail: key })).account!;
    const store = new SnapshotStore(acc.metaJson, await snapshotText(ctx, acc));
    const session = new Session(store, thingsEndpoint());
    (session as any).lastSyncAt = acc.syncedAt; // private upstream; carried across calls here
    let result: { data?: any; error?: string } | undefined;
    let failure: unknown;
    try {
      result = await execute(session, p.email, p.password, p.op, p.name, p.args);
    } catch (e) {
      failure = e;
    }
    const commit = store.commit();
    const syncedAt: number = (session as any).lastSyncAt;
    const synced = syncedAt > acc.syncedAt;
    let committed = false;
    if (commit || synced) {
      committed = (await ctx.runMutation(internal.db.commitRead, { email: key, version: acc.version, commit, syncedAt: synced ? syncedAt : undefined })).committed;
    }
    if (failure) throw failure;
    return { ...result!, perf: { mode: "read", synced, persisted: persistedKind(commit, committed), waitedMs: 0 } };
  }

  // Locked path: writes, and anything that must not run concurrently.
  const holder = crypto.randomUUID();
  const started = Date.now();
  let acc: AccountView;
  for (let wait = POLL_START_MS; ; wait = Math.min(Math.ceil(wait * 1.5), POLL_MAX_MS)) {
    const r = await ctx.runMutation(internal.db.acquire, { email: key, holder, leaseMs: p.leaseMs });
    if (r.ok) {
      acc = r.account;
      break;
    }
    if (Date.now() - started > ACQUIRE_TIMEOUT_MS) return { error: "account is busy with another operation; try again shortly", perf: { mode: "locked", synced: false, persisted: "none", waitedMs: Date.now() - started } };
    await new Promise((r) => setTimeout(r, wait));
  }
  const waitedMs = Date.now() - started;

  let store: SnapshotStore | null = null;
  let session: Session | null = null;
  let result: { data?: any; error?: string } | undefined;
  let failure: unknown;
  try {
    store = new SnapshotStore(acc.metaJson, await snapshotText(ctx, acc));
    session = new Session(store, thingsEndpoint());
    (session as any).lastSyncAt = acc.syncedAt;
    result = await execute(session, p.email, p.password, p.op, p.name, p.args);
  } catch (e) {
    failure = e;
  }
  // Persist whatever the session confirmed, even if the tool then threw: a
  // confirmed commit must not be lost from the local graph. Always releases.
  const commit = store?.commit();
  const syncedAt: number = session ? (session as any).lastSyncAt : 0;
  const synced = syncedAt > acc.syncedAt;
  const fin = await ctx.runMutation(internal.db.finish, { email: key, holder, version: acc.version, commit, syncedAt: synced ? syncedAt : undefined });
  if (failure) throw failure;
  return { ...result!, perf: { mode: "locked", synced, persisted: persistedKind(commit, fin.committed), waitedMs } };
}
