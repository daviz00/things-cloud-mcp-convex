// End-to-end tests of the Convex hosting layer: POST /mcp through http.ts,
// engine.ts and db.ts (run in memory by convex-test) against a fake Things
// Cloud. Covers bootstrap, chunked snapshots, the sync debounce, lock-free
// parallel reads, locked writes, legacy blob snapshots and CAS behaviour.
import { describe, test, expect, beforeEach, afterEach } from "vitest";
import { convexTest } from "convex-test";
import { createServer, Server } from "node:http";
import schema from "../convex/schema";
import { internal } from "../convex/_generated/api";

const modules = import.meta.glob("../convex/**/*.*s");

const AREA = "5Wh9sPuMRdTL8rpYD8vyJn";
const TASK = "7Qv2TRwMVQcbUH4xtZk3qS";
const EMAIL = "a@b.c";
const now = Date.now() / 1000;
const task = (title: string, extra: any = {}) => ({ tt: title, tp: 0, ss: 0, st: 1, ix: 0, cd: now - 100, md: now - 100, tr: false, ar: [], pr: [], agr: [], tg: [], ...extra });
const uuid = (i: number) => "T" + i.toString(36).padStart(21, "0");

class Fake {
  hid = "test-history";
  maps: Record<string, any>[] = [];
  itemReads = 0;
  commits = 0;
  server!: Server;
  url = "";
  async start() {
    this.server = createServer((req, res) => {
      const u = new URL(req.url!, "http://x");
      const send = (code: number, body: any) => {
        res.writeHead(code, { "Content-Type": "application/json" });
        res.end(JSON.stringify(body));
      };
      if (u.pathname.startsWith("/version/1/account/")) {
        if (u.pathname.endsWith("/own-history-keys")) return send(200, [this.hid]);
        if (req.headers.authorization !== "Password pw") return send(401, {});
        return send(200, { status: "SYAccountStatusActive", "history-key": this.hid, email: EMAIL });
      }
      if (u.pathname === `/version/1/history/${this.hid}`) return send(200, { "latest-server-index": this.maps.length, "latest-schema-version": 301 });
      if (u.pathname === `/version/1/history/${this.hid}/items`) {
        this.itemReads++;
        const s = Number(u.searchParams.get("start-index"));
        return send(200, { items: this.maps.slice(s, s + 500), "current-item-index": this.maps.length, schema: 301 });
      }
      if (u.pathname === `/version/1/history/${this.hid}/commit` && req.method === "POST") {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          this.maps.push(JSON.parse(body));
          this.commits++;
          send(200, { "server-head-index": this.maps.length });
        });
        return;
      }
      send(404, {});
    });
    await new Promise<void>((r) => this.server.listen(0, "127.0.0.1", r));
    this.url = `http://127.0.0.1:${(this.server.address() as any).port}`;
  }
  stop() {
    this.server.close();
  }
}

let fake: Fake;
let t: ReturnType<typeof convexTest>;
let rpcId = 0;

async function call(name: string, args: Record<string, any> = {}, password = "pw") {
  const res = await t.fetch("/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Basic " + btoa(`${EMAIL}:${password}`) },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: "tools/call", params: { name, arguments: args } }),
  });
  expect(res.status).toBe(200);
  const body = await res.json();
  return body.result as { isError?: boolean; content: { text: string }[]; structuredContent?: { data: any } };
}

const account = () => t.run(async (ctx) => ctx.db.query("accounts").withIndex("by_email", (q) => q.eq("email", EMAIL)).unique());
const chunkCount = () => t.run(async (ctx) => (await ctx.db.query("snapshotChunks").collect()).length);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const titles = (r: any) => r.structuredContent.data.map((x: any) => x.title).sort();

beforeEach(async () => {
  fake = new Fake();
  await fake.start();
  process.env.THINGS_ENDPOINT = fake.url;
  fake.maps.push({ [AREA]: { t: 0, e: "Area3", p: { tt: "Work", ix: 0 } } });
  fake.maps.push({ [TASK]: { t: 0, e: "Task6", p: task("Write report", { ar: [AREA] }) } });
  t = convexTest(schema, modules);
});

afterEach(() => {
  fake.stop();
  delete process.env.THINGS_ENDPOINT;
});

describe("engine", () => {
  test("bootstrap persists a chunked snapshot; reads inside the debounce skip Things Cloud", async () => {
    const r = await call("things_find_tasks", { area: "work" });
    expect(r.isError).toBeUndefined();
    expect(titles(r)).toEqual(["Write report"]);
    // Compact JSON text, same data as structuredContent.
    expect(r.content[0].text).toBe(JSON.stringify(r.structuredContent!.data));
    const acc = await account();
    expect(acc!.snapshotId).toBeDefined();
    expect(acc!.lockHolder).toBeUndefined();
    expect(await chunkCount()).toBe(1);

    const reads = fake.itemReads;
    const version = acc!.version;
    const again = await call("things_show_task", { uuid: TASK });
    expect(again.structuredContent!.data.title).toBe("Write report");
    expect(fake.itemReads).toBe(reads); // within 2 s: served from the snapshot
    expect((await account())!.version).toBe(version); // nothing rewritten
  });

  test("parallel reads after a remote change all see it and persist once", async () => {
    await call("things_find_tasks");
    const v0 = (await account())!.version;
    fake.maps.push({ [TASK]: { t: 1, e: "Task6", p: { tt: "Renamed on the Mac", md: now } } });
    await sleep(2100);
    const results = await Promise.all(Array.from({ length: 6 }, () => call("things_show_task", { uuid: TASK })));
    for (const r of results) expect(r.structuredContent!.data.title).toBe("Renamed on the Mac");
    const acc = await account();
    expect(acc!.version).toBe(v0 + 1); // one read won the CAS; the rest were discarded harmlessly
    expect(await chunkCount()).toBe(1); // old chunks cleaned up
    // The persisted snapshot has the change: a read inside the debounce sees it without Things Cloud.
    const reads = fake.itemReads;
    expect((await call("things_show_task", { uuid: TASK })).structuredContent!.data.title).toBe("Renamed on the Mac");
    expect(fake.itemReads).toBe(reads);
  });

  test("a no-op sync records the sync time without rewriting the snapshot", async () => {
    await call("things_find_tasks");
    const before = await account();
    await sleep(2100);
    await call("things_find_tasks");
    const after = await account();
    expect(after!.version).toBe(before!.version);
    expect(after!.snapshotId).toBe(before!.snapshotId);
    expect(after!.syncedAt!).toBeGreaterThan(before!.syncedAt!);
  });

  test("concurrent writes are serialized and all land", async () => {
    await call("things_find_tasks");
    const created = await Promise.all(["One", "Two", "Three"].map((title) => call("things_create_task", { title })));
    for (const r of created) expect(r.isError, r.content[0].text).toBeUndefined();
    expect(fake.commits).toBe(3);
    const acc = await account();
    expect(acc!.lockHolder).toBeUndefined();
    const all = await call("things_find_tasks", { schedule: "inbox" });
    expect(titles(all)).toEqual(["One", "Three", "Two"]);
  });

  test("a write does not wait on the request rate limiter", async () => {
    await call("things_find_tasks");
    await sleep(2100); // stale: the write must sync, then commit
    const t0 = Date.now();
    const r = await call("things_create_task", { title: "Quick" });
    expect(r.isError, r.content[0].text).toBeUndefined();
    expect(Date.now() - t0).toBeLessThan(900); // was ~2 s with one request per second
    expect(fake.commits).toBe(1);
  });

  test("a read while a write holds the lock answers but does not persist", async () => {
    await call("things_find_tasks");
    const v0 = (await account())!.version;
    await t.mutation(internal.db.acquire, { email: EMAIL, holder: "someone", leaseMs: 60_000 });
    fake.maps.push({ [TASK]: { t: 1, e: "Task6", p: { tt: "Changed elsewhere", md: now } } });
    await sleep(2100);
    const r = await call("things_show_task", { uuid: TASK });
    expect(r.structuredContent!.data.title).toBe("Changed elsewhere");
    expect((await account())!.version).toBe(v0);
    await t.mutation(internal.db.finish, { email: EMAIL, holder: "someone", version: v0 });
    expect((await account())!.lockHolder).toBeUndefined();
  });

  test("a wrong password never reads the stored graph", async () => {
    await call("things_find_tasks");
    const r = await call("things_find_tasks", {}, "wrong");
    expect(r.isError).toBe(true);
    expect(r.content[0].text).toMatch(/^login: /);
  });

  test("large graphs are split into several chunks and reload intact", async () => {
    const big = "x".repeat(400);
    for (let i = 0; i < 1500; i++) fake.maps.push({ [uuid(i)]: { t: 0, e: "Task6", p: task("Task " + i, { nt: big }) } });
    const r = await call("things_find_tasks", { contains_text: "Task 14" });
    expect(r.isError).toBeUndefined();
    expect(await chunkCount()).toBeGreaterThan(1);
    const again = await call("things_find_tasks");
    expect(again.structuredContent!.data.length).toBe(1501);
  });

  test("a legacy file-storage snapshot is read, then migrated to chunks on the next change", async () => {
    await call("things_find_tasks");
    // Rewind the account to the old layout: snapshot in file storage, no chunks.
    await t.run(async (ctx) => {
      const acc = (await ctx.db.query("accounts").withIndex("by_email", (q) => q.eq("email", EMAIL)).unique())!;
      const rows = await ctx.db.query("snapshotChunks").collect();
      const text = rows.sort((a, b) => a.index - b.index).map((r) => r.data).join("");
      for (const r of rows) await ctx.db.delete(r._id);
      const blob = await ctx.storage.store(new Blob([text]));
      await ctx.db.patch(acc._id, { snapshotId: undefined, blob });
    });
    const r = await call("things_show_task", { uuid: TASK });
    expect(r.structuredContent!.data.title).toBe("Write report");
    await call("things_create_task", { title: "After migration" });
    const acc = await account();
    expect(acc!.blob).toBeUndefined();
    expect(acc!.snapshotId).toBeDefined();
    expect(titles(await call("things_find_tasks", { schedule: "inbox" }))).toEqual(["After migration"]);
    expect((await call("things_show_task", { uuid: TASK })).structuredContent!.data.title).toBe("Write report");
  });
});
