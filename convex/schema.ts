// Convex replacement for the Cloudflare D1 schema plus the per-account
// Durable Object storage of the original Worker.

import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

export default defineSchema({
  // Dynamically registered OAuth clients.
  clients: defineTable({
    clientId: v.string(),
    clientName: v.string(),
    redirectUris: v.array(v.string()),
    grantTypes: v.array(v.string()),
    responseTypes: v.array(v.string()),
    createdAt: v.number(),
  }).index("by_client_id", ["clientId"]),

  authCodes: defineTable({
    code: v.string(),
    clientId: v.string(),
    redirectUri: v.string(),
    email: v.string(),
    password: v.string(), // enc:v1: AES-GCM
    codeChallenge: v.string(),
    expiresAt: v.number(), // seconds
    used: v.boolean(),
  })
    .index("by_code", ["code"])
    .index("by_expires", ["expiresAt"]),

  refreshTokens: defineTable({
    token: v.string(), // sha256:<hex>
    email: v.string(),
    password: v.string(), // enc:v1: AES-GCM
    clientId: v.string(),
    expiresAt: v.number(), // seconds
  })
    .index("by_token", ["token"])
    .index("by_expires", ["expiresAt"]),

  // Latest verified credential per Things account (email -> encrypted password).
  credentials: defineTable({
    email: v.string(),
    password: v.string(),
  }).index("by_email", ["email"]),

  diagnoses: defineTable({
    token: v.string(),
    reportJson: v.string(),
    email: v.string(), // masked
    createdAt: v.number(),
  })
    .index("by_token", ["token"])
    .index("by_created", ["createdAt"]),

  // One row per Things account (lowercased email): replaces the Durable Object.
  // `lockHolder`/`lockUntil` serialize writes on the account; `version` is a
  // compare-and-swap guard on the persisted state; `metaJson` is the history
  // cursor + credential digest; the task graph lives in `snapshotChunks` under
  // `snapshotId` (or, for accounts persisted before chunking, in `blob`).
  accounts: defineTable({
    email: v.string(),
    lockHolder: v.optional(v.string()),
    lockUntil: v.number(),
    version: v.number(),
    metaJson: v.optional(v.string()),
    snapshotId: v.optional(v.string()),
    blob: v.optional(v.id("_storage")), // legacy snapshot location
    // When the graph was last confirmed in sync with Things Cloud (ms). Lets a
    // fresh Session keep the upstream 2 s sync debounce across calls.
    syncedAt: v.optional(v.number()),
  }).index("by_email", ["email"]),

  // The task-graph snapshot (JSON) split into rows well under the 1 MiB document
  // limit. Reading these is ~10 ms; file storage writes took 200-400 ms.
  snapshotChunks: defineTable({
    email: v.string(),
    snapshotId: v.string(),
    index: v.number(),
    data: v.string(),
  }).index("by_snapshot", ["email", "snapshotId", "index"]),
});
