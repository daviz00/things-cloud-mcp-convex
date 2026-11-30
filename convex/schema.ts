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
  // `lockHolder`/`lockUntil` serialize every operation on the account; `version`
  // is a compare-and-swap guard on the persisted snapshot; `blob` is the task
  // graph (JSON) in file storage and `metaJson` the history cursor + credential digest.
  accounts: defineTable({
    email: v.string(),
    lockHolder: v.optional(v.string()),
    lockUntil: v.number(),
    version: v.number(),
    blob: v.optional(v.id("_storage")),
    metaJson: v.optional(v.string()),
    // When the graph was last synced with Things Cloud (ms). Lets a fresh
    // Session skip the network round trip inside the upstream 2 s debounce.
    syncedAt: v.optional(v.number()),
  }).index("by_email", ["email"]),
});
