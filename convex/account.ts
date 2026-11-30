"use node";
// Node actions, used only where the default runtime is not enough:
// - bootstrap: an account's first full download of its Things Cloud history
//   (or a call that finds no persisted graph) needs more than the default
//   runtime's 64 MiB. Everything else runs in engine.ts from the HTTP action.
// - fetchClientMetadata: fetches OAuth Client ID Metadata Documents with
//   redirects disabled.

import { internalAction } from "./_generated/server";
import { v } from "convex/values";
import { runOperation } from "./engine";

const BOOTSTRAP_LEASE_MS = 11 * 60_000; // longer than the 10 minute Node action limit

export const bootstrap = internalAction({
  args: { email: v.string(), password: v.string(), op: v.union(v.literal("tool"), v.literal("diagnose")), name: v.string(), argsJson: v.string() },
  handler: async (ctx, { email, password, op, name, argsJson }): Promise<string> => {
    const r = await runOperation(ctx, { email, password, op, name, args: JSON.parse(argsJson), readOnly: false, leaseMs: BOOTSTRAP_LEASE_MS });
    return JSON.stringify(r);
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
