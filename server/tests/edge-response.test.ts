/**
 * During a flood (DDoS): Cloudflare's Under Attack mode through a separate Cloudflare response connection.
 * An administrator's own request runs at once; a machine's proposal waits for a person; it can never be
 * pre-authorised; only the connection's own zone and only its security level are ever changed.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import request from "supertest";
import bcrypt from "bcryptjs";
import { randomUUID } from "node:crypto";
import { app } from "../src/index.js";
import { mint } from "./helpers/tokens.js";
import { closePool, migrate, query } from "../src/db/pool.js";
import * as store from "../src/store.js";
import { truncateAll } from "../src/seed.js";
import { proposeAction, runQueued, syncWithApproval, type Proposal } from "../src/actions/engine.js";
import { decide } from "../src/approvals/engine.js";
import * as registry from "../src/integrations/registry.js";
import { catalogEntry, LIVE_ACTION_IDS, RESPONSE_LIVE_ACTION_IDS } from "../src/policy/catalog.js";
import type { User } from "../src/types.js";

let tA: string, tB: string, admin: User, admin2: User, analyst: User, adminB: User;
const now = () => Math.floor(Date.now() / 1000);
const as = (u: User) => ["Authorization", `Bearer ${mint({ sub: u.id, tenant_id: u.tenant_id, token_version: u.token_version, auth_time: now() }, { expiresIn: "1h" })}`] as const;
const key = () => `k-${randomUUID()}`;
const byAgent = (action_id: string, input: unknown = {}): Proposal =>
  ({ action_id, input, actor: { kind: "agent", agent: "Vanguard" }, origin: "agent", mode: "live", idempotency_key: key() });
const create = (u: User, body: Record<string, unknown>) => request(app).post("/integrations").set(...as(u)).send(body);
const live = (u: User, action_id: string, input: Record<string, unknown> = {}) =>
  request(app).post("/actions").set(...as(u)).send({ action_id, input, mode: "live", idempotency_key: key() });
const ZONE = "0123456789abcdef0123456789abcdef";
const cloudflare = (config: Record<string, unknown> = {}) => ({ kind: "cloudflare_response", name: "Cloudflare response", config: { zone_id: ZONE, ...config }, secrets: { api_token: "cf-SECRET-1" } });

type Call = { url: string; method: string; headers: Record<string, string>; body: string };
let calls: Call[]; let respond: (c: Call) => { status: number; body?: unknown };
const realFetch = globalThis.fetch;
/** Cloudflare's answer to a settings change: it echoes the value it set. */
const cloudflareOk = (c: Call) => ({ status: 200, body: { success: true, errors: [], result: { id: "security_level", value: JSON.parse(c.body).value } } });

beforeAll(async () => { await migrate(); });
afterAll(async () => { await closePool(); });
afterEach(() => { globalThis.fetch = realFetch; });
beforeEach(async () => {
  await truncateAll();
  tA = randomUUID(); tB = randomUUID();
  await query("INSERT INTO tenants (id, name, plan_override) VALUES ($1, 'A', 'business'), ($2, 'B', 'business')", [tA, tB]);
  const h = await bcrypt.hash("password123", 4);
  const mk = (email: string, tenant: string, role: "admin" | "analyst") => store.insertUser({ email, password_hash: h, tenant_id: tenant, role, status: "active" });
  admin = await mk("a1@a.io", tA, "admin"); admin2 = await mk("a2@a.io", tA, "admin");
  analyst = await mk("an@a.io", tA, "analyst"); adminB = await mk("b@b.io", tB, "admin");
  await query("UPDATE users SET email_verified_at = now()");
  // Protection on (hybrid, nothing pre-authorised): live actions exist, none runs on its own.
  await request(app).put("/soc/protection").set(...as(admin)).send({ mode: "hybrid", auto_actions: [], acknowledge: true }).expect(200);
  calls = []; respond = () => ({ status: 404 });
  globalThis.fetch = (async (input: URL | string, init: RequestInit = {}) => {
    const c: Call = { url: String(input), method: String(init.method ?? "GET"), headers: Object.fromEntries(Object.entries((init.headers ?? {}) as Record<string, string>)), body: String(init.body ?? "") };
    calls.push(c);
    const r = respond(c);
    return new Response(typeof r.body === "string" ? r.body : JSON.stringify(r.body ?? {}), { status: r.status });
  }) as typeof fetch;
});

describe("the Cloudflare response connection", () => {
  it("is separate from the read-only Cloudflare connection, administrators only, and checks the zone id", async () => {
    expect((await create(analyst, cloudflare())).status).toBe(403);
    expect((await create(admin, cloudflare({ zone_id: "not-a-zone" }))).status).toBe(400);
    expect((await create(admin, cloudflare({ normal_level: "under_attack" }))).status).toBe(400);
    expect((await create(admin, cloudflare())).status).toBe(201);
    // The analytics connection that brings alerts in cannot act; the response one is never polled.
    expect(registry.responseAdapter("cloudflare")).toBeNull();
    expect(registry.responseAdapter("cloudflare_response")!.actions).toEqual(["edge.under_attack", "edge.normal"]);
    expect(registry.pullKinds()).not.toContain("cloudflare_response");
    expect(JSON.stringify((await request(app).get("/integrations").set(...as(admin))).body)).not.toContain("SECRET");
  });

  it("can never be pre-authorised: not by the protection settings, not by the database", async () => {
    for (const id of ["edge.under_attack", "edge.normal"]) {
      expect(RESPONSE_LIVE_ACTION_IDS).toContain(id);
      expect(LIVE_ACTION_IDS).not.toContain(id);
      expect(catalogEntry(id)).toMatchObject({ class: "R3", agents: ["Vanguard"], reversible: true });
      expect((await request(app).put("/soc/protection").set(...as(admin)).send({ mode: "hybrid", auto_actions: [id], acknowledge: true })).status).toBe(422);
      await expect(query("UPDATE tenants SET protection_auto_actions = ARRAY[$2] WHERE id = $1", [tA, id])).rejects.toThrow(/check constraint/);
    }
    // Nothing in the request can point Argust at another zone.
    expect(catalogEntry("edge.under_attack")!.input.safeParse({ zone_id: "f".repeat(32) }).success).toBe(false);
  });
});

describe("Under Attack mode", () => {
  it("an administrator's own request runs at once: exactly the zone's security level is set, with the response token, and audited", async () => {
    await create(admin, cloudflare());
    respond = cloudflareOk;
    const r = await live(admin, "edge.under_attack", { reason: "flood on the shop" });
    expect(r.body.action).toMatchObject({ status: "executed", risk_class: "R3", result: { did: "under_attack_on", target: ZONE, through: "Cloudflare — response" } });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ method: "PATCH", url: `https://api.cloudflare.com/client/v4/zones/${ZONE}/settings/security_level` });
    expect(JSON.parse(calls[0]!.body)).toEqual({ value: "under_attack" });
    expect(calls[0]!.headers.authorization).toBe("Bearer cf-SECRET-1");
    expect((await query("SELECT resource_type, resource_id FROM audit_log WHERE tenant_id = $1 AND action = 'security.response.edge.under_attack'", [tA])).rows)
      .toEqual([{ resource_type: "zone", resource_id: ZONE }]);
    expect(JSON.stringify(r.body)).not.toContain("SECRET");
  });

  it("turning it off goes back to the level the administrator chose for normal times", async () => {
    await create(admin, cloudflare({ normal_level: "high" }));
    respond = cloudflareOk;
    const r = await live(admin, "edge.normal");
    expect(r.body.action).toMatchObject({ status: "executed", result: { did: "under_attack_off" } });
    expect(JSON.parse(calls[0]!.body)).toEqual({ value: "high" });
  });

  it("a machine's proposal (Vanguard) waits for a person; nothing is sent before; an analyst cannot run it", async () => {
    await create(admin, cloudflare());
    respond = cloudflareOk;
    const { action } = await proposeAction(tA, byAgent("edge.under_attack", { reason: "ddos_defense: distributed flood" }));
    expect(action).toMatchObject({ status: "awaiting_approval", risk_class: "R3" });
    await runQueued(tA, action.id);
    expect(calls).toHaveLength(0);
    const a = (await query("SELECT approval_id, action_digest FROM action_requests WHERE id = $1", [action.id])).rows[0];
    await decide(tA, a.approval_id, { userId: admin.id, decision: "approve", actionDigest: a.action_digest, mfaVerified: false });
    await syncWithApproval(tA, action.id, { kind: "system", component: "test" });
    expect(await runQueued(tA, action.id)).toMatchObject({ status: "executed", result: { did: "under_attack_on" } });
    expect(calls).toHaveLength(1);
    expect((await live(analyst, "edge.under_attack")).status).toBe(403);
  });

  it("does nothing without the workspace's own connection, or when Cloudflare does not confirm; the token stays out of errors", async () => {
    await create(adminB, cloudflare());
    respond = cloudflareOk;
    expect((await live(admin, "edge.under_attack")).body.action).toMatchObject({ status: "failed", error: expect.stringMatching(/No response connection/) });
    expect(calls).toHaveLength(0);

    await create(admin, cloudflare());
    respond = () => ({ status: 200, body: { success: false, errors: [{ message: "nope cf-SECRET-1" }] } });
    const notConfirmed = (await live(admin, "edge.under_attack")).body.action;
    expect(notConfirmed).toMatchObject({ status: "failed", error: expect.stringMatching(/did not confirm/) });
    respond = () => ({ status: 403, body: "forbidden cf-SECRET-1" });
    const refused = (await live(admin, "edge.under_attack")).body.action;
    expect(refused).toMatchObject({ status: "failed", error: expect.stringMatching(/Zone Settings/) });
    expect(JSON.stringify([notConfirmed, refused])).not.toContain("SECRET");
    expect(String((await query("SELECT last_error FROM integration_connections WHERE tenant_id = $1", [tA])).rows[0].last_error)).not.toContain("SECRET");
  });

  it("with protection off, a request to act for real is refused and Cloudflare is not called", async () => {
    await create(admin, cloudflare());
    respond = cloudflareOk;
    await request(app).put("/soc/protection").set(...as(admin)).send({ mode: "manual" }).expect(200);
    expect((await live(admin, "edge.under_attack")).body.action).toMatchObject({ status: "denied" });
    expect(calls).toHaveLength(0);
  });
});
