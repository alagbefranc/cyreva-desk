import { issueApiToken, migrate } from "@cyreva/db";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_api_test_${process.pid}_${Date.now()}`;
let admin: pg.Client;
let pool: pg.Pool;
let app: FastifyInstance;

const t = { ai: "", tech: "", mgrA: "", mgrA2: "", mgrB: "", techOther: "", revoked: "", expired: "" };
const clinic = { a: "", b: "", other: "" };
let mgrAId = "";

async function q<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T[]> {
  return (await pool.query<T>(sql, params)).rows;
}

async function newDevice(clinicId: string, name: string): Promise<string> {
  const r = await q<{ id: string }>(
    "insert into devices (clinic_id, hostname, platform) values ($1, $2, 'windows') returning id",
    [clinicId, name],
  );
  return r[0]!.id;
}

async function newUser(clinicId: string, email: string, role = "manager"): Promise<string> {
  const r = await q<{ id: string }>(
    "insert into users (clinic_id, email, display_name, role) values ($1, $2, $2, $3) returning id",
    [clinicId, email, role],
  );
  return r[0]!.id;
}

function call(token: string, method: "GET" | "POST" | "PUT", url: string, body?: unknown) {
  return app.inject({
    method,
    url,
    headers: token ? { authorization: `Bearer ${token}` } : {},
    ...(body === undefined ? {} : { payload: body as object }),
  });
}

const act = (token: string, clinicId: string, action: string, targetId: string) =>
  call(token, "POST", `/v1/clinics/${clinicId}/actions`, { action, targetId });

/** Approves the way a real client does: reads the request, then sends back what it saw. */
async function approve(token: string, clinicId: string, actionId: string, override: object = {}) {
  const rows = await q<{ action: string; target_id: string; params: Record<string, string> }>(
    "select action, target_id, params from action_requests where id = $1",
    [actionId],
  );
  const row = rows[0]!;
  return call(token, "POST", `/v1/clinics/${clinicId}/actions/${actionId}/approve`, {
    action: row.action,
    targetId: row.target_id,
    params: row.params,
    ...override,
  });
}

const grant = (clinicId: string, action: string, granted = true) =>
  call(t.tech, "PUT", `/v1/clinics/${clinicId}/autonomy/${action}`, { granted });

beforeAll(async () => {
  admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  const setup = new pg.Client({ connectionString: url.toString() });
  await setup.connect();
  await migrate(setup);
  await setup.end();
  pool = new pg.Pool({ connectionString: url.toString(), max: 5 });
  app = buildApp(pool);

  const prov = (await q<{ id: string }>("insert into providers (name) values ('Cyreva') returning id"))[0]!.id;
  const prov2 = (await q<{ id: string }>("insert into providers (name) values ('Other') returning id"))[0]!.id;
  const mk = async (p: string, n: string) =>
    (
      await q<{ id: string }>(
        "insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id",
        [p, n],
      )
    )[0]!.id;
  clinic.a = await mk(prov, "A");
  clinic.b = await mk(prov, "B");
  clinic.other = await mk(prov2, "Other");
  mgrAId = await newUser(clinic.a, "mgr@a.test");
  const mgrA2Id = await newUser(clinic.a, "mgr2@a.test");
  const mgrBId = await newUser(clinic.b, "mgr@b.test");

  const c = await pool.connect();
  try {
    t.ai = await issueApiToken(c, { kind: "ai_operator", principalId: "ai", providerId: prov });
    t.tech = await issueApiToken(c, { kind: "technician", principalId: "tech-1", providerId: prov });
    t.techOther = await issueApiToken(c, { kind: "technician", principalId: "tech-x", providerId: prov2 });
    t.mgrA = await issueApiToken(c, { kind: "manager", userId: mgrAId, clinicId: clinic.a });
    t.mgrA2 = await issueApiToken(c, { kind: "manager", userId: mgrA2Id, clinicId: clinic.a });
    t.mgrB = await issueApiToken(c, { kind: "manager", userId: mgrBId, clinicId: clinic.b });
    t.revoked = await issueApiToken(c, { kind: "technician", principalId: "gone", providerId: prov });
    await c.query("update api_tokens set revoked_at = now() where principal_id = 'gone'");
    t.expired = await issueApiToken(c, {
      kind: "technician",
      principalId: "old",
      providerId: prov,
      expiresAt: new Date(Date.now() - 1000),
    });
  } finally {
    c.release();
  }
});

afterAll(async () => {
  await app?.close();
  await pool?.end();
  await admin?.query(`drop database if exists ${dbName}`);
  await admin?.end();
});

describe("authentication", () => {
  it.each([
    ["no token", () => ""],
    ["unknown token", () => "cyr_nope"],
    ["revoked token", () => t.revoked],
    ["expired token", () => t.expired],
  ])("rejects %s", async (_n, tok) => {
    const r = await call(tok(), "GET", `/v1/clinics/${clinic.a}/devices`);
    expect(r.statusCode).toBe(401);
  });

  it("stores only token hashes", async () => {
    const rows = await q<{ token_hash: Buffer }>("select token_hash from api_tokens");
    for (const r of rows) expect(r.token_hash.toString()).not.toContain("cyr_");
  });
});

describe("clinic scoping", () => {
  it("a manager cannot reach another clinic", async () => {
    expect((await call(t.mgrA, "GET", `/v1/clinics/${clinic.b}/devices`)).statusCode).toBe(404);
  });

  it("a technician cannot reach another provider's clinic", async () => {
    expect((await call(t.techOther, "GET", `/v1/clinics/${clinic.a}/devices`)).statusCode).toBe(404);
    expect((await call(t.tech, "GET", `/v1/clinics/${clinic.other}/devices`)).statusCode).toBe(404);
  });

  it("a technician can reach every clinic of their provider", async () => {
    expect((await call(t.tech, "GET", `/v1/clinics/${clinic.a}/devices`)).statusCode).toBe(200);
    expect((await call(t.tech, "GET", `/v1/clinics/${clinic.b}/devices`)).statusCode).toBe(200);
  });

  it("rejects a target that belongs to another clinic", async () => {
    const foreign = await newDevice(clinic.b, "pc-b");
    const r = await act(t.tech, clinic.a, "device.isolate", foreign);
    expect(r.statusCode).toBe(404);
    expect(await q("select 1 from commands where target_id = $1", [foreign])).toEqual([]);
  });
});

describe("AI operator actions", () => {
  it("stays in shadow mode until autonomy is granted, then executes", async () => {
    const dev = await newDevice(clinic.a, "pc-shadow");
    const shadow = await act(t.ai, clinic.a, "device.restart", dev);
    expect(shadow.json()).toMatchObject({ outcome: "shadow", status: "not_run" });
    expect(await q("select 1 from commands where target_id = $1", [dev])).toEqual([]);

    expect((await grant(clinic.a, "device.restart")).statusCode).toBe(200);
    const run = await act(t.ai, clinic.a, "device.restart", dev);
    expect(run.statusCode).toBe(201);
    expect(run.json()).toMatchObject({ outcome: "execute", status: "dispatched", tier: 1 });
    const cmds = await q<{ action: string; status: string }>(
      "select action, status from commands where target_id = $1",
      [dev],
    );
    expect(cmds).toEqual([{ action: "device.restart", status: "queued" }]);
  });

  it("denies and records an action that is not in the catalogue", async () => {
    const r = await act(t.ai, clinic.a, "device.run_shell", "anything");
    expect(r.json()).toMatchObject({ outcome: "deny", status: "not_run" });
  });

  it("cannot grant itself autonomy, flip its kill switch or mint enrolment tokens", async () => {
    const a = await call(t.ai, "PUT", `/v1/clinics/${clinic.a}/autonomy/device.lock`, { granted: true });
    const k = await call(t.ai, "PUT", `/v1/clinics/${clinic.a}/ai-kill-switch`, { on: false });
    const e = await call(t.ai, "POST", `/v1/clinics/${clinic.a}/enrolment-tokens`);
    expect([a.statusCode, k.statusCode, e.statusCode]).toEqual([403, 403, 403]);
  });

  it("autonomy can never be granted for tier 3 actions", async () => {
    expect((await grant(clinic.a, "device.wipe")).statusCode).toBe(400);
  });
});

describe("tier 3 approval", () => {
  it("waits for the manager, then dispatches exactly once", async () => {
    const dev = await newDevice(clinic.a, "pc-lost");
    const req = await act(t.ai, clinic.a, "device.wipe", dev);
    expect(req.json()).toMatchObject({ outcome: "require_approval", status: "pending_approval" });
    expect(await q("select 1 from commands where target_id = $1", [dev])).toEqual([]);
    const id: string = req.json().id;

    expect((await approve(t.ai, clinic.a, id)).statusCode).toBe(403);
    expect((await approve(t.tech, clinic.a, id)).statusCode).toBe(403);
    expect((await approve(t.mgrB, clinic.a, id)).statusCode).toBe(404);
    expect(await q("select 1 from commands where target_id = $1", [dev])).toEqual([]);

    expect((await approve(t.mgrA, clinic.a, id)).statusCode).toBe(200);
    expect((await approve(t.mgrA, clinic.a, id)).statusCode).toBe(409);
    const cmds = await q("select action from commands where target_id = $1", [dev]);
    expect(cmds).toEqual([{ action: "device.wipe" }]);
    const appr = await q<{ approver_id: string }>(
      "select approver_id from action_approvals where action_request_id = $1",
      [id],
    );
    expect(appr).toEqual([{ approver_id: mgrAId }]);
  });

  it("a manager cannot approve their own request, but another manager can", async () => {
    const dev = await newDevice(clinic.a, "pc-own");
    const req = await act(t.mgrA, clinic.a, "device.wipe", dev);
    expect((await approve(t.mgrA, clinic.a, req.json().id)).statusCode).toBe(409);
    expect(await q("select 1 from commands where target_id = $1", [dev])).toEqual([]);
    expect((await approve(t.mgrA2, clinic.a, req.json().id)).statusCode).toBe(200);
  });

  it("shows the manager the parameters and refuses an approval that does not match them", async () => {
    const req = await call(t.ai, "POST", `/v1/clinics/${clinic.a}/actions`, {
      action: "data.delete",
      targetId: clinic.a,
      params: { scope: "all_patient_records" },
    });
    const id: string = req.json().id;
    const list = await call(t.mgrA, "GET", `/v1/clinics/${clinic.a}/actions`);
    const shown = (list.json().actions as { id: string; params: unknown }[]).find((x) => x.id === id);
    expect(shown?.params).toEqual({ scope: "all_patient_records" });

    for (const wrong of [{ params: {} }, { params: { scope: "old_logs" } }, { action: "device.wipe" }, { targetId: "x" }]) {
      expect((await approve(t.mgrA, clinic.a, id, wrong)).statusCode, JSON.stringify(wrong)).toBe(409);
    }
    const noBody = await call(t.mgrA, "POST", `/v1/clinics/${clinic.a}/actions/${id}/approve`);
    expect(noBody.statusCode).toBe(400);
    expect(await q("select 1 from commands where action_request_id = $1", [id])).toEqual([]);

    expect((await approve(t.mgrA, clinic.a, id)).statusCode).toBe(200);
    const audited = await q<{ detail: { params?: unknown } }>(
      "select detail from audit_log where event in ('action.requested', 'action.approved') and detail->>'request_id' = $1",
      [id],
    );
    expect(audited.length).toBe(2);
    for (const a of audited) expect(a.detail.params).toEqual({ scope: "all_patient_records" });
  });

  it("a disabled or demoted manager cannot approve, even with a token issued earlier", async () => {
    const userId = await newUser(clinic.a, "leaver@a.test");
    const c = await pool.connect();
    const token = await issueApiToken(c, { kind: "manager", userId, clinicId: clinic.a });
    c.release();
    const dev = await newDevice(clinic.a, "pc-leaver");
    const req = await act(t.tech, clinic.a, "device.wipe", dev);

    await pool.query("update users set status = 'disabled' where id = $1", [userId]);
    expect((await approve(token, clinic.a, req.json().id)).statusCode).toBe(401);
    await pool.query("update users set status = 'active', role = 'staff' where id = $1", [userId]);
    expect((await approve(token, clinic.a, req.json().id)).statusCode).toBe(401);
    expect(await q("select 1 from commands where target_id = $1", [dev])).toEqual([]);
  });
});

describe("input handling", () => {
  it("stores the canonical target ID whatever letter case the caller used", async () => {
    const dev = await newDevice(clinic.a, "pc-case");
    const r = await act(t.tech, clinic.a, "device.restart", dev.toUpperCase());
    expect(r.statusCode).toBe(201);
    const cmds = await q<{ target_id: string }>("select target_id from commands where action_request_id = $1", [
      r.json().id,
    ]);
    expect(cmds).toEqual([{ target_id: dev }]);
  });

  it.each([null, "false", 0, "true", 1])("refuses %j as a kill switch value instead of coercing it", async (v) => {
    const r = await call(t.tech, "PUT", `/v1/clinics/${clinic.a}/ai-kill-switch`, { on: v });
    expect(r.statusCode).toBe(400);
  });

  it("refuses coerced values for autonomy grants", async () => {
    const r = await call(t.tech, "PUT", `/v1/clinics/${clinic.a}/autonomy/device.lock`, { granted: "true" });
    expect(r.statusCode).toBe(400);
  });

  it("rejects control characters and broken Unicode with 400, not 500", async () => {
    const bodies = [
      { action: "message.block_sender", targetId: "a\u0000b" },
      { action: "message.block_sender", targetId: "ok", params: { note: "x\u0000" } },
      { action: "message.block_sender", targetId: "bad\ud800" },
      { action: "device\u0000", targetId: "x" },
    ];
    for (const b of bodies) {
      const r = await call(t.tech, "POST", `/v1/clinics/${clinic.a}/actions`, b);
      expect(r.statusCode, JSON.stringify(b)).toBe(400);
    }
  });

  it("serves the health check without a token, with or without a query string", async () => {
    expect((await call("", "GET", "/healthz")).statusCode).toBe(204);
    expect((await call("", "GET", "/healthz?probe=1")).statusCode).toBe(204);
    expect((await call("", "GET", "/healthz/../v1/clinics")).statusCode).toBe(401);
    expect((await call("", "GET", "/nope")).statusCode).toBe(401);
  });
});

describe("request bodies", () => {
  it("answers an empty JSON body with 400 rather than a parser error", async () => {
    const r = await app.inject({
      method: "POST",
      url: `/v1/clinics/${clinic.a}/actions`,
      headers: { authorization: `Bearer ${t.tech}`, "content-type": "application/json" },
    });
    expect(r.statusCode).toBe(400);
  });

  it("rejects malformed JSON and unexpected fields with 400", async () => {
    const bad = await app.inject({
      method: "POST",
      url: `/v1/clinics/${clinic.a}/actions`,
      headers: { authorization: `Bearer ${t.tech}`, "content-type": "application/json" },
      payload: "{not json",
    });
    expect(bad.statusCode).toBe(400);
    const extra = await call(t.tech, "POST", `/v1/clinics/${clinic.a}/actions`, {
      action: "device.restart",
      targetId: "x",
      approval: { approverRole: "manager" },
    });
    expect(extra.statusCode).toBe(400);
  });
});

describe("kill switch", () => {
  it("stops the AI, even for an approved tier 3 action, but not a technician", async () => {
    const dev = await newDevice(clinic.b, "pc-ks");
    await grant(clinic.b, "device.restart");
    const wipe = await act(t.ai, clinic.b, "device.wipe", dev);

    const on = await call(t.mgrB, "PUT", `/v1/clinics/${clinic.b}/ai-kill-switch`, { on: true });
    expect(on.statusCode).toBe(200);

    expect((await act(t.ai, clinic.b, "device.restart", dev)).json()).toMatchObject({ outcome: "deny" });
    expect((await approve(t.mgrB, clinic.b, wipe.json().id)).statusCode).toBe(409);
    expect((await act(t.tech, clinic.b, "device.restart", dev)).json()).toMatchObject({ outcome: "execute" });

    await call(t.mgrB, "PUT", `/v1/clinics/${clinic.b}/ai-kill-switch`, { on: false });
    expect((await act(t.ai, clinic.b, "device.restart", dev)).json()).toMatchObject({ outcome: "execute" });
  });

  it("withdraws AI commands that are still queued, and leaves a technician's alone", async () => {
    const dev = await newDevice(clinic.b, "pc-queued");
    await grant(clinic.b, "device.lock");
    const ai = await act(t.ai, clinic.b, "device.lock", dev);
    const tech = await act(t.tech, clinic.b, "device.restart", dev);
    expect(ai.json().status).toBe("dispatched");

    const on = await call(t.mgrB, "PUT", `/v1/clinics/${clinic.b}/ai-kill-switch`, { on: true });
    expect(on.json().cancelledCommands).toBeGreaterThanOrEqual(1);
    const status = async (id: string) =>
      (await q<{ status: string }>("select status from commands where action_request_id = $1", [id]))[0]!.status;
    expect(await status(ai.json().id)).toBe("cancelled");
    expect(await status(tech.json().id)).toBe("queued");
    const req = await q<{ status: string }>("select status from action_requests where id = $1", [ai.json().id]);
    expect(req[0]!.status).toBe("cancelled");
    await call(t.mgrB, "PUT", `/v1/clinics/${clinic.b}/ai-kill-switch`, { on: false });
  });

  it("is seen by a request that was already waiting when it was switched on", async () => {
    const c = (
      await q<{ id: string }>(
        `insert into clinics (provider_id, name, jurisdiction)
         select provider_id, 'Waiting', 'CA-MB' from clinics where id = $1 returning id`,
        [clinic.a],
      )
    )[0]!.id;
    await grant(c, "device.restart");
    const dev = await newDevice(c, "pc-wait");
    // Hold the clinic's decision lock, as a slow in-flight decision would.
    const holder = await pool.connect();
    await holder.query("begin");
    await holder.query("select pg_advisory_xact_lock(hashtextextended($1, 1))", [c]);
    const waiting = act(t.ai, c, "device.restart", dev);
    await new Promise((r) => setTimeout(r, 150));
    const on = await call(t.tech, "PUT", `/v1/clinics/${c}/ai-kill-switch`, { on: true });
    expect(on.statusCode).toBe(200); // the switch itself never waits for the lock
    await holder.query("commit");
    holder.release();
    expect((await waiting).json()).toMatchObject({ outcome: "deny" });
  });
});

describe("blast-radius limits", () => {
  it("asks for confirmation at three isolations and stops the AI after five devices", async () => {
    const c = (
      await q<{ id: string }>(
        `insert into clinics (provider_id, name, jurisdiction)
         select provider_id, 'Limits', 'CA-MB' from clinics where id = $1 returning id`,
        [clinic.a],
      )
    )[0]!.id;
    await grant(c, "device.isolate");
    const outcomes: string[] = [];
    for (let i = 1; i <= 6; i++) {
      const dev = await newDevice(c, `pc-${i}`);
      outcomes.push((await act(t.ai, c, "device.isolate", dev)).json().outcome);
    }
    expect(outcomes).toEqual([
      "execute",
      "execute",
      "execute_pending_confirmation",
      "execute_pending_confirmation",
      "execute_pending_confirmation",
      "pause_and_escalate",
    ]);
    const queued = await q("select 1 from commands where clinic_id = $1", [c]);
    expect(queued.length).toBe(5);
  });

  it("holds the limit under concurrent requests", async () => {
    const c = (
      await q<{ id: string }>(
        `insert into clinics (provider_id, name, jurisdiction)
         select provider_id, 'Race', 'CA-MB' from clinics where id = $1 returning id`,
        [clinic.a],
      )
    )[0]!.id;
    await grant(c, "account.lock");
    const users = await Promise.all(
      Array.from({ length: 12 }, (_, i) => newUser(c, `u${i}@race.test`, "staff")),
    );
    await Promise.all(users.map((u) => act(t.ai, c, "account.lock", u)));
    const queued = await q("select 1 from commands where clinic_id = $1", [c]);
    expect(queued.length).toBe(5);
  });
});

describe("enrolment tokens", () => {
  it("are returned once and stored hashed", async () => {
    const r = await call(t.mgrA, "POST", `/v1/clinics/${clinic.a}/enrolment-tokens`);
    expect(r.statusCode).toBe(201);
    const token: string = r.json().token;
    expect(token.startsWith("enr_")).toBe(true);
    const rows = await q<{ token_hash: Buffer }>(
      "select token_hash from enrolment_tokens where clinic_id = $1",
      [clinic.a],
    );
    expect(rows.length).toBe(1);
    expect(rows[0]!.token_hash.length).toBe(32);
  });
});

describe("audit trail", () => {
  it("records every decision and the chain verifies for every clinic", async () => {
    const events = await q<{ event: string }>(
      "select distinct event from audit_log where clinic_id = $1",
      [clinic.a],
    );
    expect(events.map((e) => e.event)).toEqual(
      expect.arrayContaining(["action.requested", "action.approved", "action.approval_refused", "autonomy.changed"]),
    );
    const requests = await q<{ n: number }>("select count(*)::int as n from action_requests");
    const audited = await q<{ n: number }>(
      "select count(*)::int as n from audit_log where event = 'action.requested'",
    );
    expect(audited[0]!.n).toBe(requests[0]!.n);
    const broken = await q<{ v: string | null }>(
      "select audit_log_verify(id) as v from clinics",
    );
    expect(broken.every((b) => b.v === null)).toBe(true);
  });
});
