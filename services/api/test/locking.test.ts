/**
 * One lock order for every audited transaction of the API outside tickets
 * (tickets.test.ts covers those): the clinic's decision lock where a decision
 * is made, then the clinic's audit lock, and only then any row.
 */
import { issueApiToken, migrate } from "@cyreva/db";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.ts";
import { operatorIsolateBody, operatorOnByDefault } from "./operator-fixture.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_api_locking_${process.pid}_${Date.now()}`;
let admin: pg.Client;
let pool: pg.Pool;
let app: FastifyInstance;
let dbUrl = "";
let provider = "";
const sides: pg.Client[] = [];
const t = { ai: "", tech: "" };

type Method = "GET" | "POST" | "PUT";
const call = (token: string, method: Method, url: string, body?: unknown) =>
  app.inject({ method, url, headers: { authorization: `Bearer ${token}` }, ...(body === undefined ? {} : { payload: body as object }) });

async function q<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T[]> {
  return (await pool.query<T>(sql, params)).rows;
}
const one = async (sql: string, params: unknown[] = []) => (await q<{ id: string }>(sql, params))[0]!.id;
const sleep = (ms: number) => new Promise((res) => setTimeout(res, ms));

async function side(): Promise<pg.Client> {
  const c = new pg.Client({ connectionString: dbUrl });
  await c.connect();
  sides.push(c);
  return c;
}

/** Resolves once n backends wait for an advisory lock (the audit lock or the decision lock). */
async function waitForAdvisory(n = 1): Promise<void> {
  for (let i = 0; i < 500; i++) {
    const r = await admin.query<{ n: number }>(
      `select count(*)::int as n from pg_locks l join pg_database d on d.oid = l.database
       where l.locktype = 'advisory' and not l.granted and d.datname = $1`,
      [dbName],
    );
    if (r.rows[0]!.n >= n) return;
    await sleep(10);
  }
  throw new Error(`expected ${n} backends to wait for an advisory lock`);
}

async function deadlocks(): Promise<number> {
  const r = await admin.query<{ n: number }>("select deadlocks::int as n from pg_stat_database where datname = $1", [dbName]);
  return r.rows[0]!.n;
}

const AUDIT = "hashtextextended($1, 0)";
const DECISION = "hashtextextended($1, 1)";

interface Fixture {
  c: string;
  mgr: string;
  mgrToken: string;
  dev: string;
}

/** A clinic with a manager, a device and autonomy for device.restart. */
async function newClinic(name: string): Promise<Fixture> {
  const c = await one("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [provider, name]);
  const mgr = await one("insert into users (clinic_id, email, display_name, role) values ($1, 'm@lock.test', 'M', 'manager') returning id", [c]);
  const dev = await one("insert into devices (clinic_id, hostname, platform, public_key) values ($1, 'pc-lock', 'windows', sha256(gen_random_uuid()::text::bytea)) returning id", [c]);
  await pool.query("insert into clinic_autonomy (clinic_id, action, granted_by) values ($1, 'device.restart', 'test'), ($1, 'device.isolate', 'test')", [c]);
  const conn = await pool.connect();
  try {
    return { c, mgr, dev, mgrToken: await issueApiToken(conn, { kind: "manager", userId: mgr, clinicId: c }) };
  } finally {
    conn.release();
  }
}

async function pendingWipe(f: Fixture): Promise<string> {
  const r = await call(t.tech, "POST", `/v1/clinics/${f.c}/actions`, { action: "device.wipe", targetId: f.dev });
  expect(r.json().status, r.body).toBe("pending_approval");
  return r.json().id;
}
const approve = (f: Fixture, id: string) =>
  call(f.mgrToken, "POST", `/v1/clinics/${f.c}/actions/${id}/approve`, { action: "device.wipe", targetId: f.dev, params: {} });

beforeAll(async () => {
  admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  const setup = new pg.Client({ connectionString: url.toString() });
  await setup.connect();
  await migrate(setup);
  await operatorOnByDefault(setup);
  await setup.end();
  dbUrl = url.toString();
  pool = new pg.Pool({ connectionString: dbUrl, max: 8 });
  app = buildApp(pool);
  provider = await one("insert into providers (name) values ('Cyreva') returning id");
  const c = await pool.connect();
  try {
    t.ai = await issueApiToken(c, { kind: "ai_operator", principalId: "ai", providerId: provider });
    t.tech = await issueApiToken(c, { kind: "technician", principalId: "tech-1", providerId: provider });
  } finally {
    c.release();
  }
});

afterAll(async () => {
  await Promise.all(sides.map((c) => c.end().catch(() => {})));
  await app?.close();
  await pool?.end();
  await admin?.query(`drop database if exists ${dbName}`);
  await admin?.end();
});

describe("one lock order for every audited route", () => {
  it("each waits for the clinic's audit lock before it locks the clinic row or any other row", { timeout: 60_000 }, async () => {
    const f = await newClinic("Order");
    const base = `/v1/clinics/${f.c}`;
    // The AI operator's one action: isolating the device of an alert it works on (ADR 0011).
    const queued = (await call(t.ai, "POST", `${base}/actions`, await operatorIsolateBody(pool, f.c, f.dev))).json();
    const aiBody = await operatorIsolateBody(pool, f.c, f.dev);
    expect(queued.status).toBe("dispatched");
    const wipe = await pendingWipe(f);
    const refused = await pendingWipe(f);
    await pool.query("update clinics set ai_kill_switch = true where id = $1", [f.c]);

    // [what is sent, the status expected once the lock is free]
    const routes: Record<string, [() => ReturnType<typeof call>, number]> = {
      "kill switch off, with an AI command to sweep": [() => call(t.tech, "PUT", `${base}/ai-kill-switch`, { on: false }), 200],
      "action, technician": [() => call(t.tech, "POST", `${base}/actions`, { action: "device.restart", targetId: f.dev }), 201],
      "action, manager": [() => call(f.mgrToken, "POST", `${base}/actions`, { action: "device.lock", targetId: f.dev }), 201],
      "action, AI operator": [() => call(t.ai, "POST", `${base}/actions`, aiBody), 201],
      "action, AI operator, refused and audited": [() => call(t.ai, "POST", `${base}/actions`, { action: "device.restart", targetId: f.dev }), 403],
      "action nobody knows": [() => call(t.tech, "POST", `${base}/actions`, { action: "device.explode", targetId: "x" }), 201],
      approval: [() => approve(f, wipe), 200],
      "approval that is refused": [
        () => call(f.mgrToken, "POST", `${base}/actions/${refused}/approve`, { action: "device.wipe", targetId: f.dev, params: { other: "x" } }),
        409,
      ],
      "kill switch on, with an AI command to cancel": [() => call(f.mgrToken, "PUT", `${base}/ai-kill-switch`, { on: true }), 200],
      "kill switch off again": [() => call(f.mgrToken, "PUT", `${base}/ai-kill-switch`, { on: false }), 200],
      "autonomy granted": [() => call(t.tech, "PUT", `${base}/autonomy/device.patch`, { granted: true }), 200],
      "autonomy revoked": [() => call(t.tech, "PUT", `${base}/autonomy/device.patch`, { granted: false }), 200],
      "enrolment token": [() => call(t.tech, "POST", `${base}/enrolment-tokens`), 201],
    };
    const holder = await side();
    const probe = await side();
    for (const [name, [send, status]] of Object.entries(routes)) {
      await holder.query(`select pg_advisory_lock(${AUDIT})`, [f.c]);
      const pending = send();
      await waitForAdvisory();
      // It waits for the audit lock. A row it held now would be the other
      // half of a deadlock with a transaction that holds the audit lock and
      // wants that row.
      await probe.query("begin");
      for (const row of [
        ["clinics where id = $1", f.c],
        ["devices where clinic_id = $1", f.c],
        ["users where clinic_id = $1", f.c],
        ["action_requests where clinic_id = $1", f.c],
        ["commands where clinic_id = $1", f.c],
        ["clinic_autonomy where clinic_id = $1", f.c],
        ["enrolment_tokens where clinic_id = $1", f.c],
        ["alerts where clinic_id = $1", f.c],
        ["operator_tasks where clinic_id = $1", f.c],
      ] as const) {
        await expect(probe.query(`select 1 from ${row[0]} for update nowait`, [row[1]]), `${name}: ${row[0]}`).resolves.toBeDefined();
      }
      await probe.query("rollback");
      await holder.query(`select pg_advisory_unlock(${AUDIT})`, [f.c]);
      expect((await pending).statusCode, name).toBe(status);
    }
    expect((await q<{ v: string | null }>("select audit_log_verify($1) as v", [f.c]))[0]!.v).toBeNull();
    // The kill switch still did its work in between.
    expect(await q("select 1 from commands where action_request_id = $1 and status = 'cancelled'", [queued.id])).toHaveLength(1);
  });

  it("a decision and an approval hold the decision lock while they wait for the audit lock", async () => {
    const f = await newClinic("Decision first");
    const wipe = await pendingWipe(f);
    const holder = await side();
    const aiBody = await operatorIsolateBody(pool, f.c, f.dev);
    for (const send of [() => call(t.ai, "POST", `/v1/clinics/${f.c}/actions`, aiBody), () => approve(f, wipe)]) {
      await holder.query(`select pg_advisory_lock(${AUDIT})`, [f.c]);
      const pending = send();
      await waitForAdvisory();
      const got = await holder.query<{ got: boolean }>(`select pg_try_advisory_lock(${DECISION}) as got`, [f.c]);
      expect(got.rows[0]!.got, "the decision lock is held by the waiting request").toBe(false);
      await holder.query("select pg_advisory_unlock_all()");
      expect((await pending).statusCode).toBeLessThan(300);
    }
  });

  it("turning the kill switch on commits the switch before it waits for the audit lock", async () => {
    const f = await newClinic("Switch first");
    const holder = await side();
    await holder.query(`select pg_advisory_lock(${AUDIT})`, [f.c]);
    const pending = call(t.tech, "PUT", `/v1/clinics/${f.c}/ai-kill-switch`, { on: true });
    await waitForAdvisory();
    expect((await q<{ on: boolean }>("select ai_kill_switch as on from clinics where id = $1", [f.c]))[0]!.on).toBe(true);
    await holder.query("select pg_advisory_unlock_all()");
    expect((await pending).json()).toEqual({ on: true, cancelledCommands: 0 });
  });
});

describe("approve and decline of one request", () => {
  const decline = (f: Fixture, id: string) =>
    call(f.mgrToken, "POST", `/v1/clinics/${f.c}/actions/${id}/decline`, { action: "device.wipe", targetId: f.dev, params: {} });

  it("a decline takes the decision lock, then the audit lock, and no row before them", async () => {
    const f = await newClinic("Decline order");
    const wipe = await pendingWipe(f);
    const holder = await side();
    const probe = await side();
    await holder.query(`select pg_advisory_lock(${AUDIT})`, [f.c]);
    const pending = decline(f, wipe);
    await waitForAdvisory();
    const got = await holder.query<{ got: boolean }>(`select pg_try_advisory_lock(${DECISION}) as got`, [f.c]);
    expect(got.rows[0]!.got, "the decision lock is held by the waiting decline").toBe(false);
    await probe.query("begin");
    for (const table of ["clinics where id = $1", "users where clinic_id = $1", "action_requests where clinic_id = $1", "devices where clinic_id = $1"]) {
      await expect(probe.query(`select 1 from ${table} for update nowait`, [f.c]), table).resolves.toBeDefined();
    }
    await probe.query("rollback");
    await holder.query("select pg_advisory_unlock_all()");
    expect((await pending).statusCode).toBe(200);
    expect((await q<{ v: string | null }>("select audit_log_verify($1) as v", [f.c]))[0]!.v).toBeNull();
  });

  it("racing each other, exactly one wins: a command is queued or the request is declined, never both", { timeout: 60_000 }, async () => {
    const f = await newClinic("Race");
    const holder = await side();
    const state = async (wipe: string) => {
      const status = (await q<{ status: string }>("select status from action_requests where id = $1", [wipe]))[0]!.status;
      const commands = (await q("select 1 from commands where action_request_id = $1", [wipe])).length;
      const approvals = (await q("select 1 from action_approvals where action_request_id = $1", [wipe])).length;
      const declines = (await q("select 1 from action_declines where action_request_id = $1", [wipe])).length;
      return [status, commands, approvals, declines];
    };
    // Both wait on the clinic's decision lock, the first to arrive in front,
    // and are let go together. Postgres grants a lock in the order of
    // waiting, so the first wins and the second finds nothing left to decide.
    for (const first of ["approve", "decline"] as const) {
      const wipe = await pendingWipe(f);
      await holder.query(`select pg_advisory_lock(${DECISION})`, [f.c]);
      const a = first === "approve" ? approve(f, wipe) : decline(f, wipe);
      await waitForAdvisory(1);
      const b = first === "approve" ? decline(f, wipe) : approve(f, wipe);
      await waitForAdvisory(2);
      await holder.query("select pg_advisory_unlock_all()");
      const [won, lost] = await Promise.all([a, b]);
      expect([won.statusCode, lost.statusCode], first).toEqual([200, 409]);
      expect(lost.json().error).toBe("action is not waiting for approval");
      expect(await state(wipe), first).toEqual(first === "approve" ? ["dispatched", 1, 1, 0] : ["declined", 0, 0, 1]);
    }
    // And sent at the same moment, in either order: whoever wins, only one does.
    for (let round = 0; round < 8; round++) {
      const wipe = await pendingWipe(f);
      await holder.query(`select pg_advisory_lock(${DECISION})`, [f.c]);
      const sends = round % 2 === 0 ? [approve(f, wipe), decline(f, wipe)] : [decline(f, wipe), approve(f, wipe)];
      await waitForAdvisory(2);
      await holder.query("select pg_advisory_unlock_all()");
      const [a, b] = await Promise.all(sends);
      expect([a!.statusCode, b!.statusCode].sort(), `round ${round}`).toEqual([200, 409]);
      const now = await state(wipe);
      expect(now, `round ${round}`).toEqual(now[0] === "declined" ? ["declined", 0, 0, 1] : ["dispatched", 1, 1, 0]);
      expect([a!, b!].find((r) => r.statusCode === 200)!.json().status).toBe(now[0]);
    }
    expect((await q<{ v: string | null }>("select audit_log_verify($1) as v", [f.c]))[0]!.v).toBeNull();
  });
});

describe("the second layer: a deadlock victim is run again, and a busy answer says when to come back", () => {
  it("an action request and an approval that Postgres picks as deadlock victims are run again", { timeout: 30_000 }, async () => {
    const f = await newClinic("Victim");
    const wipe = await pendingWipe(f);
    for (const [send, status] of [
      [() => call(t.tech, "POST", `/v1/clinics/${f.c}/actions`, { action: "device.restart", targetId: f.dev }), 201],
      [() => approve(f, wipe), 200],
    ] as const) {
      const before = await deadlocks();
      // A session that breaks the order: the audit lock first, the decision lock second.
      const breaker = await side();
      await breaker.query("begin");
      await breaker.query(`select pg_advisory_xact_lock(${AUDIT})`, [f.c]);
      const pending = send();
      await waitForAdvisory(); // holds the decision lock, waits for the audit lock
      // Closes the cycle. The request began to wait first, so it is the victim.
      await breaker.query(`select pg_advisory_xact_lock(${DECISION})`, [f.c]);
      await breaker.query("commit");
      const r = await pending;
      expect(r.statusCode, r.body).toBe(status);
      for (let i = 0; i < 50 && (await deadlocks()) === before; i++) await sleep(100);
      expect(await deadlocks(), "a deadlock really happened").toBeGreaterThan(before);
    }
    expect(await q("select 1 from action_requests where clinic_id = $1 and action = 'device.restart'", [f.c])).toHaveLength(1);
    expect(await q("select 1 from action_approvals where clinic_id = $1", [f.c])).toHaveLength(1);
  });

  it("503 after a lock wait carries Retry-After, on an action route and on a ticket route", { timeout: 30_000 }, async () => {
    const f = await newClinic("Busy");
    const holder = await side();
    await holder.query(`select pg_advisory_lock(${AUDIT})`, [f.c]);
    const answers = await Promise.all([
      call(t.tech, "POST", `/v1/clinics/${f.c}/actions`, { action: "device.restart", targetId: f.dev }),
      call(t.tech, "POST", `/v1/clinics/${f.c}/tickets`, { subject: "Printer offline" }),
      call(t.tech, "PUT", `/v1/clinics/${f.c}/autonomy/device.patch`, { granted: true }),
    ]);
    await holder.query("select pg_advisory_unlock_all()");
    for (const r of answers) {
      expect([r.statusCode, r.json()]).toEqual([503, { error: "busy, try again" }]);
      expect(r.headers["retry-after"]).toBe("1");
    }
    expect(await q("select 1 from action_requests where clinic_id = $1", [f.c])).toHaveLength(0);
  });
});
