/**
 * What one clinic can take of the API when its locks are stuck, and what a
 * 503 means. The gateway has the same tests in services/gateway.
 */
import { issueApiToken, migrate } from "@cyreva/db";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp, type AppOptions } from "../src/app.ts";
import { operatorIsolateBody, operatorOnByDefault } from "./operator-fixture.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_api_bounds_${process.pid}_${Date.now()}`;
let admin: pg.Client;
let db: pg.Pool;
let dbUrl = "";
let provider = "";
let tech = "";
let ai = "";
const sides: pg.Client[] = [];

const sleep = (ms: number) => new Promise((res) => setTimeout(res, ms));
const AUDIT = "hashtextextended($1, 0)";
const DECISION = "hashtextextended($1, 1)";

async function q<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T[]> {
  return (await db.query<T>(sql, params)).rows;
}
const one = async (sql: string, params: unknown[] = []) => (await q<{ id: string }>(sql, params))[0]!.id;
const count = async (sql: string, params: unknown[] = []) => (await q<{ n: number }>(`select count(*)::int as n from ${sql}`, params))[0]!.n;

async function side(): Promise<pg.Client> {
  const c = new pg.Client({ connectionString: dbUrl });
  await c.connect();
  sides.push(c);
  return c;
}

interface Clinic {
  c: string;
  dev: string;
  mgrToken: string;
}

async function newClinic(name: string): Promise<Clinic> {
  const c = await one("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [provider, name]);
  const mgr = await one("insert into users (clinic_id, email, display_name, role) values ($1, 'm@bounds.test', 'M', 'manager') returning id", [c]);
  const dev = await one(
    "insert into devices (clinic_id, hostname, platform, public_key) values ($1, 'pc-bounds', 'windows', sha256(gen_random_uuid()::text::bytea)) returning id",
    [c],
  );
  await db.query("insert into clinic_autonomy (clinic_id, action, granted_by) values ($1, 'device.restart', 'test'), ($1, 'device.isolate', 'test')", [c]);
  const conn = await db.connect();
  try {
    return { c, dev, mgrToken: await issueApiToken(conn, { kind: "manager", userId: mgr, clinicId: c }) };
  } finally {
    conn.release();
  }
}

/** The API with pools as server.ts sizes them, except that the control pool has only two connections. */
function service(opts: AppOptions = {}) {
  const base = { connectionString: dbUrl, connectionTimeoutMillis: 5000 };
  const pool = new pg.Pool({ ...base, max: 10, application_name: "bounds_handlers" });
  const authPool = new pg.Pool({ ...base, max: 3 });
  const controlPool = new pg.Pool({ ...base, max: 2, application_name: "bounds_control" });
  const app = buildApp(pool, { authPool, controlPool, ...opts });
  type Method = "GET" | "POST" | "PUT";
  const call = async (token: string, method: Method, url: string, body?: unknown) => {
    const started = Date.now();
    const r = await app.inject({ method, url, headers: { authorization: `Bearer ${token}` }, ...(body === undefined ? {} : { payload: body as object }) });
    return { status: r.statusCode, body: r.json() as Record<string, unknown>, retryAfter: r.headers["retry-after"], took: Date.now() - started };
  };
  const close = async () => {
    await app.close();
    await Promise.all([pool, authPool, controlPool].map((p) => p.end()));
  };
  return { call, close };
}

/** Backends of one pool that are in a transaction, by the pool's application name. */
const busy = (pool: "bounds_handlers" | "bounds_control") =>
  count("pg_stat_activity where datname = current_database() and application_name = $1 and state <> 'idle'", [pool]);

async function settle(pool: "bounds_handlers" | "bounds_control", want: number): Promise<number> {
  let n = -1;
  for (let i = 0; i < 100; i++) {
    n = await busy(pool);
    if (n === want) {
      await sleep(150);
      return busy(pool);
    }
    await sleep(20);
  }
  return n;
}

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
  db = new pg.Pool({ connectionString: dbUrl, max: 4 });
  provider = await one("insert into providers (name) values ('Cyreva') returning id");
  const c = await db.connect();
  try {
    tech = await issueApiToken(c, { kind: "technician", principalId: "tech-1", providerId: provider });
    ai = await issueApiToken(c, { kind: "ai_operator", principalId: "ai", providerId: provider });
  } finally {
    c.release();
  }
});

afterAll(async () => {
  await Promise.all(sides.map((c) => c.end().catch(() => {})));
  await db?.end();
  await admin?.query(`drop database if exists ${dbName}`);
  await admin?.end();
});

describe("one clinic's stuck audit lock", () => {
  // The reviewer's runs: clinic A's audit lock is held from outside, 30
  // requests of one kind are sent for clinic A, and clinic B is called.
  // Before: 30 enrolment-token calls made clinic B's GET /tickets a 503, and
  // 30 kill switch calls made clinic B's own kill switch a 503.
  const floods: Record<string, (s: ReturnType<typeof service>, a: Clinic) => Promise<{ status: number }>> = {
    "enrolment tokens": (s, a) => s.call(a.mgrToken, "POST", `/v1/clinics/${a.c}/enrolment-tokens`),
    "autonomy changes": (s, a) => s.call(tech, "PUT", `/v1/clinics/${a.c}/autonomy/device.patch`, { granted: true }),
    "kill switch off": (s, a) => s.call(a.mgrToken, "PUT", `/v1/clinics/${a.c}/ai-kill-switch`, { on: false }),
    "kill switch on": (s, a) => s.call(tech, "PUT", `/v1/clinics/${a.c}/ai-kill-switch`, { on: true }),
  };
  for (const [name, send] of Object.entries(floods)) {
    it(`30 x ${name} for the stuck clinic: at most four wait, and another clinic is served, its kill switch included`, { timeout: 60_000 }, async () => {
      const a = await newClinic(`Stuck ${name}`);
      const b = await newClinic(`Free ${name}`);
      const s = service({ lockTimeoutMs: 1500 });
      const holder = await side();
      try {
        await holder.query(`select pg_advisory_lock(${AUDIT})`, [a.c]);
        const flood = Array.from({ length: 30 }, () => send(s, a));
        const control = name.startsWith("kill switch");
        // The cap: four of the 30 are in flight, the others were turned away
        // at once. Of the four kill switch calls only one holds a connection.
        expect(await settle(control ? "bounds_control" : "bounds_handlers", control ? 1 : 4)).toBe(control ? 1 : 4);
        expect(await busy(control ? "bounds_handlers" : "bounds_control")).toBe(0);

        const base = `/v1/clinics/${b.c}`;
        const read = await s.call(b.mgrToken, "GET", `${base}/tickets`);
        expect([read.status, read.took < 1000]).toEqual([200, true]);
        const opened = await s.call(b.mgrToken, "POST", `${base}/tickets`, { subject: "Printer offline" });
        expect([opened.status, opened.took < 1000]).toEqual([201, true]);
        const on = await s.call(b.mgrToken, "PUT", `${base}/ai-kill-switch`, { on: true });
        expect([on.status, on.body, on.took < 1000]).toEqual([200, { on: true, cancelledCommands: 0 }, true]);
        const off = await s.call(tech, "PUT", `${base}/ai-kill-switch`, { on: false });
        expect([off.status, off.took < 1000]).toEqual([200, true]);
        const token = await s.call(b.mgrToken, "POST", `${base}/enrolment-tokens`);
        expect([token.status, token.took < 1000]).toEqual([201, true]);

        const answers = await Promise.all(flood);
        const tally = new Map<number, number>();
        for (const r of answers) tally.set(r.status, (tally.get(r.status) ?? 0) + 1);
        expect(Object.fromEntries(tally)).toEqual({ 429: 26, 503: 4 });
        // Nothing of the 30 was written or audited.
        expect(await count("enrolment_tokens where clinic_id = $1", [a.c])).toBe(0);
        expect(await count("clinic_autonomy where clinic_id = $1 and action = 'device.patch'", [a.c])).toBe(0);
        expect(await count("audit_log where clinic_id = $1", [a.c])).toBe(0);
      } finally {
        await holder.query("select pg_advisory_unlock_all()");
        await s.close();
      }
    });
  }

  it("everything at once for the stuck clinic takes at most eight of the ten handler connections", { timeout: 60_000 }, async () => {
    const a = await newClinic("Stuck everything");
    const b = await newClinic("Free everything");
    const s = service({ lockTimeoutMs: 1500 });
    const holder = await side();
    try {
      await holder.query(`select pg_advisory_lock(${AUDIT})`, [a.c]);
      const base = `/v1/clinics/${a.c}`;
      const flood = Array.from({ length: 30 }, () => [
        s.call(tech, "POST", `${base}/actions`, { action: "device.restart", targetId: a.dev }),
        s.call(tech, "POST", `${base}/tickets`, { subject: "Printer offline" }),
        s.call(a.mgrToken, "POST", `${base}/enrolment-tokens`),
        s.call(tech, "PUT", `${base}/autonomy/device.patch`, { granted: true }),
      ]).flat();
      // Four decisions, four ticket writes and four administrative calls are
      // in flight; eight of them hold a connection, four wait in memory.
      expect(await settle("bounds_handlers", 8)).toBe(8);
      for (let i = 0; i < 5; i++) {
        const read = await s.call(b.mgrToken, "GET", `/v1/clinics/${b.c}/devices`);
        expect([read.status, read.took < 1000]).toEqual([200, true]);
        const act = await s.call(tech, "POST", `/v1/clinics/${b.c}/actions`, { action: "device.restart", targetId: b.dev });
        expect([act.status, act.took < 1000]).toEqual([201, true]);
      }
      expect(await busy("bounds_handlers")).toBeLessThanOrEqual(8);
      const answers = await Promise.all(flood);
      expect(answers.filter((r) => r.status === 429)).toHaveLength(120 - 12);
      expect(answers.filter((r) => r.status === 503 && r.retryAfter === "1")).toHaveLength(12);
      expect(await count("audit_log where clinic_id = $1", [a.c])).toBe(0);
      expect(await count("tickets where clinic_id = $1", [a.c])).toBe(0);
      // Once the lock is free, the clinic is served again.
      await holder.query("select pg_advisory_unlock_all()");
      expect((await s.call(a.mgrToken, "POST", `${base}/enrolment-tokens`)).status).toBe(201);
    } finally {
      await holder.query("select pg_advisory_unlock_all()");
      await s.close();
    }
  });

  it("requests beyond a clinic's share of connections wait in memory and are served in turn", { timeout: 30_000 }, async () => {
    const a = await newClinic("Turns");
    const s = service({ maxConnectionsPerClinic: 2, maxInFlightPerClinic: 100 });
    const holder = await side();
    try {
      await holder.query(`select pg_advisory_lock(${AUDIT})`, [a.c]);
      const sent = Array.from({ length: 12 }, () => s.call(a.mgrToken, "POST", `/v1/clinics/${a.c}/enrolment-tokens`));
      expect(await settle("bounds_handlers", 2)).toBe(2);
      await holder.query("select pg_advisory_unlock_all()");
      expect((await Promise.all(sent)).map((r) => r.status)).toEqual(Array.from({ length: 12 }, () => 201));
      expect(await count("enrolment_tokens where clinic_id = $1", [a.c])).toBe(12);
    } finally {
      await holder.query("select pg_advisory_unlock_all()");
      await s.close();
    }
  });
});

describe("turning the kill switch on while the clinic's audit lock is stuck", () => {
  it("answers 503 that says the switch is on and the cancel step is pending; sending it again finishes it", { timeout: 60_000 }, async () => {
    const a = await newClinic("Pending cancel");
    const s = service({ lockTimeoutMs: 300 });
    const holder = await side();
    try {
      const queued = await s.call(ai, "POST", `/v1/clinics/${a.c}/actions`, await operatorIsolateBody(db, a.c, a.dev));
      expect(queued.body.status).toBe("dispatched");
      const entries = await count("audit_log where clinic_id = $1", [a.c]);
      await holder.query(`select pg_advisory_lock(${AUDIT})`, [a.c]);

      const on = await s.call(a.mgrToken, "PUT", `/v1/clinics/${a.c}/ai-kill-switch`, { on: true });
      expect([on.status, on.retryAfter, on.body]).toEqual([503, "1", { error: "busy, try again", on: true, cancelPending: true }]);
      // What the answer says is what happened: the switch is on, the AI's
      // command is not cancelled yet, and no audit entry was written.
      expect((await q<{ on: boolean }>("select ai_kill_switch as on from clinics where id = $1", [a.c]))[0]!.on).toBe(true);
      expect((await q<{ status: string }>("select status from commands where action_request_id = $1", [queued.body.id]))[0]!.status).toBe("queued");
      expect(await count("audit_log where clinic_id = $1", [a.c])).toBe(entries);
      // "Off" is one transaction: its 503 has changed nothing and says nothing more.
      const off = await s.call(a.mgrToken, "PUT", `/v1/clinics/${a.c}/ai-kill-switch`, { on: false });
      expect([off.status, off.retryAfter, off.body]).toEqual([503, "1", { error: "busy, try again" }]);
      expect((await q<{ on: boolean }>("select ai_kill_switch as on from clinics where id = $1", [a.c]))[0]!.on).toBe(true);

      await holder.query("select pg_advisory_unlock_all()");
      const again = await s.call(a.mgrToken, "PUT", `/v1/clinics/${a.c}/ai-kill-switch`, { on: true });
      expect([again.status, again.body]).toEqual([200, { on: true, cancelledCommands: 1 }]);
      expect((await q<{ status: string }>("select status from commands where action_request_id = $1", [queued.body.id]))[0]!.status).toBe("cancelled");
      expect(await count("audit_log where clinic_id = $1 and event = 'clinic.ai_kill_switch'", [a.c])).toBe(1);
      expect((await q<{ v: string | null }>("select audit_log_verify($1) as v", [a.c]))[0]!.v).toBeNull();
    } finally {
      await holder.query("select pg_advisory_unlock_all()");
      await s.close();
    }
  });

  it("a call beyond the cap is told the same with 429, after it has set the switch", { timeout: 60_000 }, async () => {
    const a = await newClinic("Pending cancel, capped");
    const s = service({ lockTimeoutMs: 400, maxInFlightPerClinic: 1 });
    const holder = await side();
    try {
      await holder.query(`select pg_advisory_lock(${AUDIT})`, [a.c]);
      const first = s.call(tech, "PUT", `/v1/clinics/${a.c}/ai-kill-switch`, { on: true });
      expect(await settle("bounds_control", 1)).toBe(1);
      await db.query("update clinics set ai_kill_switch = false where id = $1", [a.c]);
      const second = await s.call(a.mgrToken, "PUT", `/v1/clinics/${a.c}/ai-kill-switch`, { on: true });
      expect([second.status, second.retryAfter, second.body]).toEqual([
        429,
        "1",
        { error: "too many requests in progress for this clinic", on: true, cancelPending: true },
      ]);
      expect((await q<{ on: boolean }>("select ai_kill_switch as on from clinics where id = $1", [a.c]))[0]!.on).toBe(true);
      await holder.query("select pg_advisory_unlock_all()");
      expect((await first).status).toBe(200);
    } finally {
      await holder.query("select pg_advisory_unlock_all()");
      await s.close();
    }
  });
});

describe("a transaction's time", () => {
  // The reviewer's run: outside sessions hold one lock after another, each
  // for less than the lock timeout. Before, POST /actions waited for each in
  // turn, ran longer than the stated bound and answered 201.
  it("a transaction that has outlived its time is rolled back and answered 503", { timeout: 30_000 }, async () => {
    const a = await newClinic("Slow");
    const s = service({ transactionMs: 1200 });
    const first = await side();
    const second = await side();
    try {
      await first.query(`select pg_advisory_lock(${DECISION})`, [a.c]);
      await second.query(`select pg_advisory_lock(${AUDIT})`, [a.c]);
      const pending = s.call(tech, "POST", `/v1/clinics/${a.c}/actions`, { action: "device.restart", targetId: a.dev });
      await sleep(800);
      await first.query("select pg_advisory_unlock_all()");
      await sleep(800);
      await second.query("select pg_advisory_unlock_all()");
      const r = await pending;
      expect([r.status, r.retryAfter, r.body]).toEqual([503, "1", { error: "busy, try again" }]);
      expect(r.took).toBeLessThan(2500);
      expect(await count("action_requests where clinic_id = $1", [a.c])).toBe(0);
      expect(await count("audit_log where clinic_id = $1", [a.c])).toBe(0);
      expect(await count("commands where clinic_id = $1", [a.c])).toBe(0);
      // The same request inside its time is served.
      const ok = await s.call(tech, "POST", `/v1/clinics/${a.c}/actions`, { action: "device.restart", targetId: a.dev });
      expect(ok.status).toBe(201);
    } finally {
      await first.query("select pg_advisory_unlock_all()");
      await second.query("select pg_advisory_unlock_all()");
      await s.close();
    }
  });

  it("a transaction whose time runs out in its last statement is not committed", { timeout: 30_000 }, async () => {
    const a = await newClinic("Slow commit");
    const s = service({ transactionMs: 600 });
    const holder = await side();
    try {
      // The enrolment token insert waits for this row lock: the clinic row,
      // FOR UPDATE, blocks the foreign key's key-share lock.
      await holder.query("begin");
      await holder.query("select 1 from clinics where id = $1 for update", [a.c]);
      const pending = s.call(a.mgrToken, "POST", `/v1/clinics/${a.c}/enrolment-tokens`);
      await sleep(1000);
      await holder.query("rollback");
      const r = await pending;
      expect([r.status, r.body]).toEqual([503, { error: "busy, try again" }]);
      expect(await count("enrolment_tokens where clinic_id = $1", [a.c])).toBe(0);
      expect(await count("audit_log where clinic_id = $1", [a.c])).toBe(0);
    } finally {
      await holder.query("rollback").catch(() => {});
      await s.close();
    }
  });
});
