import { randomBytes } from "node:crypto";
/**
 * Tests that need real pools or the real server process: lost connections,
 * pool isolation between clinics, and the start-up check on the login role.
 */
import { type ChildProcess, spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { issueApiToken, migrate } from "@cyreva/db";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.ts";
import { operatorOnByDefault } from "./operator-fixture.ts";
import { privilegedDbProblems } from "../src/dbrole.ts";

// Password for the throwaway login roles, for servers that require one.
const LOGIN_PASSWORD = `t${randomBytes(16).toString("hex")}`;

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const SERVER = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "server.ts");
const suffix = `${process.pid}_${Date.now()}`;
const dbName = `cyreva_api_resilience_${suffix}`;
const loginRole = `cyreva_api_login_${suffix}`;
const bypassRole = `cyreva_api_bypass_${suffix}`;
const ownerRole = `cyreva_api_owner_${suffix}`;

let admin: pg.Client;
let db: pg.Pool; // superuser, for fixtures and for looking at the result
let dbUrl = "";
let tech = "";
const clinic = { a: "", b: "", c: "" };
const device = { a: "", b: "", c: "" };
const children: ChildProcess[] = [];
const sides: pg.Client[] = [];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const DECISION_LOCK = "select pg_advisory_xact_lock(hashtextextended($1, 1))";

function urlAs(user: string): string {
  const u = new URL(dbUrl);
  u.username = user;
  u.password = LOGIN_PASSWORD;
  return u.toString();
}

async function side(): Promise<pg.Client> {
  const c = new pg.Client({ connectionString: dbUrl });
  await c.connect();
  sides.push(c);
  return c;
}

/** PIDs of this database's backends that are waiting for a lock. */
async function blockedPids(): Promise<number[]> {
  const r = await admin.query<{ pid: number }>(
    "select pid from pg_stat_activity where datname = $1 and wait_event_type = 'Lock'",
    [dbName],
  );
  return r.rows.map((x) => x.pid);
}

async function waitBlocked(n: number): Promise<number[]> {
  for (let i = 0; i < 300; i++) {
    const pids = await blockedPids();
    if (pids.length >= n) return pids;
    await sleep(10);
  }
  throw new Error(`expected ${n} blocked backends`);
}

interface Server {
  child: ChildProcess;
  base: string;
  output: () => string;
}

/** Starts the real server.ts on a free port. Resolves once it listens or exits. */
function startServer(databaseUrl: string, env: Record<string, string> = {}): Promise<Server & { exited: number | null }> {
  const { CYREVA_ALLOW_PRIVILEGED_DB: _drop, ...inherited } = process.env;
  const child = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", SERVER], {
    env: { ...inherited, DATABASE_URL: databaseUrl, PORT: "0", HOST: "127.0.0.1", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let out = "";
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`server did not start:\n${out}`)), 15_000);
    const done = (base: string, exited: number | null) => {
      clearTimeout(timer);
      resolve({ child, base, output: () => out, exited });
    };
    const onData = (chunk: Buffer) => {
      out += chunk.toString();
      const m = /Server listening at (http:\/\/127\.0\.0\.1:\d+)/.exec(out);
      if (m) done(m[1]!, null);
    };
    child.stdout!.on("data", onData);
    child.stderr!.on("data", onData);
    child.on("exit", (code) => done("", code ?? -1));
  });
}

function http(base: string, method: string, path: string, body?: unknown): Promise<Response> {
  return fetch(base + path, {
    method,
    headers: { authorization: `Bearer ${tech}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

beforeAll(async () => {
  admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  dbUrl = url.toString();
  const setup = new pg.Client({ connectionString: dbUrl });
  await setup.connect();
  await migrate(setup);
  await operatorOnByDefault(setup);
  const prov = (await setup.query<{ id: string }>("insert into providers (name) values ('Cyreva') returning id"))
    .rows[0]!.id;
  for (const k of ["a", "b", "c"] as const) {
    clinic[k] = (
      await setup.query<{ id: string }>(
        "insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id",
        [prov, k],
      )
    ).rows[0]!.id;
    device[k] = (
      await setup.query<{ id: string }>(
        "insert into devices (clinic_id, hostname, platform) values ($1, $2, 'windows') returning id",
        [clinic[k], `pc-${k}`],
      )
    ).rows[0]!.id;
  }
  tech = await issueApiToken(setup, { kind: "technician", principalId: "tech-1", providerId: prov });
  await setup.end();
  db = new pg.Pool({ connectionString: dbUrl, max: 2 });
  db.on("error", () => {}); // a test below terminates idle backends
});

afterAll(async () => {
  for (const c of children) if (c.exitCode === null) c.kill("SIGKILL");
  await Promise.all(sides.map((c) => c.end().catch(() => {})));
  await db?.end();
  await admin?.query(`drop database if exists ${dbName} with (force)`);
  for (const r of [loginRole, bypassRole, ownerRole]) await admin?.query(`drop role if exists ${r}`);
  await admin?.end();
});

describe("a database connection lost mid-request", () => {
  it("does not crash the real server process", { timeout: 30_000 }, async () => {
    const srv = await startServer(dbUrl, { CYREVA_ALLOW_PRIVILEGED_DB: "1" });
    expect(srv.exited, srv.output()).toBeNull();

    const holder = await side();
    await holder.query("begin");
    await holder.query(DECISION_LOCK, [clinic.a]);
    const inFlight = http(srv.base, "POST", `/v1/clinics/${clinic.a}/actions`, {
      action: "device.restart",
      targetId: device.a,
    });
    const [pid] = await waitBlocked(1);
    await admin.query("select pg_terminate_backend($1)", [pid]);

    // The caller gets an answer, not a dropped connection.
    const res = await inFlight;
    expect(res.status).toBe(503);
    await holder.query("rollback");

    await sleep(200); // an unhandled 'error' event would have ended the process by now
    expect(srv.child.exitCode, srv.output()).toBeNull();
    expect((await fetch(`${srv.base}/healthz`)).status).toBe(204);
    expect((await http(srv.base, "GET", `/v1/clinics/${clinic.a}/devices`)).status).toBe(200);
    const again = await http(srv.base, "POST", `/v1/clinics/${clinic.a}/actions`, {
      action: "device.restart",
      targetId: device.a,
    });
    expect(again.status).toBe(201);

    // Idle connections of every pool dropped at once, as a database restart does.
    await admin.query(
      "select pg_terminate_backend(pid) from pg_stat_activity where datname = $1 and application_name = '' and state = 'idle' and pid <> all($2::int[])",
      [dbName, await ownPids()],
    );
    await sleep(200);
    expect(srv.child.exitCode, srv.output()).toBeNull();
    expect((await http(srv.base, "GET", `/v1/clinics/${clinic.a}/devices`)).status).toBe(200);
  });

  it("does not crash an app built with plain pools", async () => {
    // No listeners attached by the caller: buildApp has to be safe on its own.
    const pool = new pg.Pool({ connectionString: dbUrl, max: 3 });
    const app = buildApp(pool);
    try {
      const holder = await side();
      await holder.query("begin");
      await holder.query(DECISION_LOCK, [clinic.b]);
      const inFlight = app.inject({
        method: "POST",
        url: `/v1/clinics/${clinic.b}/actions`,
        headers: { authorization: `Bearer ${tech}` },
        payload: { action: "device.restart", targetId: device.b },
      });
      const [pid] = await waitBlocked(1);
      await admin.query("select pg_terminate_backend($1)", [pid]);
      expect((await inFlight).statusCode).toBe(503);
      await holder.query("rollback");

      const ok = await app.inject({
        method: "GET",
        url: `/v1/clinics/${clinic.b}/devices`,
        headers: { authorization: `Bearer ${tech}` },
      });
      expect(ok.statusCode).toBe(200);
      expect(pool.totalCount).toBeLessThanOrEqual(1); // the dead client was discarded
    } finally {
      await app.close();
      await pool.end();
    }
  });
});

/** Backends this test file itself holds open, so they are not terminated. */
async function ownPids(): Promise<number[]> {
  const mine = [(await admin.query<{ pid: number }>("select pg_backend_pid() as pid")).rows[0]!.pid];
  for (const c of sides) {
    try {
      mine.push((await c.query<{ pid: number }>("select pg_backend_pid() as pid")).rows[0]!.pid);
    } catch {
      // already closed
    }
  }
  return mine;
}

describe("pool isolation", () => {
  function pools() {
    const opts = { connectionString: dbUrl, connectionTimeoutMillis: 1000 };
    const pool = new pg.Pool({ ...opts, max: 6 });
    const authPool = new pg.Pool({ ...opts, max: 2 });
    const controlPool = new pg.Pool({ ...opts, max: 1 });
    return { pool, authPool, controlPool, all: [pool, authPool, controlPool] };
  }
  const inject = (app: ReturnType<typeof buildApp>, method: "GET" | "POST" | "PUT", url: string, payload?: object) =>
    app.inject({ method, url, headers: { authorization: `Bearer ${tech}` }, ...(payload ? { payload } : {}) });
  const switchIsOn = async (id: string) =>
    (await db.query<{ on: boolean }>("select ai_kill_switch as on from clinics where id = $1", [id])).rows[0]!.on;

  it(
    "one clinic's stuck lock and retrying callers do not block another clinic or its own kill switch",
    { timeout: 30_000 },
    async () => {
      const p = pools();
      const app = buildApp(p.pool, { authPool: p.authPool, controlPool: p.controlPool });
      const holder = await side();
      let stop = false;
      const seen = new Set<number>();
      try {
        await holder.query("begin");
        await holder.query(DECISION_LOCK, [clinic.a]);
        // Callers that re-post as soon as they are turned away.
        const workers = Array.from({ length: 30 }, async () => {
          while (!stop) {
            const r = await inject(app, "POST", `/v1/clinics/${clinic.a}/actions`, {
              action: "device.restart",
              targetId: device.a,
            });
            seen.add(r.statusCode);
            if (r.statusCode !== 201) await sleep(10);
          }
        });
        await waitBlocked(4);
        await sleep(300);

        for (let i = 0; i < 5; i++) {
          const started = Date.now();
          const other = await inject(app, "GET", `/v1/clinics/${clinic.b}/devices`);
          expect(other.statusCode).toBe(200);
          expect(Date.now() - started).toBeLessThan(900);
        }
        const on = await inject(app, "PUT", `/v1/clinics/${clinic.a}/ai-kill-switch`, { on: true });
        expect(on.statusCode).toBe(200);
        expect(await switchIsOn(clinic.a)).toBe(true);
        // Never more than the cap waiting on the stuck clinic's lock.
        expect((await blockedPids()).length).toBeLessThanOrEqual(4);
        expect(seen.has(429)).toBe(true);

        stop = true;
        await holder.query("rollback");
        await Promise.all(workers);
      } finally {
        stop = true;
        await holder.query("rollback").catch(() => {});
        await inject(app, "PUT", `/v1/clinics/${clinic.a}/ai-kill-switch`, { on: false });
        await app.close();
        await Promise.all(p.all.map((x) => x.end()));
      }
    },
  );

  it("the kill switch works even when every handler connection is taken", { timeout: 30_000 }, async () => {
    const p = pools();
    const app = buildApp(p.pool, { authPool: p.authPool, controlPool: p.controlPool });
    const holder = await side();
    try {
      // Two stuck clinics, four requests each: more than the six handler connections.
      await holder.query("begin");
      await holder.query(DECISION_LOCK, [clinic.a]);
      await holder.query(DECISION_LOCK, [clinic.c]);
      const stuck = [clinic.a, clinic.c].flatMap((id) =>
        Array.from({ length: 4 }, () =>
          inject(app, "POST", `/v1/clinics/${id}/actions`, {
            action: "device.restart",
            targetId: id === clinic.a ? device.a : device.c,
          }),
        ),
      );
      await waitBlocked(6);
      expect(p.pool.waitingCount).toBeGreaterThan(0);

      const on = await inject(app, "PUT", `/v1/clinics/${clinic.a}/ai-kill-switch`, { on: true });
      expect(on.statusCode).toBe(200);
      expect(await switchIsOn(clinic.a)).toBe(true);

      await holder.query("rollback");
      await Promise.all(stuck);
    } finally {
      await holder.query("rollback").catch(() => {});
      await inject(app, "PUT", `/v1/clinics/${clinic.a}/ai-kill-switch`, { on: false });
      await app.close();
      await Promise.all(p.all.map((x) => x.end()));
    }
  });
});

describe("database login role", () => {
  beforeAll(async () => {
    await admin.query(`create role ${loginRole} login noinherit password '${LOGIN_PASSWORD}'`);
    await admin.query(`grant cyreva_app to ${loginRole} with inherit false, set true`);
    await admin.query(`create role ${bypassRole} login noinherit bypassrls password '${LOGIN_PASSWORD}'`);
    await admin.query(`create role ${ownerRole} login noinherit password '${LOGIN_PASSWORD}'`);
  });

  async function problemsAs(user: string): Promise<string[]> {
    const c = new pg.Client({ connectionString: urlAs(user) });
    await c.connect();
    try {
      return await privilegedDbProblems(c);
    } finally {
      await c.end();
    }
  }

  it("names what is wrong with a superuser, a BYPASSRLS role and a table owner", async () => {
    expect((await privilegedDbProblems(db)).join()).toMatch(/is a superuser/);
    expect((await problemsAs(bypassRole)).join()).toMatch(/has BYPASSRLS/);
    expect(await problemsAs(ownerRole)).toEqual([]);
    await db.query(`alter table clinics owner to ${ownerRole}`);
    try {
      expect((await problemsAs(ownerRole)).join()).toMatch(/owns the clinics table/);
    } finally {
      await db.query("alter table clinics owner to current_user");
    }
    expect(await problemsAs(loginRole)).toEqual([]);
  });

  it("server.ts refuses to start as a superuser", { timeout: 30_000 }, async () => {
    const srv = await startServer(dbUrl);
    expect(srv.exited).toBe(1);
    expect(srv.output()).toMatch(/refusing to start/);
    expect(srv.output()).toMatch(/is a superuser/);
  });

  it("server.ts refuses to start as a BYPASSRLS role", { timeout: 30_000 }, async () => {
    const srv = await startServer(urlAs(bypassRole));
    expect(srv.exited).toBe(1);
    expect(srv.output()).toMatch(/has BYPASSRLS/);
  });

  it("server.ts starts as a superuser only with CYREVA_ALLOW_PRIVILEGED_DB=1, and warns", { timeout: 30_000 }, async () => {
    const srv = await startServer(dbUrl, { CYREVA_ALLOW_PRIVILEGED_DB: "1" });
    expect(srv.exited, srv.output()).toBeNull();
    expect(srv.output()).toMatch(/WARNING: running with a privileged database login/);
    expect((await fetch(`${srv.base}/healthz`)).status).toBe(204);
    srv.child.kill("SIGTERM");
  });

  it("server.ts works as a NOINHERIT login role that may only SET ROLE cyreva_app", { timeout: 30_000 }, async () => {
    const srv = await startServer(urlAs(loginRole));
    expect(srv.exited, srv.output()).toBeNull();
    expect(srv.output()).not.toMatch(/WARNING/);

    expect((await fetch(`${srv.base}/v1/clinics/${clinic.b}/devices`)).status).toBe(401);
    const list = await http(srv.base, "GET", `/v1/clinics/${clinic.b}/devices`);
    expect(list.status).toBe(200);
    expect(((await list.json()) as { devices: unknown[] }).devices.length).toBe(1);
    const act = await http(srv.base, "POST", `/v1/clinics/${clinic.b}/actions`, {
      action: "device.restart",
      targetId: device.b,
    });
    expect(act.status).toBe(201);
    for (const on of [true, false]) {
      const r = await http(srv.base, "PUT", `/v1/clinics/${clinic.b}/ai-kill-switch`, { on });
      expect(r.status).toBe(200);
    }
    const grant = await http(srv.base, "PUT", `/v1/clinics/${clinic.b}/autonomy/device.restart`, { granted: true });
    expect(grant.status).toBe(200);
    const tok = await http(srv.base, "POST", `/v1/clinics/${clinic.b}/enrolment-tokens`);
    expect(tok.status).toBe(201);
    srv.child.kill("SIGTERM");
  });
});
