import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { hashToken, migrate, withScope } from "../src/index.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const MIGRATIONS = join(dirname(fileURLToPath(import.meta.url)), "..", "migrations");
const dbName = `cyreva_retest_${process.pid}_${Date.now()}`;
let admin: pg.Client;
let db: pg.Client;

const KEY = Buffer.alloc(32, 7);
const ids = {
  clinicA: "", clinicB: "", userA: "", userB: "", siteB: "",
  devA: "", devA2: "", devB: "", reqB: "",
  cmdStuck: "", cmdDelivered: "", cmdFine: "",
};

async function one<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T> {
  return (await db.query<T>(sql, params)).rows[0] as T;
}
const id = async (sql: string, params: unknown[] = []) => (await one<{ id: string }>(sql, params)).id;

async function command(device: string, status: string): Promise<string> {
  const req = await id(
    `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
     values ($1, 'device.isolate', $2, 'technician', 't', 'execute', 'test', 'dispatched') returning id`,
    [ids.clinicA, device],
  );
  return id(
    `insert into commands (clinic_id, action_request_id, target_kind, target_id, action, status)
     values ($1, $2, 'device', $3, 'device.isolate', $4) returning id`,
    [ids.clinicA, req, device, status],
  );
}

// The database starts at the previous release (0001 + 0002) and holds the
// rows that release could write. The remaining migrations must then apply.
beforeAll(async () => {
  admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  db = new pg.Client({ connectionString: url.toString() });
  await db.connect();

  await db.query("create table schema_migrations (name text primary key, applied_at timestamptz not null default now())");
  for (const file of ["0001_core.sql", "0002_api_and_gateway.sql"]) {
    await db.query(await readFile(join(MIGRATIONS, file), "utf8"));
    await db.query("insert into schema_migrations (name) values ($1)", [file]);
  }

  const prov = await id("insert into providers (name) values ('P') returning id");
  const clinic = (name: string) =>
    id("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [prov, name]);
  ids.clinicA = await clinic("A");
  ids.clinicB = await clinic("B");
  const user = (c: string, email: string) =>
    id("insert into users (clinic_id, email, display_name, role) values ($1, $2, 'M', 'manager') returning id", [c, email]);
  ids.userA = await user(ids.clinicA, "a@a.test");
  ids.userB = await user(ids.clinicB, "b@b.test");
  ids.siteB = await id("insert into sites (clinic_id, name) values ($1, 's') returning id", [ids.clinicB]);
  const device = (c: string, host: string, key: Buffer | null, age: string) =>
    id(
      `insert into devices (clinic_id, hostname, platform, public_key, enrolled_at)
       values ($1, $2, 'windows', $3, now() - $4::interval) returning id`,
      [c, host, key, age],
    );
  ids.devA = await device(ids.clinicA, "pc-a", KEY, "2 days");
  // The previous release accepted the same key twice.
  ids.devA2 = await device(ids.clinicA, "pc-a2", KEY, "1 day");
  ids.devB = await device(ids.clinicB, "pc-b", null, "1 day");
  ids.reqB = await id(
    `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason)
     values ($1, 'device.isolate', $2, 'technician', 't', 'execute', 'test') returning id`,
    [ids.clinicB, ids.devB],
  );

  // Upper-case target ids, as the letter-case bug stored them.
  ids.cmdStuck = await command(ids.devA.toUpperCase(), "queued");
  ids.cmdDelivered = await command(ids.devA.toUpperCase(), "delivered");
  ids.cmdFine = await command(ids.devA, "queued");

  const token = (name: string, kind: string, principal: string, scope: { provider?: string; clinic?: string }) =>
    db.query(
      `insert into api_tokens (token_hash, principal_kind, principal_id, provider_id, clinic_id)
       values ($1, $2, $3, $4, $5)`,
      [hashToken(name), kind, principal, scope.provider ?? null, scope.clinic ?? null],
    );
  await token("mgr-free-text", "manager", "mgr-1", { clinic: ids.clinicA });
  await token("mgr-other-clinic", "manager", ids.userB, { clinic: ids.clinicA });
  await token("mgr-real", "manager", ids.userA.toUpperCase(), { clinic: ids.clinicA });
  await token("tech", "technician", "tech-1", { provider: prov });
});

afterAll(async () => {
  await db?.end();
  await admin?.query(`drop database if exists ${dbName}`);
  await admin?.end();
});

describe("upgrading a database written by the previous release", () => {
  it("applies the remaining migrations", async () => {
    const applied = await migrate(db);
    expect(applied.slice(0, 2)).toEqual(["0003_hardening.sql", "0004_role_membership.sql"]);
    expect(applied).toContain("0005_retest_fixes.sql");
    expect(applied.slice(-8)).toEqual([
      "0006_command_results.sql",
      "0007_m365.sql",
      "0008_tickets.sql",
      "0009_alerts.sql",
      "0010_account_alerts.sql",
      "0011_operator.sql",
      "0012_action_declines.sql",
      "0013_portal_followups.sql",
    ]);
    // Nothing is left to apply, and nothing after 0013 exists.
    expect(await migrate(db)).toEqual([]);
  });

  it("lower-cases stored device ids", async () => {
    const cmds = await db.query("select 1 from commands where target_id <> lower(target_id)");
    const reqs = await db.query("select 1 from action_requests where target_id <> lower(target_id)");
    expect(cmds.rowCount).toBe(0);
    expect(reqs.rowCount).toBe(0);
    expect((await one<{ target_id: string }>("select target_id from commands where id = $1", [ids.cmdStuck])).target_id).toBe(ids.devA);
  });

  it("cancels and audits a command that was stuck under a mis-cased id, and leaves the others alone", async () => {
    const status = async (cmd: string) =>
      one<{ c: string; r: string }>(
        `select c.status as c, ar.status as r from commands c
         join action_requests ar on ar.id = c.action_request_id where c.id = $1`,
        [cmd],
      );
    expect(await status(ids.cmdStuck)).toEqual({ c: "cancelled", r: "cancelled" });
    expect(await status(ids.cmdDelivered)).toEqual({ c: "delivered", r: "dispatched" });
    expect(await status(ids.cmdFine)).toEqual({ c: "queued", r: "dispatched" });
    const audit = await db.query(
      "select detail from audit_log where clinic_id = $1 and event = 'command.cancelled_by_migration'",
      [ids.clinicA],
    );
    expect(audit.rows.map((r) => r.detail.command_id)).toEqual([ids.cmdStuck]);
  });

  it("revokes manager tokens that name no user of their clinic and keeps the valid one", async () => {
    const tok = (name: string) =>
      one<{ user_id: string | null; revoked: boolean }>(
        "select user_id, revoked_at is not null as revoked from api_tokens where token_hash = $1",
        [hashToken(name)],
      );
    expect(await tok("mgr-free-text")).toEqual({ user_id: null, revoked: true });
    expect(await tok("mgr-other-clinic")).toEqual({ user_id: null, revoked: true });
    expect(await tok("mgr-real")).toEqual({ user_id: ids.userA, revoked: false });
    expect(await tok("tech")).toEqual({ user_id: null, revoked: false });
    const lookup = async (name: string) =>
      (await db.query("select * from auth_lookup_token($1)", [hashToken(name)])).rows;
    expect(await lookup("mgr-free-text")).toEqual([]);
    expect(await lookup("mgr-other-clinic")).toEqual([]);
    expect((await lookup("mgr-real"))[0]).toMatchObject({ principal_kind: "manager", principal_id: ids.userA });
  });

  it("a revoked manager token without a user cannot be brought back", async () => {
    await expect(
      db.query("update api_tokens set revoked_at = null where token_hash = $1", [hashToken("mgr-free-text")]),
    ).rejects.toThrow(/api_tokens_manager_is_user/);
  });

  it("leaves a duplicated device key with the earliest device only", async () => {
    const keys = await db.query<{ id: string; has_key: boolean }>(
      "select id, public_key is not null as has_key from devices where clinic_id = $1 order by enrolled_at",
      [ids.clinicA],
    );
    expect(keys.rows).toEqual([
      { id: ids.devA, has_key: true },
      { id: ids.devA2, has_key: false },
    ]);
    const audit = await db.query(
      "select detail from audit_log where clinic_id = $1 and event = 'device.duplicate_key_cleared'",
      [ids.clinicA],
    );
    expect(audit.rows.map((r) => r.detail.device_id)).toEqual([ids.devA2]);
  });

  it("keeps the audit chain intact across the upgrade", async () => {
    expect((await one<{ v: string | null }>("select audit_log_verify($1) as v", [ids.clinicA])).v).toBeNull();
  });
});

describe("tenant-scoped references", () => {
  const failure = async (scope: string, sql: string, params: unknown[]) => {
    try {
      await withScope(db, { clinicId: scope }, (c) => c.query(sql, params));
    } catch (err) {
      const e = err as { code?: string; constraint?: string; detail?: string };
      return { code: e.code, constraint: e.constraint };
    }
    throw new Error("statement succeeded");
  };
  const NOWHERE = "00000000-0000-4000-8000-000000000001";

  // The failing constraint must not tell "exists in another clinic" apart
  // from "does not exist".
  it.each([
    ["action_approvals", "insert into action_approvals (action_request_id, clinic_id, approver_id) values ($2, $1, 'x')", () => ids.reqB],
    ["action_declines", "insert into action_declines (action_request_id, clinic_id, declined_by) values ($2, $1, 'x')", () => ids.reqB],
    [
      "commands",
      `insert into commands (clinic_id, action_request_id, target_kind, target_id, action)
       values ($1, $2, 'clinic', 'x', 'device.isolate')`,
      () => ids.reqB,
    ],
    ["devices.site_id", "insert into devices (clinic_id, site_id, hostname, platform) values ($1, $2, 'x', 'windows')", () => ids.siteB],
    ["devices.assigned_user", "insert into devices (clinic_id, assigned_user, hostname, platform) values ($1, $2, 'x', 'windows')", () => ids.userB],
  ])("%s: another clinic's id fails exactly like an unknown id", async (_name, sql, foreign) => {
    const other = await failure(ids.clinicA, sql, [ids.clinicA, foreign()]);
    const unknown = await failure(ids.clinicA, sql, [ids.clinicA, NOWHERE]);
    expect(other.code).toBe("23503");
    expect(other.constraint).toMatch(/_same_clinic$/);
    expect(other).toEqual(unknown);
  });

  it("no single-column foreign key is left beside a tenant-scoped one", async () => {
    const r = await db.query<{ tbl: string; conname: string }>(
      `select c.conrelid::regclass::text as tbl, c.conname from pg_constraint c
       where c.contype = 'f' and c.connamespace = 'public'::regnamespace
         and cardinality(c.conkey) = 1
         and c.confrelid not in ('clinics'::regclass, 'providers'::regclass)
       order by 1, 2`,
    );
    // device_nonces has no clinic column and no grants; only gateway_checkin writes it.
    expect(r.rows).toEqual([{ tbl: "device_nonces", conname: "device_nonces_device_id_fkey" }]);
  });

  it("an enrolment token cannot point at another clinic's device", async () => {
    await expect(
      db.query(
        `insert into enrolment_tokens (token_hash, clinic_id, expires_at, created_by, device_id)
         values ('\\x11', $1, now() + interval '1 day', 'x', $2)`,
        [ids.clinicA, ids.devB],
      ),
    ).rejects.toMatchObject({ constraint: "enrolment_tokens_device_same_clinic" });
  });

  it("the application role can create a token but cannot set the columns the gateway owns", async () => {
    await withScope(db, { clinicId: ids.clinicA }, (c) =>
      c.query(
        `insert into enrolment_tokens (token_hash, clinic_id, expires_at, created_by)
         values ('\\x21', $1, now() + interval '1 day', 'x')`,
        [ids.clinicA],
      ),
    );
    for (const [col, value] of [
      ["device_id", ids.devA],
      ["device_id", ids.devB],
      ["device_id", NOWHERE],
      ["used_at", new Date()],
      ["created_at", new Date()],
    ] as const) {
      const got = await failure(
        ids.clinicA,
        `insert into enrolment_tokens (token_hash, clinic_id, expires_at, created_by, ${col})
         values ('\\x22', $1, now() + interval '1 day', 'x', $2)`,
        [ids.clinicA, value],
      );
      expect(got.code, col).toBe("42501");
    }
  });
});

describe("kill switch bookkeeping", () => {
  it("records when a switch was turned off, and only then", async () => {
    const offAt = async () =>
      (await one<{ t: Date | null }>("select ai_kill_switch_off_at as t from clinics where id = $1", [ids.clinicA])).t;
    expect(await offAt()).toBeNull();
    const set = (on: boolean) =>
      withScope(db, { clinicId: ids.clinicA }, (c) =>
        c.query("update clinics set ai_kill_switch = $1 where id = $2", [on, ids.clinicA]),
      );
    await set(true);
    expect(await offAt()).toBeNull();
    await set(false);
    const first = await offAt();
    expect(first).not.toBeNull();
    // Renaming the clinic, or switching off twice, does not move it.
    await withScope(db, { clinicId: ids.clinicA }, (c) =>
      c.query("update clinics set name = 'A2', ai_kill_switch = false where id = $1", [ids.clinicA]),
    );
    expect((await offAt())!.getTime()).toBe(first!.getTime());
  });

  it("the application role cannot write the off time", async () => {
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) =>
        c.query("update clinics set ai_kill_switch_off_at = null where id = $1", [ids.clinicA]),
      ),
    ).rejects.toThrow(/permission denied/);
  });
});
