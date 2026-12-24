import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { hashToken, issueApiToken, migrate, withScope } from "../src/index.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_test_${process.pid}_${Date.now()}`;
let admin: pg.Client;
let db: pg.Client;

const ids = { provA: "", provB: "", clinicA: "", clinicA2: "", clinicB: "" };
const TENANT_TABLES = ["sites", "users", "devices", "device_facts", "action_requests", "audit_log"];

async function one<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T> {
  const r = await db.query<T>(sql, params);
  return r.rows[0] as T;
}

async function seedClinic(clinicId: string, tag: string): Promise<void> {
  const site = await one<{ id: string }>(
    "insert into sites (clinic_id, name) values ($1, $2) returning id",
    [clinicId, `site-${tag}`],
  );
  await db.query(
    "insert into users (clinic_id, email, display_name, role) values ($1, $2, $3, 'manager')",
    [clinicId, `mgr@${tag}.test`, `Manager ${tag}`],
  );
  const dev = await one<{ id: string }>(
    "insert into devices (clinic_id, site_id, hostname, platform) values ($1, $2, $3, 'windows') returning id",
    [clinicId, site.id, `pc-${tag}`],
  );
  await db.query(
    "insert into device_facts (clinic_id, device_id, key, value, source) values ($1, $2, 'disk_encrypted', 'true', 'agent')",
    [clinicId, dev.id],
  );
  await db.query(
    `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason)
     values ($1, 'device.isolate', $2, 'ai_operator', 'ai', 'execute', 'test')`,
    [clinicId, dev.id],
  );
  await db.query("insert into audit_log (clinic_id, actor, event) values ($1, 'seed', 'clinic.seeded')", [
    clinicId,
  ]);
}

beforeAll(async () => {
  admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  db = new pg.Client({ connectionString: url.toString() });
  await db.connect();
  await migrate(db);

  ids.provA = (await one<{ id: string }>("insert into providers (name) values ('A') returning id")).id;
  ids.provB = (await one<{ id: string }>("insert into providers (name) values ('B') returning id")).id;
  const clinic = (prov: string, name: string) =>
    one<{ id: string }>(
      "insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id",
      [prov, name],
    );
  ids.clinicA = (await clinic(ids.provA, "Clinic A")).id;
  ids.clinicA2 = (await clinic(ids.provA, "Clinic A2")).id;
  ids.clinicB = (await clinic(ids.provB, "Clinic B")).id;
  await seedClinic(ids.clinicA, "a");
  await seedClinic(ids.clinicA2, "a2");
  await seedClinic(ids.clinicB, "b");
});

afterAll(async () => {
  await db?.end();
  await admin?.query(`drop database if exists ${dbName}`);
  await admin?.end();
});

describe("migrations", () => {
  it("are idempotent", async () => {
    expect(await migrate(db)).toEqual([]);
  });

  it("leave no public table without row-level security", async () => {
    const r = await db.query<{ relname: string }>(
      `select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
       where n.nspname = 'public' and c.relkind = 'r'
         and c.relname <> 'schema_migrations' and not c.relrowsecurity`,
    );
    expect(r.rows.map((x) => x.relname)).toEqual([]);
  });
});

describe("tenant isolation", () => {
  it("shows nothing when no scope is set", async () => {
    await db.query("begin");
    await db.query("set local role cyreva_app");
    for (const t of [...TENANT_TABLES, "clinics", "providers"]) {
      const r = await db.query(`select count(*)::int as n from ${t}`);
      expect(r.rows[0].n, t).toBe(0);
    }
    await db.query("rollback");
  });

  it.each(TENANT_TABLES)("clinic scope sees only its own rows in %s", async (table) => {
    await withScope(db, { clinicId: ids.clinicA }, async (c) => {
      const r = await c.query<{ clinic_id: string }>(`select distinct clinic_id from ${table}`);
      expect(r.rows.map((x) => x.clinic_id)).toEqual([ids.clinicA]);
    });
  });

  it("clinic scope cannot see other clinics, even in the same provider", async () => {
    await withScope(db, { clinicId: ids.clinicA }, async (c) => {
      const r = await c.query<{ id: string }>("select id from clinics");
      expect(r.rows.map((x) => x.id)).toEqual([ids.clinicA]);
    });
  });

  it("provider scope sees all of its clinics and none of another provider's", async () => {
    await withScope(db, { providerId: ids.provA }, async (c) => {
      const r = await c.query<{ clinic_id: string }>("select distinct clinic_id from devices");
      expect(r.rows.map((x) => x.clinic_id).sort()).toEqual([ids.clinicA, ids.clinicA2].sort());
    });
  });

  it("rejects inserting a row into another clinic", async () => {
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) =>
        c.query("insert into devices (clinic_id, hostname, platform) values ($1, 'evil', 'windows')", [
          ids.clinicB,
        ]),
      ),
    ).rejects.toThrow(/row-level security/);
  });

  it("cannot update or move another clinic's rows", async () => {
    await withScope(db, { clinicId: ids.clinicA }, async (c) => {
      const r = await c.query("update sites set name = 'pwned' where clinic_id = $1", [ids.clinicB]);
      expect(r.rowCount).toBe(0);
    });
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) => c.query("update sites set clinic_id = $1", [ids.clinicB])),
    ).rejects.toThrow(/row-level security|same_clinic|foreign key/);
  });

  it("the application role cannot change a device row, such as its isolation flag", async () => {
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) => c.query("update devices set isolated = true")),
    ).rejects.toThrow(/permission denied/);
  });

  it("does not leak scope from one transaction to the next", async () => {
    await withScope(db, { clinicId: ids.clinicA }, async () => {});
    const r = await db.query("select current_setting('app.clinic_id', true) as v, current_user as u");
    expect(r.rows[0].v ?? "").toBe("");
    expect(r.rows[0].u).not.toBe("cyreva_app");
  });

  it("the application role cannot delete devices or users", async () => {
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) => c.query("delete from devices")),
    ).rejects.toThrow(/permission denied/);
  });
});

describe("audit log", () => {
  it("chains entries and verifies clean", async () => {
    await withScope(db, { clinicId: ids.clinicA }, async (c) => {
      await c.query(
        `insert into audit_log (clinic_id, actor, event, detail)
         values ($1, 'ai_operator', 'device.isolated', '{"device":"pc-a"}')`,
        [ids.clinicA],
      );
    });
    const rows = await db.query(
      "select seq, prev_hash, hash from audit_log where clinic_id = $1 order by seq",
      [ids.clinicA],
    );
    expect(rows.rows.map((r) => Number(r.seq))).toEqual([1, 2]);
    expect(Buffer.compare(rows.rows[1].prev_hash, rows.rows[0].hash)).toBe(0);
    expect((await one<{ v: string | null }>("select audit_log_verify($1) as v", [ids.clinicA])).v).toBeNull();
  });

  it("ignores a caller-supplied sequence number and hash", async () => {
    await withScope(db, { clinicId: ids.clinicA }, (c) =>
      c.query(
        `insert into audit_log (clinic_id, seq, actor, event, prev_hash, hash)
         values ($1, 999, 'x', 'forged', '\\x00', '\\x00')`,
        [ids.clinicA],
      ),
    );
    const r = await one<{ max: string }>("select max(seq) from audit_log where clinic_id = $1", [
      ids.clinicA,
    ]);
    expect(Number(r.max)).toBe(3);
    expect((await one<{ v: string | null }>("select audit_log_verify($1) as v", [ids.clinicA])).v).toBeNull();
  });

  it("cannot be updated, deleted or truncated, even by the owner", async () => {
    await expect(db.query("update audit_log set actor = 'x'")).rejects.toThrow(/append-only/);
    await expect(db.query("delete from audit_log")).rejects.toThrow(/append-only/);
    await expect(db.query("truncate audit_log")).rejects.toThrow(/append-only/);
  });

  it("detects tampering done by someone who disables the triggers", async () => {
    await db.query("alter table audit_log disable trigger audit_log_no_change");
    await db.query("update audit_log set actor = 'tampered' where clinic_id = $1 and seq = 1", [
      ids.clinicB,
    ]);
    await db.query("alter table audit_log enable trigger audit_log_no_change");
    const r = await one<{ v: string }>("select audit_log_verify($1) as v", [ids.clinicB]);
    expect(Number(r.v)).toBe(1);
  });
});

describe("clinic row permissions", () => {
  it("a clinic-scoped caller can set its own kill switch but not another clinic's", async () => {
    await withScope(db, { clinicId: ids.clinicA }, async (c) => {
      const own = await c.query("update clinics set ai_kill_switch = true where id = $1", [ids.clinicA]);
      expect(own.rowCount).toBe(1);
      const other = await c.query("update clinics set ai_kill_switch = true where id = $1", [ids.clinicB]);
      expect(other.rowCount).toBe(0);
    });
  });

  it("no caller can move a clinic to another provider", async () => {
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) =>
        c.query("update clinics set provider_id = $1 where id = $2", [ids.provB, ids.clinicA]),
      ),
    ).rejects.toThrow(/permission denied/);
  });

  it("the application role cannot read or write API tokens or the global kill switch", async () => {
    await expect(
      withScope(db, { providerId: ids.provA }, (c) => c.query("select * from api_tokens")),
    ).rejects.toThrow(/permission denied/);
    await expect(
      withScope(db, { providerId: ids.provA }, (c) =>
        c.query("update platform_settings set ai_kill_switch = false"),
      ),
    ).rejects.toThrow(/permission denied/);
  });

  it("the application role cannot call the gateway functions", async () => {
    await expect(
      withScope(db, { providerId: ids.provA }, (c) =>
        c.query("select gateway_checkin(gen_random_uuid(), 'n', '{}', '{}', '[]')"),
      ),
    ).rejects.toThrow(/permission denied/);
  });
});

describe("hardening", () => {
  it("every security definer function pins search_path with pg_temp last", async () => {
    const r = await db.query<{ proname: string; cfg: string[] | null }>(
      `select proname, proconfig as cfg from pg_proc
       where pronamespace = 'public'::regnamespace and prosecdef`,
    );
    expect(r.rows.length).toBeGreaterThan(0);
    for (const f of r.rows) {
      const sp = (f.cfg ?? []).find((c) => c.startsWith("search_path="));
      expect(sp, f.proname).toBeDefined();
      expect(sp!.replace(/\s/g, "").endsWith(",pg_temp"), `${f.proname}: ${sp}`).toBe(true);
    }
  });

  it("no function in public is executable by PUBLIC", async () => {
    const r = await db.query<{ proname: string }>(
      `select proname from pg_proc p
       where p.pronamespace = 'public'::regnamespace
         and (p.proacl is null or exists (select from aclexplode(p.proacl) a where a.grantee = 0))`,
    );
    expect(r.rows.map((x) => x.proname)).toEqual([]);
  });

  it("service roles cannot create temporary tables", async () => {
    for (const role of ["cyreva_app", "cyreva_gateway"]) {
      await db.query("begin");
      await db.query(`set local role ${role}`);
      await expect(db.query("create temp table devices (id uuid)")).rejects.toThrow(/permission denied/);
      await db.query("rollback");
    }
  });

  it("a temp table cannot steer the audit chain or the gateway, even if one exists", async () => {
    // Created by the owner here because the service roles can no longer do it.
    await db.query("begin");
    await db.query(
      `create temp table audit_log (clinic_id uuid, seq bigint, hash bytea) on commit drop`,
    );
    await db.query("insert into pg_temp.audit_log values ($1, 500, '\\xdead')", [ids.clinicA2]);
    await db.query("create temp table devices (like public.devices) on commit drop");
    await db.query(
      "insert into public.audit_log (clinic_id, actor, event) values ($1, 'x', 'shadow.test')",
      [ids.clinicA2],
    );
    const r = await db.query<{ seq: string }>(
      "select max(seq) as seq from public.audit_log where clinic_id = $1",
      [ids.clinicA2],
    );
    expect(Number(r.rows[0]!.seq)).toBeLessThan(500);
    const dev = await db.query("select * from gateway_device(gen_random_uuid())");
    expect(dev.rowCount).toBe(0);
    await db.query("rollback");
    expect((await one<{ v: string | null }>("select audit_log_verify($1) as v", [ids.clinicA2])).v).toBeNull();
  });

  it("rows cannot reference another clinic's rows", async () => {
    const devB = await one<{ id: string }>("select id from devices where clinic_id = $1", [ids.clinicB]);
    const reqB = await one<{ id: string }>("select id from action_requests where clinic_id = $1", [ids.clinicB]);
    const siteB = await one<{ id: string }>("select id from sites where clinic_id = $1", [ids.clinicB]);
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) =>
        c.query(
          "insert into action_approvals (action_request_id, clinic_id, approver_id) values ($1, $2, 'x')",
          [reqB.id, ids.clinicA],
        ),
      ),
    ).rejects.toThrow(/foreign key/);
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) =>
        c.query(
          `insert into commands (clinic_id, action_request_id, target_kind, target_id, action)
           values ($1, $2, 'device', $3, 'device.wipe')`,
          [ids.clinicA, reqB.id, devB.id],
        ),
      ),
    ).rejects.toThrow(/foreign key/);
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) =>
        c.query("insert into devices (clinic_id, site_id, hostname, platform) values ($1, $2, 'x', 'windows')", [
          ids.clinicA,
          siteB.id,
        ]),
      ),
    ).rejects.toThrow(/foreign key/);
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) =>
        c.query(
          "insert into device_facts (clinic_id, device_id, key, value, source) values ($1, $2, 'k', '1', 'agent')",
          [ids.clinicA, devB.id],
        ),
      ),
    ).rejects.toThrow(/permission denied/);
  });

  it("audit verification refuses a clinic the caller cannot see instead of reporting it intact", async () => {
    await expect(
      withScope(db, { clinicId: ids.clinicA }, (c) => c.query("select audit_log_verify($1)", [ids.clinicB])),
    ).rejects.toThrow(/not found or not accessible/);
  });

  it("audit hashes do not collide when a separator moves between fields", async () => {
    const h = await db.query<{ a: Buffer; b: Buffer }>(
      `select audit_row_hash_v2($1, 1, now(), 'a|b', 'c', '{}', '\\x') as a,
              audit_row_hash_v2($1, 1, now(), 'a', 'b|c', '{}', '\\x') as b`,
      [ids.clinicA],
    );
    expect(Buffer.compare(h.rows[0]!.a, h.rows[0]!.b)).not.toBe(0);
  });

  it("a manager token dies when its user is disabled or demoted", async () => {
    const user = await one<{ id: string }>("select id from users where clinic_id = $1", [ids.clinicB]);
    const token = await issueApiToken(db, { kind: "manager", userId: user.id, clinicId: ids.clinicB });
    const lookup = () => db.query("select * from auth_lookup_token($1)", [hashToken(token)]);
    expect((await lookup()).rowCount).toBe(1);
    await db.query("update users set status = 'disabled' where id = $1", [user.id]);
    expect((await lookup()).rowCount).toBe(0);
    await db.query("update users set status = 'active', role = 'staff' where id = $1", [user.id]);
    expect((await lookup()).rowCount).toBe(0);
    await db.query("update users set role = 'manager' where id = $1", [user.id]);
    expect((await lookup()).rowCount).toBe(1);
  });

  it("a manager token cannot be issued for a user of another clinic", async () => {
    const user = await one<{ id: string }>("select id from users where clinic_id = $1", [ids.clinicB]);
    await expect(
      issueApiToken(db, { kind: "manager", userId: user.id, clinicId: ids.clinicA }),
    ).rejects.toThrow(/foreign key/);
  });
});
