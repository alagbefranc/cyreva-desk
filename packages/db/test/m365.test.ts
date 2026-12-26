/**
 * Migration 0007: the Microsoft 365 tables, their isolation, consent states,
 * and the connector role's functions.
 */
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { hashToken, issueApiToken, migrate, withScope } from "../src/index.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_m365_${process.pid}_${Date.now()}`;
let admin: pg.Client;
let db: pg.Client;
let dbUrl = "";

const ids = { prov: "", a: "", b: "", other: "", intA: "", intB: "", mgrA: "", staffA: "", mgrB: "" };
const tenant = { a: randomUUID(), b: randomUUID() };

async function one<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T> {
  return (await db.query<T>(sql, params)).rows[0] as T;
}
const id = async (sql: string, params: unknown[] = []) => (await one<{ id: string }>(sql, params)).id;

/** Runs one statement as a service role with no clinic scope. */
async function as<T extends pg.QueryResultRow>(role: string, sql: string, params: unknown[] = []): Promise<T[]> {
  await db.query("begin");
  try {
    await db.query(`set local role ${role}`);
    const r = await db.query<T>(sql, params);
    await db.query("commit");
    return r.rows;
  } catch (err) {
    await db.query("rollback");
    throw err;
  }
}
const connector = <T extends pg.QueryResultRow>(sql: string, params: unknown[] = []) =>
  as<T>("cyreva_connector", sql, params);

const acct = (upn: string, over: Record<string, unknown> = {}) => ({
  external_id: randomUUID(),
  user_principal_name: upn,
  display_name: upn,
  enabled: true,
  user_type: "member",
  is_admin: false,
  mfa_registered: true,
  ...over,
});
const dev = (name: string, over: Record<string, unknown> = {}) => ({
  external_id: randomUUID(),
  name,
  serial: "SN",
  os: "Windows",
  os_version: "10.0",
  compliance_state: "compliant",
  encrypted: true,
  last_contact_at: "2026-12-20T10:00:00Z",
  ...over,
});

async function sync(integration: string, tenantId: string, batch: unknown) {
  const r = await connector<{ counts: Record<string, unknown> | null }>(
    "select connector_store_sync($1, $2, $3::jsonb) as counts",
    [integration, tenantId, JSON.stringify(batch)],
  );
  return r[0]!.counts;
}

async function newClinic(name: string, provider = ids.prov): Promise<string> {
  return id("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [
    provider,
    name,
  ]);
}
const newUser = (clinic: string, email: string, role = "staff") =>
  id("insert into users (clinic_id, email, display_name, role) values ($1, $2, $2, $3) returning id", [
    clinic,
    email,
    role,
  ]);
const newIntegration = (clinic: string, tenantId: string) =>
  id(
    `insert into integrations (clinic_id, kind, tenant_id, status, consented_at, verified_at)
     values ($1, 'microsoft365', $2, 'connected', now(), now()) returning id`,
    [clinic, tenantId],
  );

/** A fresh clinic with a connected link, one user and that user's synced account. */
async function clinicWithAccount(over: Record<string, unknown> = {}) {
  const clinic = await newClinic(`c-${randomUUID()}`);
  const tenantId = randomUUID();
  const integration = await newIntegration(clinic, tenantId);
  const user = await newUser(clinic, "sara@clinic.test");
  const account = acct("sara@clinic.test", over);
  await sync(integration, tenantId, { accounts: [account], mfa_known: true, devices: [] });
  return { clinic, tenantId, integration, user, externalId: account.external_id };
}

async function queue(clinic: string, target: string, action = "account.lock", by = "technician", kind = "account") {
  const req = await id(
    `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
     values ($1, $2, $3, $4, 't', 'execute', 'test', 'dispatched') returning id`,
    [clinic, action, target, by],
  );
  return id(
    `insert into commands (clinic_id, action_request_id, target_kind, target_id, action)
     values ($1, $2, $3, $4, $5) returning id`,
    [clinic, req, kind, target, action],
  );
}

interface Claimed {
  command_id: string;
  command_action: string;
  target_user: string;
  link_status: string | null;
  link_tenant: string | null;
  account_external_id: string | null;
  account_is_admin: boolean | null;
  lease_seconds: number;
}
const claim = (clinic: string) => connector<Claimed>("select * from connector_claim_commands($1)", [clinic]);
const WORKER = "test-worker";
/** What a claim of this command would tell the connector to act on, as things stand now. */
const target = async (cmd: string) =>
  (
    await db.query<{ tenant: string | null; account: string | null }>(
    `select i.tenant_id as tenant, a.external_id as account
     from commands c
     left join integrations i on i.clinic_id = c.clinic_id and i.kind = 'microsoft365'
     left join identity_accounts a on a.clinic_id = c.clinic_id and a.provider = 'microsoft365'
                                   and a.user_id::text = c.target_id
     where c.id = $1`,
      [cmd],
    )
  ).rows[0] ?? { tenant: null, account: null };
/** Marks a command started, by default for the tenant and account that are linked right now. */
const started = async (cmd: string, over: { tenant?: string | null; account?: string | null; worker?: string } = {}) => {
  const t = { ...(await target(cmd)), ...over };
  return (
    await connector<{ ok: boolean }>("select connector_command_started($1, $2, $3, $4) as ok", [
      cmd,
      t.tenant,
      t.account,
      over.worker ?? WORKER,
    ])
  )[0]!.ok;
};
const result = async (cmd: string, status: string, detail: string | null) =>
  (await connector<{ ok: boolean }>("select connector_command_result($1, $2, $3) as ok", [cmd, status, detail]))[0]!.ok;
const resultFrom = async (worker: string | null, cmd: string, status: string, detail: string | null) =>
  (await connector<{ ok: boolean }>("select connector_command_result($1, $2, $3, $4) as ok", [cmd, status, detail, worker]))[0]!.ok;
/** One statement as the application role, scoped to a clinic. */
const app = async <T extends pg.QueryResultRow>(clinic: string, sql: string, params: unknown[] = []) =>
  (await withScope(db, { clinicId: clinic }, (c) => c.query<T>(sql, params))).rows;
/** One value from a function called as the application role, scoped to a clinic. */
const appCall = async <T>(clinic: string, call: string, params: unknown[] = []) =>
  (await app<{ r: T }>(clinic, `select ${call} as r`, params))[0]!.r;

/**
 * The API session a state is started with (integration_consent_states.started_with):
 * the newest token of that manager or technician, or an ID no token has.
 */
const sessionOf = async (by: string) =>
  (
    await db.query<{ id: string }>(
      `select id from api_tokens where user_id::text = $1 or (principal_kind = 'technician' and principal_id = $1)
       order by created_at desc limit 1`,
      [by],
    )
  ).rows[0]?.id ?? randomUUID();
/** The consent state that recorded the clinic's waiting claim, or a hash no state has. */
const waitingConsent = async (clinic: string) =>
  (
    await db.query<{ h: Buffer | null }>(
      "select unverified_state_hash as h from integrations where clinic_id = $1 and kind = 'microsoft365'",
      [clinic],
    )
  ).rows[0]?.h ?? randomBytes(32);
const sha = (text: string) => createHash("sha256").update(text).digest();
/**
 * Somebody who can start a connection for the clinic and whose API session is
 * live: a manager of the clinic with a token. One is made if the clinic has none.
 */
async function liveStarter(clinic: string): Promise<{ id: string; session: string }> {
  const found = await db.query<{ id: string; session: string }>(
    `select u.id, t.id as session from users u join api_tokens t on t.user_id = u.id and t.clinic_id = u.clinic_id
     where u.clinic_id = $1 and u.role = 'manager' and u.status = 'active' and t.principal_kind = 'manager'
       and t.revoked_at is null and (t.expires_at is null or t.expires_at > now())
     order by t.created_at, t.id limit 1`,
    [clinic],
  );
  if (found.rows[0]) return found.rows[0];
  const user = await newUser(clinic, `starter-${randomUUID()}@starter.test`, "manager");
  await issueApiToken(db, { kind: "manager", userId: user, clinicId: clinic });
  return liveStarter(clinic);
}
/**
 * A state the callback has just consumed, written as the table's owner.
 * Returns its hash. A sign-in state is one that was begun: it has a nonce
 * hash and the hash of a browser cookie.
 */
async function usedState(clinic: string, purpose: "consent" | "verify" = "consent", tenantId: string | null = null) {
  const hash = randomBytes(32);
  const starter = await liveStarter(clinic);
  const verify = purpose === "verify";
  await db.query(
    `insert into integration_consent_states
       (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at, used_at,
        purpose, tenant_id, consent_state_hash, nonce_hash, browser_hash, begun_at)
     values ($1, $2, 'microsoft365', 'manager', $7, $8, now() + interval '5 minutes', now(),
             $3, $4, $5, $6, $9, case when $3 = 'verify' then now() end)`,
    [hash, clinic, purpose, tenantId, verify ? await waitingConsent(clinic) : null, verify ? randomBytes(32) : null,
     starter.id, starter.session, verify ? randomBytes(32) : null],
  );
  return hash;
}
/** The browser cookie hash each begun sign-in state of these tests was bound to, by the state's raw value. */
const browserOf = new Map<string, Buffer>();
/**
 * A sign-in state the way the API makes one: the row is inserted for a start
 * token (no nonce, no verifier), and "continue" on our page exchanges that
 * token for the state, with a nonce hash, a PKCE verifier and the hash of the
 * cookie set in that browser.
 */
async function signInState(
  clinic: string,
  by: string,
  tenantId: string,
  over: { kind?: string; session?: string; begin?: boolean } = {},
) {
  const start = randomBytes(24).toString("base64url");
  const raw = randomBytes(24).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const nonceHash = randomBytes(32);
  const browser = randomBytes(32);
  await app(
    clinic,
    `insert into integration_consent_states
       (state_hash, clinic_id, kind, started_by_kind, started_by_id, expires_at, purpose, tenant_id, started_with, consent_state_hash)
     values ($1, $2, 'microsoft365', $3, $4, now() + interval '10 minutes', 'verify', $5, $6, $7)`,
    [hashToken(start), clinic, over.kind ?? "manager", by, tenantId, over.session ?? (await sessionOf(by)), await waitingConsent(clinic)],
  );
  const begun =
    over.begin === false
      ? []
      : await as("cyreva_app", "select * from integration_sign_in_begin($1, $2, $3, $4, $5)", [
          hashToken(start),
          hashToken(raw),
          nonceHash,
          verifier,
          browser,
        ]);
  browserOf.set(raw, browser);
  return { start, raw, verifier, nonceHash, browser, begun };
}
/** The sign-in callback presents a state, by default from the browser that began it. */
const verifyConsume = (raw: string, browser: Buffer | null | undefined = browserOf.get(raw)) =>
  as("cyreva_app", "select * from integration_verify_consume($1, $2)", [hashToken(raw), browser ?? null]);

const command = (cmd: string) =>
  one<{
    status: string;
    result_status: string | null;
    result_detail: string | null;
    started: boolean;
    request: string;
  }>(
    `select c.status, c.result_status, c.result_detail, c.started_at is not null as started, ar.status as request
     from commands c join action_requests ar on ar.id = c.action_request_id where c.id = $1`,
    [cmd],
  );
const audit = async (cmd: string) =>
  (
    await db.query<{ actor: string; event: string; detail: Record<string, unknown> }>(
      "select actor, event, detail from audit_log where detail->>'command_id' = $1 order by seq",
      [cmd],
    )
  ).rows;
const events = async (cmd: string) => (await audit(cmd)).map((r) => r.event);
const expireLease = (cmd: string) =>
  db.query("update commands set sent_at = now() - interval '1 hour' where id = $1", [cmd]);

beforeAll(async () => {
  admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  dbUrl = url.toString();
  db = new pg.Client({ connectionString: dbUrl });
  await db.connect();
  await migrate(db);
  ids.prov = await id("insert into providers (name) values ('Cyreva') returning id");
  const prov2 = await id("insert into providers (name) values ('Other') returning id");
  ids.a = await newClinic("A");
  ids.b = await newClinic("B");
  ids.other = await newClinic("Other", prov2);
  ids.mgrA = await newUser(ids.a, "manager@a.test", "manager");
  ids.staffA = await newUser(ids.a, "sara@a.test");
  ids.mgrB = await newUser(ids.b, "manager@b.test", "manager");
  // A state counts only while its starter holds a live API token.
  await issueApiToken(db, { kind: "manager", userId: ids.mgrA, clinicId: ids.a });
  await issueApiToken(db, { kind: "manager", userId: ids.mgrB, clinicId: ids.b });
  await issueApiToken(db, { kind: "manager", userId: ids.staffA, clinicId: ids.a });
  ids.intA = await newIntegration(ids.a, tenant.a);
  ids.intB = await newIntegration(ids.b, tenant.b);
});

afterAll(async () => {
  await db?.end();
  await admin?.query(`drop database if exists ${dbName} with (force)`);
  await admin?.end();
});

describe("schema", () => {
  it("every new table has row-level security and the tenant policy", async () => {
    const r = await db.query<{ relname: string; rls: boolean; policy: string | null }>(
      `select c.relname, c.relrowsecurity as rls,
              (select pg_get_expr(p.polqual, p.polrelid) from pg_policy p
               where p.polrelid = c.oid and p.polname = 'tenant') as policy
       from pg_class c
       where c.relname in ('integrations', 'integration_consent_states', 'identity_accounts', 'managed_devices')
       order by c.relname`,
    );
    expect(r.rows.length).toBe(4);
    for (const t of r.rows) {
      expect(t.rls, t.relname).toBe(true);
      expect(t.policy, t.relname).toBe("app_can_access(clinic_id)");
    }
  });

  it("no table has a column that could hold a credential", async () => {
    const r = await db.query<{ column_name: string }>(
      `select column_name from information_schema.columns
       where table_schema = 'public'
         and table_name in ('integrations', 'integration_consent_states', 'identity_accounts', 'managed_devices')
         and column_name ~* '(secret|token|password|credential|key|certificate|assertion)'`,
    );
    expect(r.rows).toEqual([]);
  });

  it("the migrating role may switch to cyreva_connector and inherits nothing from it", async () => {
    const r = await one<{ inherit_option: boolean; set_option: boolean }>(
      `select m.inherit_option, m.set_option from pg_auth_members m
       where m.roleid = 'cyreva_connector'::regrole and m.member = current_user::regrole`,
    );
    expect(r).toEqual({ inherit_option: false, set_option: true });
  });
});

describe("clinic isolation", () => {
  beforeAll(async () => {
    await sync(ids.intA, tenant.a, { accounts: [acct("sara@a.test")], mfa_known: true, devices: [dev("PC-A")] });
    await sync(ids.intB, tenant.b, { accounts: [acct("bo@b.test")], mfa_known: true, devices: [dev("PC-B")] });
  });

  it("clinic A reads its own link, accounts and devices, and none of clinic B's", async () => {
    for (const [table, mine] of [
      ["integrations", 1],
      ["identity_accounts", 1],
      ["managed_devices", 1],
    ] as const) {
      const r = await withScope(db, { clinicId: ids.a }, (c) =>
        c.query<{ clinic_id: string }>(`select clinic_id from ${table}`),
      );
      expect(r.rows.length, table).toBe(mine);
      expect(r.rows.every((x) => x.clinic_id === ids.a), table).toBe(true);
    }
    const none = await withScope(db, { clinicId: ids.a }, (c) =>
      c.query("select 1 from identity_accounts where clinic_id = $1", [ids.b]),
    );
    expect(none.rowCount).toBe(0);
  });

  it("with no scope nothing is visible", async () => {
    for (const table of ["integrations", "identity_accounts", "managed_devices"]) {
      expect((await as("cyreva_app", `select 1 from ${table}`)).length, table).toBe(0);
    }
  });

  it("another provider's technician scope sees none of it", async () => {
    const other = await one<{ provider_id: string }>("select provider_id from clinics where id = $1", [ids.other]);
    const r = await withScope(db, { providerId: other.provider_id }, (c) => c.query("select 1 from integrations"));
    expect(r.rowCount).toBe(0);
  });

  it("clinic A cannot change or disconnect clinic B's link", async () => {
    // The application role cannot write the table at all; a link changes only through the functions.
    await expect(
      withScope(db, { clinicId: ids.a }, (c) =>
        c.query("update integrations set status = 'disconnected' where clinic_id = $1", [ids.b]),
      ),
    ).rejects.toThrow(/permission denied/);
    // Nor through any of them: not as clinic A, and not as a technician of another provider.
    const other = await one<{ provider_id: string }>("select provider_id from clinics where id = $1", [ids.other]);
    for (const call of [
      "integration_begin($1, 'microsoft365')",
      "integration_consent_received($1, 'microsoft365', gen_random_uuid(), sha256('x'))",
      "integration_sign_in_verified($1, 'microsoft365', sha256('x'), sha256('y'), null, 'x')",
      "integration_confirm($1, 'microsoft365', sha256('x'))",
      "integration_confirmation($1, 'microsoft365')",
      "integration_disconnect($1, 'microsoft365')",
      "integration_release_tenant($1, 'microsoft365', gen_random_uuid())",
    ]) {
      expect(await appCall<unknown>(ids.a, call, [ids.b]), call).toBeOneOf([null, false]);
      const asOtherProvider = await withScope(db, { providerId: other.provider_id }, (c) =>
        c.query<{ r: unknown }>(`select ${call} as r`, [ids.b]),
      );
      expect(asOtherProvider.rows[0]!.r, call).toBeOneOf([null, false]);
    }
    expect(await one("select status, unverified_tenant_id from integrations where id = $1", [ids.intB])).toEqual({
      status: "connected",
      unverified_tenant_id: null,
    });
    const fn = await withScope(db, { clinicId: ids.a }, (c) =>
      c.query<{ r: unknown }>("select integration_disconnect($1, 'microsoft365') as r", [ids.b]),
    );
    expect(fn.rows[0]!.r).toBeNull();
    expect((await one<{ status: string }>("select status from integrations where id = $1", [ids.intB])).status).toBe(
      "connected",
    );
    const live = await one<{ n: number }>(
      "select count(*)::int as n from identity_accounts where clinic_id = $1 and removed_at is null",
      [ids.b],
    );
    expect(live.n).toBe(1);
  });

  it("clinic A cannot create a link or a consent state for clinic B", async () => {
    const c3 = await newClinic("no-link");
    await expect(
      withScope(db, { clinicId: ids.a }, (c) =>
        c.query("insert into integrations (clinic_id, kind, status) values ($1, 'microsoft365', 'pending')", [c3]),
      ),
    ).rejects.toThrow(/permission denied/);
    expect(await appCall<boolean>(ids.a, "integration_begin($1, 'microsoft365')", [c3])).toBe(false);
    expect((await db.query("select 1 from integrations where clinic_id = $1", [c3])).rowCount).toBe(0);
    await expect(
      withScope(db, { clinicId: ids.a }, (c) =>
        c.query(
          `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at)
           values ($1, $2, 'microsoft365', 'manager', 'x', gen_random_uuid(), now() + interval '5 minutes')`,
          [randomBytes(32), ids.b],
        ),
      ),
    ).rejects.toThrow(/row-level security/);
  });

  it("a Microsoft tenant cannot be linked to a second clinic, also after a disconnect", async () => {
    const c3 = await newClinic("wants-tenant-a");
    // Through the functions the API uses. The consent callback's claim is recorded whatever the tenant
    // (its answer must not tell a caller whose tenant that is); the link is refused when an
    // administrator's sign-in arrives for it.
    expect(await appCall<boolean>(c3, "integration_begin($1, 'microsoft365')", [c3])).toBe(true);
    expect(await consentReceived(c3, tenant.a)).toBe("recorded");
    expect(await verified(c3, tenant.a)).toEqual({ result: "tenant_reserved" });
    expect((await link(c3)).tenant_id).toBeNull();
    // And by the table itself, whoever writes it.
    await expect(
      db.query("update integrations set tenant_id = $2, status = 'connected', consented_at = now(), verified_at = now() where clinic_id = $1", [c3, tenant.a]),
    ).rejects.toThrow(/integrations_tenant/);

    const c4 = await newClinic("had-a-tenant");
    const t4 = randomUUID();
    await newIntegration(c4, t4);
    await withScope(db, { clinicId: c4 }, (c) => c.query("select integration_disconnect($1, 'microsoft365')", [c4]));
    const c5 = await newClinic("wants-that-tenant");
    await expect(
      db.query(
        `insert into integrations (clinic_id, kind, tenant_id, status, consented_at, verified_at)
         values ($1, 'microsoft365', $2, 'connected', now(), now())`,
        [c5, t4],
      ),
    ).rejects.toThrow(/integrations_tenant/);
  });

  it("an account or managed device cannot point at another clinic's rows", async () => {
    const row = (clinic: string, integration: string, user: string | null) =>
      db.query(
        `insert into identity_accounts (clinic_id, integration_id, provider, external_id, user_principal_name,
                                        display_name, enabled, user_type, synced_at, user_id)
         values ($1, $2, 'microsoft365', $3, 'x@x.test', 'x', true, 'member', now(), $4)`,
        [clinic, integration, randomUUID(), user],
      );
    await expect(row(ids.a, ids.intB, null)).rejects.toThrow(/identity_accounts_integration_same_clinic/);
    await expect(row(ids.a, ids.intA, ids.mgrB)).rejects.toThrow(/identity_accounts_user_same_clinic/);
    const devB = await id("insert into devices (clinic_id, hostname, platform) values ($1, 'x', 'windows') returning id", [
      ids.b,
    ]);
    await expect(
      db.query(
        `insert into managed_devices (clinic_id, integration_id, provider, external_id, name, os, os_version,
                                      compliance_state, synced_at, device_id)
         values ($1, $2, 'microsoft365', $3, 'x', 'w', '1', 'compliant', now(), $4)`,
        [ids.a, ids.intA, randomUUID(), devB],
      ),
    ).rejects.toThrow(/managed_devices_device_same_clinic/);
  });

  it("a removed account carries no link, and a user has at most one account", async () => {
    const row = (user: string | null, removed: boolean) =>
      db.query(
        `insert into identity_accounts (clinic_id, integration_id, provider, external_id, user_principal_name,
                                        display_name, enabled, user_type, synced_at, user_id, removed_at)
         values ($1, $2, 'microsoft365', $3, 'x@x.test', 'x', true, 'member', now(), $4, $5)`,
        [ids.a, ids.intA, randomUUID(), user, removed ? new Date() : null],
      );
    await expect(row(ids.mgrA, true)).rejects.toThrow(/identity_accounts_removed_unlinked/);
    await db.query("begin");
    try {
      await row(ids.mgrA, false);
      await expect(row(ids.mgrA, false)).rejects.toThrow(/identity_accounts_user/);
    } finally {
      await db.query("rollback");
    }
  });

  it("a sync for clinic A's link never touches clinic B's rows", async () => {
    const before = await db.query("select * from identity_accounts where clinic_id = $1 order by id", [ids.b]);
    await sync(ids.intA, tenant.a, { accounts: [acct("bo@b.test"), acct("sara@a.test")], mfa_known: true, devices: [] });
    const after = await db.query("select * from identity_accounts where clinic_id = $1 order by id", [ids.b]);
    expect(after.rows).toEqual(before.rows);
  });
});

describe("what the application role may write", () => {
  it("it cannot write accounts, managed devices, or a consent state's used_at", async () => {
    for (const sql of [
      "update identity_accounts set is_admin = false",
      "update identity_accounts set user_id = null",
      "delete from identity_accounts",
      "update managed_devices set compliance_state = 'compliant'",
      "delete from managed_devices",
      "delete from integrations",
      "update integrations set status = 'connected'",
      "update integrations set tenant_id = gen_random_uuid()",
      "update integrations set last_sync_at = now()",
      "update integrations set verified_at = now()",
      "insert into integrations (clinic_id, kind) select id, 'microsoft365' from clinics",
      "insert into integration_tenants (kind, tenant_id, clinic_id) select 'microsoft365', gen_random_uuid(), id from clinics",
      "update integration_tenants set clinic_id = clinic_id",
      "delete from integration_tenants",
      "update integration_consent_states set used_at = null",
      "select code_verifier from integration_consent_states",
      "select state_hash from integration_consent_states",
      "update commands set started_at = now()",
    ]) {
      await expect(withScope(db, { clinicId: ids.a }, (c) => c.query(sql)), sql).rejects.toThrow(/permission denied/);
    }
  });

  it("a consent state cannot be made to last longer than 15 minutes", async () => {
    const insert = (minutes: number) =>
      withScope(db, { clinicId: ids.a }, (c) =>
        c.query(
          `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at)
           values ($1, $2, 'microsoft365', 'manager', $3, gen_random_uuid(), now() + make_interval(mins => $4))`,
          [randomBytes(32), ids.a, ids.mgrA, minutes],
        ),
      );
    await insert(15);
    await expect(insert(16)).rejects.toThrow(/integration_consent_states_short_lived/);
  });
});

describe("consent states", () => {
  async function state(clinic: string, kind: string, by: string, expires = "now() + interval '10 minutes'") {
    const raw = randomBytes(24).toString("base64url");
    await db.query(
      `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, created_at, expires_at)
       values ($1, $2, 'microsoft365', $3, $4, $5, least(now(), ${expires} - interval '1 minute'), ${expires})`,
      [hashToken(raw), clinic, kind, by, await sessionOf(by)],
    );
    return raw;
  }
  const consume = (raw: string) =>
    as<{ clinic_id: string; started_by_kind: string; started_by_id: string }>(
      "cyreva_app",
      "select * from integration_consent_consume($1)",
      [hashToken(raw)],
    );

  it("is used once and names the clinic and person it was started for", async () => {
    const raw = await state(ids.a, "manager", ids.mgrA);
    expect(await consume(raw)).toEqual([
      { clinic_id: ids.a, kind: "microsoft365", started_by_kind: "manager", started_by_id: ids.mgrA },
    ]);
    expect(await consume(raw)).toEqual([]);
  });

  it("stores only the hash", async () => {
    const raw = await state(ids.a, "manager", ids.mgrA);
    const rows = await db.query<{ state_hash: Buffer }>("select state_hash from integration_consent_states");
    for (const r of rows.rows) expect(r.state_hash.toString("latin1")).not.toContain(raw);
    expect(rows.rows.some((r) => r.state_hash.equals(hashToken(raw)))).toBe(true);
  });

  it("is refused when expired or unknown", async () => {
    const raw = await state(ids.a, "manager", ids.mgrA, "now() - interval '1 second'");
    expect(await consume(raw)).toEqual([]);
    expect(await consume("never-issued")).toEqual([]);
  });

  it("is refused, and spent, when the manager who started it is no longer an active manager", async () => {
    const gone = await newUser(ids.a, "gone@a.test", "manager");
    await issueApiToken(db, { kind: "manager", userId: gone, clinicId: ids.a });
    const raw = await state(ids.a, "manager", gone);
    await db.query("update users set status = 'disabled' where id = $1", [gone]);
    expect(await consume(raw)).toEqual([]);
    await db.query("update users set status = 'active' where id = $1", [gone]);
    expect(await consume(raw)).toEqual([]);

    // A manager of another clinic cannot stand in.
    expect(await consume(await state(ids.a, "manager", ids.mgrB))).toEqual([]);
    // A staff member is not a manager.
    expect(await consume(await state(ids.a, "manager", ids.staffA))).toEqual([]);
  });

  it("a technician's state needs a live token of the clinic's provider", async () => {
    await issueApiToken(db, { kind: "technician", principalId: "tech-ok", providerId: ids.prov });
    expect((await consume(await state(ids.a, "technician", "tech-ok"))).length).toBe(1);
    // Same technician, a clinic of another provider.
    expect(await consume(await state(ids.other, "technician", "tech-ok"))).toEqual([]);
    const raw = await state(ids.a, "technician", "tech-ok");
    await db.query("update api_tokens set revoked_at = now() where principal_id = 'tech-ok'");
    expect(await consume(raw)).toEqual([]);
  });

  it("only the application role may consume one", async () => {
    for (const role of ["cyreva_connector", "cyreva_gateway"]) {
      await expect(as(role, "select * from integration_consent_consume($1)", [randomBytes(32)])).rejects.toThrow(
        /permission denied/,
      );
    }
  });
});

describe("connector role", () => {
  it("has no table access", async () => {
    for (const sql of [
      "select 1 from integrations",
      "select 1 from identity_accounts",
      "select 1 from managed_devices",
      "select 1 from integration_consent_states",
      "select 1 from users",
      "select 1 from commands",
      "select 1 from clinics",
      "select 1 from audit_log",
      "select 1 from api_tokens",
      "update integrations set status = 'connected'",
      "update identity_accounts set is_admin = false",
      "update users set role = 'manager'",
      "insert into users (clinic_id, email, display_name, role) select id, 'x@x', 'x', 'manager' from clinics",
      "update commands set status = 'queued'",
      "update platform_settings set ai_kill_switch = false",
      "insert into audit_log (clinic_id, actor, event) values (gen_random_uuid(), 'x', 'y')",
      "create temp table t (id int)",
    ]) {
      await expect(connector(sql), sql).rejects.toThrow(/permission denied/);
    }
  });

  it("holds no privilege on any table or sequence", async () => {
    const r = await db.query(
      `select c.relname from pg_class c, aclexplode(c.relacl) a
       where c.relnamespace = 'public'::regnamespace and a.grantee = 'cyreva_connector'::regrole`,
    );
    expect(r.rows).toEqual([]);
    const cols = await db.query(
      `select a.attname from pg_attribute a, aclexplode(a.attacl) x
       where x.grantee = 'cyreva_connector'::regrole`,
    );
    expect(cols.rows).toEqual([]);
  });

  it("may call exactly its own functions, and nobody else may call them", async () => {
    const r = await db.query<{ name: string; definer: boolean; app: boolean; gw: boolean; pub: boolean }>(
      `select p.proname as name, p.prosecdef as definer,
              has_function_privilege('cyreva_app', p.oid, 'execute') as app,
              has_function_privilege('cyreva_gateway', p.oid, 'execute') as gw,
              exists (select from aclexplode(p.proacl) a where a.grantee = 0) as pub
       from pg_proc p
       where p.pronamespace = 'public'::regnamespace
         and has_function_privilege('cyreva_connector', p.oid, 'execute')
       order by 1`,
    );
    expect(r.rows.map((x) => x.name)).toEqual([
      // Account takeover detection (migration 0010); tested in account-alerts.test.ts.
      "connector_account_poll_failed",
      "connector_account_polls_due",
      "connector_account_signals",
      "connector_claim_commands",
      "connector_command_clinics",
      "connector_command_result",
      "connector_command_started",
      "connector_integrations",
      "connector_store_sync",
      "connector_sync_failed",
    ]);
    for (const f of r.rows) expect(f, f.name).toMatchObject({ definer: true, app: false, gw: false, pub: false });
  });

  it("cannot call the gateway's or the API's functions", async () => {
    for (const sql of [
      "select gateway_device(gen_random_uuid())",
      "select * from auth_lookup_token('\\x00')",
      "select integration_disconnect(gen_random_uuid(), 'microsoft365')",
      "select audit_log_verify(gen_random_uuid())",
    ]) {
      await expect(connector(sql), sql).rejects.toThrow(/permission denied/);
    }
  });

  it("lists connected and failed links, not pending or disconnected ones", async () => {
    const pending = await newClinic("pending");
    await db.query("insert into integrations (clinic_id, kind) values ($1, 'microsoft365')", [pending]);
    const failed = await newClinic("failed");
    const failedInt = await newIntegration(failed, randomUUID());
    await db.query("update integrations set status = 'error', last_error = 'x' where id = $1", [failedInt]);
    const gone = await newClinic("gone");
    const goneInt = await newIntegration(gone, randomUUID());
    await db.query("update integrations set status = 'disconnected' where id = $1", [goneInt]);
    const rows = await connector<{ integration_id: string; tenant_id: string }>("select * from connector_integrations()");
    const listed = rows.map((r) => r.integration_id);
    expect(listed).toContain(ids.intA);
    expect(listed).toContain(failedInt);
    expect(listed).not.toContain(goneInt);
    expect(rows.find((r) => r.integration_id === ids.intA)!.tenant_id).toBe(tenant.a);
    expect(rows.length).toBe(
      (await one<{ n: number }>("select count(*)::int as n from integrations where status in ('connected', 'error')")).n,
    );
  });
});

describe("storing a sync", () => {
  let clinic = "";
  let integration = "";
  const tenantId = randomUUID();
  const accounts = () =>
    db
      .query<{
        upn: string;
        removed: boolean;
        linked: string | null;
        mfa: boolean | null;
        is_admin: boolean;
        enabled: boolean;
        user_type: string;
      }>(
        `select user_principal_name as upn, removed_at is not null as removed, user_id as linked,
                mfa_registered as mfa, is_admin, enabled, user_type
         from identity_accounts where clinic_id = $1 order by user_principal_name collate "C"`,
        [clinic],
      )
      .then((r) => r.rows);
  const devices = () =>
    db
      .query<{ name: string; removed: boolean; linked: string | null }>(
        `select name, removed_at is not null as removed, device_id as linked
         from managed_devices where clinic_id = $1 order by name collate "C", external_id`,
        [clinic],
      )
      .then((r) => r.rows);

  beforeAll(async () => {
    clinic = await newClinic("sync");
    integration = await newIntegration(clinic, tenantId);
  });

  it("upserts by external id and marks what is no longer returned as removed, without deleting", async () => {
    const a = acct("a@sync.test");
    const b = acct("b@sync.test", { user_type: "Guest", enabled: false, is_admin: true, mfa_registered: false });
    const c1 = await sync(integration, tenantId, { accounts: [a, b], mfa_known: true, devices: [] });
    expect(c1).toMatchObject({ accounts: 2, accounts_removed: 0, devices_known: true, devices: 0 });
    expect(await accounts()).toEqual([
      { upn: "a@sync.test", removed: false, linked: null, mfa: true, is_admin: false, enabled: true, user_type: "member" },
      { upn: "b@sync.test", removed: false, linked: null, mfa: false, is_admin: true, enabled: false, user_type: "guest" },
    ]);

    // b is renamed and changed; a is gone.
    const c2 = await sync(integration, tenantId, {
      accounts: [{ ...b, user_principal_name: "b2@sync.test", enabled: true, is_admin: false }],
      mfa_known: true,
      devices: [],
    });
    expect(c2).toMatchObject({ accounts: 1, accounts_removed: 1 });
    expect((await accounts()).map((x) => [x.upn, x.removed, x.enabled, x.is_admin])).toEqual([
      ["a@sync.test", true, true, false],
      ["b2@sync.test", false, true, false],
    ]);

    // a comes back: the same row, no longer removed.
    await sync(integration, tenantId, { accounts: [a, b], mfa_known: true, devices: [] });
    expect((await accounts()).map((x) => [x.upn, x.removed])).toEqual([
      ["a@sync.test", false],
      ["b@sync.test", false],
    ]);
    expect((await one<{ n: number }>("select count(*)::int as n from identity_accounts where clinic_id = $1", [clinic])).n).toBe(2);
  });

  it("links an account to the one user with that address, ignoring case, in the same clinic only", async () => {
    const sara = await newUser(clinic, "Sara.Lee@Sync.Test");
    await newUser(ids.b, "only-in-b@sync.test");
    await newUser(clinic, "twin@sync.test");
    await newUser(clinic, "TWIN@sync.test");
    await sync(integration, tenantId, {
      accounts: [acct("sara.lee@sync.test"), acct("only-in-b@sync.test"), acct("twin@sync.test"), acct("nobody@sync.test")],
      mfa_known: true,
      devices: [],
    });
    const linked = Object.fromEntries((await accounts()).filter((x) => !x.removed).map((x) => [x.upn, x.linked]));
    expect(linked).toEqual({
      "sara.lee@sync.test": sara,
      "only-in-b@sync.test": null, // that user belongs to another clinic
      "twin@sync.test": null, // two users match: ambiguous
      "nobody@sync.test": null,
    });
  });

  it("drops a link when the address stops matching or the account is removed", async () => {
    const pat = await newUser(clinic, "pat@sync.test");
    const p = acct("pat@sync.test");
    await sync(integration, tenantId, { accounts: [p], mfa_known: true, devices: [] });
    expect((await accounts()).find((x) => x.upn === "pat@sync.test")!.linked).toBe(pat);
    await sync(integration, tenantId, {
      accounts: [{ ...p, user_principal_name: "pat.renamed@sync.test" }, acct("x@sync.test")],
      mfa_known: true,
      devices: [],
    });
    expect((await accounts()).find((x) => x.upn === "pat.renamed@sync.test")!.linked).toBeNull();
    // A different directory account now carries the address: it gets the link.
    const p2 = acct("pat@sync.test");
    await sync(integration, tenantId, { accounts: [p2, acct("x@sync.test")], mfa_known: true, devices: [] });
    const rows = await db.query<{ external_id: string; user_id: string | null; removed: boolean }>(
      "select external_id, user_id, removed_at is not null as removed from identity_accounts where clinic_id = $1 and external_id = any($2)",
      [clinic, [p.external_id, p2.external_id]],
    );
    expect(rows.rows.find((r) => r.external_id === p.external_id)).toMatchObject({ user_id: null, removed: true });
    expect(rows.rows.find((r) => r.external_id === p2.external_id)).toMatchObject({ user_id: pat, removed: false });
  });

  it("never creates a user or changes a role, even for a Global Administrator", async () => {
    const staff = await newUser(clinic, "boss@sync.test", "staff");
    const before = await db.query("select * from users order by id");
    await sync(integration, tenantId, {
      accounts: [acct("boss@sync.test", { is_admin: true }), acct("stranger@sync.test", { is_admin: true })],
      mfa_known: true,
      devices: [],
    });
    const after = await db.query("select * from users order by id");
    expect(after.rows).toEqual(before.rows);
    expect((await one<{ role: string }>("select role from users where id = $1", [staff])).role).toBe("staff");
  });

  it("stores MFA registration as unknown when the report could not be read", async () => {
    const a = acct("mfa@sync.test", { mfa_registered: true });
    await sync(integration, tenantId, { accounts: [a], mfa_known: true, devices: [] });
    expect((await accounts()).find((x) => x.upn === "mfa@sync.test")!.mfa).toBe(true);
    const c = await sync(integration, tenantId, { accounts: [a], mfa_known: false, devices: [] });
    expect(c).toMatchObject({ mfa_known: false });
    expect((await accounts()).find((x) => x.upn === "mfa@sync.test")!.mfa).toBeNull();
  });

  it("links a managed device only on an exact, unique host name; removed ones are kept", async () => {
    const mk = (name: string) =>
      id("insert into devices (clinic_id, hostname, platform) values ($1, $2, 'windows') returning id", [clinic, name]);
    const front = await mk("FRONT-1");
    await mk("DUP");
    await mk("DUP");
    await mk("Lab-1");
    await id("insert into devices (clinic_id, hostname, platform) values ($1, 'ELSEWHERE', 'windows') returning id", [ids.b]);
    const a = [acct("d@sync.test")];
    const front1 = dev("FRONT-1");
    const c = await sync(integration, tenantId, {
      accounts: a,
      mfa_known: true,
      devices: [front1, dev("DUP"), dev("LAB-1"), dev("ELSEWHERE"), dev("TWICE"), dev("TWICE")],
    });
    expect(c).toMatchObject({ devices: 6, devices_removed: 0, devices_linked: 1 });
    expect((await devices()).map((d) => [d.name, d.linked])).toEqual([
      ["DUP", null], // two enrolled devices have this name
      ["ELSEWHERE", null], // enrolled in another clinic
      ["FRONT-1", front],
      ["LAB-1", null], // case differs: not exact
      ["TWICE", null],
      ["TWICE", null],
    ]);
    await mk("TWICE");
    const c2 = await sync(integration, tenantId, { accounts: a, mfa_known: true, devices: [dev("TWICE"), dev("TWICE")] });
    expect(c2).toMatchObject({ devices: 2, devices_removed: 6, devices_linked: 0 });
    const rows = await devices();
    expect(rows.length).toBe(8);
    expect(rows.filter((d) => d.removed).length).toBe(6);
    expect(rows.every((d) => d.linked === null)).toBe(true); // two managed devices share the name
  });

  it("leaves stored devices alone when device management could not be read", async () => {
    const before = await devices();
    const c = await sync(integration, tenantId, { accounts: [acct("d@sync.test")], mfa_known: true, devices: null });
    expect(c).toMatchObject({ devices_known: false, devices: null, devices_removed: null });
    expect(await devices()).toEqual(before);
  });

  it("refuses an empty account list, so a bad read cannot mark everyone removed", async () => {
    const before = await accounts();
    for (const batch of [{ accounts: [], mfa_known: true, devices: [] }, { mfa_known: true }, null, { accounts: [{ external_id: "not-a-guid", user_principal_name: "x" }] }]) {
      await expect(sync(integration, tenantId, batch)).rejects.toThrow(/at least one account/);
    }
    expect(await accounts()).toEqual(before);
  });

  it("stores nothing for another tenant ID, an unknown link or a disconnected one", async () => {
    const before = await accounts();
    const batch = { accounts: [acct("intruder@sync.test")], mfa_known: true, devices: [] };
    expect(await sync(integration, randomUUID(), batch)).toBeNull();
    expect(await sync(integration, tenant.a, batch)).toBeNull();
    expect(await sync(randomUUID(), tenantId, batch)).toBeNull();
    expect(await accounts()).toEqual(before);

    const c = await newClinic("was-linked");
    const t = randomUUID();
    const i = await newIntegration(c, t);
    await sync(i, t, batch);
    const out = await withScope(db, { clinicId: c }, (x) =>
      x.query<{ r: Record<string, unknown> }>("select integration_disconnect($1, 'microsoft365') as r", [c]),
    );
    expect(out.rows[0]!.r).toEqual({ tenant_id: t, accounts_removed: 1, devices_removed: 0 });
    expect(await sync(i, t, batch)).toBeNull();
    const rows = await db.query<{ removed: boolean }>(
      "select removed_at is not null as removed from identity_accounts where clinic_id = $1",
      [c],
    );
    expect(rows.rows).toEqual([{ removed: true }]);
  });

  it("audits each sync with counts only, and a failed sync with a short reason", async () => {
    await sync(integration, tenantId, { accounts: [acct("audit-me@sync.test")], mfa_known: true, devices: [dev("AUDIT-PC")] });
    const last = await one<{ actor: string; detail: Record<string, unknown> }>(
      "select actor, detail from audit_log where clinic_id = $1 and event = 'integration.synced' order by seq desc limit 1",
      [clinic],
    );
    expect(last.actor).toBe("connector");
    expect(Object.keys(last.detail).sort()).toEqual([
      "accounts", "accounts_linked", "accounts_removed", "devices", "devices_known", "devices_linked",
      "devices_removed", "integration_id", "mfa_known",
    ]);
    expect(JSON.stringify(last.detail)).not.toMatch(/audit-me|AUDIT-PC|sync\.test/);
    const st = await one<{ status: string; synced: boolean }>(
      "select status, last_sync_at is not null as synced from integrations where id = $1",
      [integration],
    );
    expect(st).toEqual({ status: "connected", synced: true });

    const liveBefore = await accounts();
    const ok = await connector<{ ok: boolean }>("select connector_sync_failed($1, $2, $3) as ok", [
      integration,
      tenantId,
      `HTTP 403\nAuthorization_RequestDenied \u00e9 ${"x".repeat(400)}`,
    ]);
    expect(ok[0]!.ok).toBe(true);
    const failed = await one<{ status: string; last_error: string }>(
      "select status, last_error from integrations where id = $1",
      [integration],
    );
    expect(failed.status).toBe("error");
    expect(failed.last_error).toMatch(/^HTTP 403\?Authorization_RequestDenied \? x+$/);
    expect(failed.last_error.length).toBe(256);
    expect(await accounts()).toEqual(liveBefore);
    expect((await connector<{ ok: boolean }>("select connector_sync_failed($1, $2, 'x') as ok", [integration, randomUUID()]))[0]!.ok).toBe(false);

    // The next good sync clears the error.
    await sync(integration, tenantId, { accounts: [acct("audit-me@sync.test")], mfa_known: true, devices: null });
    expect(await one("select status, last_error from integrations where id = $1", [integration])).toEqual({
      status: "connected",
      last_error: null,
    });
  });
});

describe("claiming account commands", () => {
  it("hands over the clinic's account commands with the link and the linked account", async () => {
    const x = await clinicWithAccount({ is_admin: true });
    const cmd = await queue(x.clinic, x.user);
    expect((await connector<{ clinic_id: string }>("select * from connector_command_clinics()")).map((r) => r.clinic_id)).toContain(x.clinic);
    expect(await claim(x.clinic)).toEqual([
      {
        command_id: cmd,
        command_action: "account.lock",
        command_params: {},
        target_user: x.user,
        link_status: "connected",
        link_tenant: x.tenantId,
        account_external_id: x.externalId,
        account_is_admin: true,
        lease_seconds: 120,
      },
    ]);
    expect(await command(cmd)).toMatchObject({ status: "sent", started: false, result_status: null });
    expect(await audit(cmd)).toEqual([
      {
        actor: "connector",
        event: "command.sent",
        detail: expect.objectContaining({ command_id: cmd, action: "account.lock", user_id: x.user, resend: false }),
      },
    ]);
    // Claimed and within its lease: not handed out again.
    expect(await claim(x.clinic)).toEqual([]);
  });

  it("reports no link and no account as nulls", async () => {
    const clinic = await newClinic("bare");
    const user = await newUser(clinic, "u@bare.test");
    const cmd = await queue(clinic, user, "account.revoke_sessions");
    expect(await claim(clinic)).toEqual([
      expect.objectContaining({ command_id: cmd, link_status: null, link_tenant: null, account_external_id: null, account_is_admin: null }),
    ]);
  });

  it("never returns another clinic's commands, a device command, or a removed account", async () => {
    const x = await clinicWithAccount();
    const y = await clinicWithAccount();
    const mine = await queue(x.clinic, x.user);
    const theirs = await queue(y.clinic, y.user);
    const device = await id("insert into devices (clinic_id, hostname, platform) values ($1, 'pc', 'windows') returning id", [x.clinic]);
    const deviceCmd = await queue(x.clinic, device, "device.restart", "technician", "device");
    expect((await claim(x.clinic)).map((c) => c.command_id)).toEqual([mine]);
    expect((await command(theirs)).status).toBe("queued");
    expect((await command(deviceCmd)).status).toBe("queued");
    expect(await claim(randomUUID())).toEqual([]);

    // The account disappears from the tenant: a later command finds no account.
    await sync(x.integration, x.tenantId, { accounts: [acct("other@clinic.test")], mfa_known: true, devices: [] });
    await queue(x.clinic, x.user);
    expect((await claim(x.clinic))[0]!.account_external_id).toBeNull();
  });

  it("the gateway never hands an account command to a device, even one with the user's ID", async () => {
    const clinic = await newClinic("same-id");
    const shared = randomUUID();
    await db.query("insert into users (id, clinic_id, email, display_name, role) values ($1, $2, 'u@x.test', 'u', 'staff')", [shared, clinic]);
    await db.query("insert into devices (id, clinic_id, hostname, platform) values ($1, $2, 'pc', 'windows')", [shared, clinic]);
    const accountCmd = await queue(clinic, shared, "account.lock");
    const deviceCmd = await queue(clinic, shared, "device.lock", "technician", "device");
    const handed = await as<{ id: string }>(
      "cyreva_gateway",
      "select id from gateway_checkin($1, $2, '{}'::jsonb, '{}'::uuid[], '[]'::jsonb)",
      [shared, randomUUID()],
    );
    expect(handed.map((r) => r.id)).toEqual([deviceCmd]);
    expect((await claim(clinic)).map((c) => c.command_id)).toEqual([accountCmd]);
    // A device cannot report a result for the account command either.
    await db.query("update devices set last_seen_at = null where id = $1", [shared]);
    await as("cyreva_gateway", "select id from gateway_checkin($1, $2, '{}'::jsonb, '{}'::uuid[], $3::jsonb)", [
      shared,
      randomUUID(),
      JSON.stringify([{ id: accountCmd, status: "succeeded", detail: "forged" }]),
    ]);
    expect((await command(accountCmd)).result_status).toBeNull();
    // And the connector cannot report one for the device command.
    expect(await result(deviceCmd, "failed", "x")).toBe(false);
    expect(await started(deviceCmd)).toBe(false);
  });

  it("claims again after the lease if the command was never started", async () => {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user);
    await claim(x.clinic);
    await expireLease(cmd);
    expect((await claim(x.clinic)).map((c) => c.command_id)).toEqual([cmd]);
    expect((await audit(cmd)).map((e) => [e.event, e.detail.resend])).toEqual([
      ["command.sent", false],
      ["command.sent", true],
    ]);
  });

  it("a command found started and unfinished after its lease is failed, not handed out again", async () => {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user);
    await claim(x.clinic);
    expect(await started(cmd)).toBe(true);
    // Within the lease another connector may still be working on it.
    expect(await claim(x.clinic)).toEqual([]);
    expect((await command(cmd)).result_status).toBeNull();
    await expireLease(cmd);
    expect(await claim(x.clinic)).toEqual([]);
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result_status: "failed",
      result_detail: "interrupted before completion; not run again",
      started: true,
      request: "failed",
    });
    expect(await events(cmd)).toEqual(["command.sent", "command.started", "command.result"]);
    // Final for everyone but the connector process that started it (see "a late result").
    expect(await result(cmd, "succeeded", "late")).toBe(false);
    expect(await resultFrom("another-worker", cmd, "succeeded", "late")).toBe(false);
    expect(await claim(x.clinic)).toEqual([]);
  });

  it("skips a command row another transaction holds instead of waiting for it", async () => {
    const x = await clinicWithAccount();
    const held = await queue(x.clinic, x.user);
    const free = await queue(x.clinic, x.user, "account.unlock");
    const other = new pg.Client({ connectionString: dbUrl });
    await other.connect();
    try {
      await other.query("begin");
      await other.query("select 1 from commands where id = $1 for update", [held]);
      expect((await claim(x.clinic)).map((c) => c.command_id)).toEqual([free]);
      await other.query("rollback");
    } finally {
      await other.end();
    }
    expect((await claim(x.clinic)).map((c) => c.command_id)).toEqual([held]);
  });

  it("claims at most 50 at a time, oldest first", async () => {
    const x = await clinicWithAccount();
    const req = await id(
      `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
       values ($1, 'account.unlock', $2, 'technician', 't', 'execute', 'test', 'dispatched') returning id`,
      [x.clinic, x.user],
    );
    await db.query(
      `insert into commands (clinic_id, action_request_id, target_kind, target_id, action, created_at)
       select $1, $2, 'account', $3, 'account.unlock', now() - make_interval(secs => g) from generate_series(1, 55) g`,
      [x.clinic, req, x.user],
    );
    expect((await claim(x.clinic)).length).toBe(50);
    expect((await claim(x.clinic)).length).toBe(5);
  });
});

describe("kill switch at claim time", () => {
  const setClinic = (clinic: string, on: boolean) =>
    db.query("update clinics set ai_kill_switch = $2 where id = $1", [clinic, on]);
  const setGlobal = (on: boolean) => db.query("update platform_settings set ai_kill_switch = $1", [on]);

  it("the clinic switch cancels AI-requested commands and leaves a person's", async () => {
    const x = await clinicWithAccount();
    const ai = await queue(x.clinic, x.user, "account.lock", "ai_operator");
    const person = await queue(x.clinic, x.user, "account.lock", "technician");
    await setClinic(x.clinic, true);
    expect((await claim(x.clinic)).map((c) => c.command_id)).toEqual([person]);
    expect(await command(ai)).toMatchObject({ status: "cancelled", request: "cancelled", result_status: null });
    expect(await audit(ai)).toEqual([
      {
        actor: "connector",
        event: "command.cancelled_by_kill_switch",
        detail: expect.objectContaining({ command_id: ai, user_id: x.user, was: "queued", reason: "clinic_switch_on" }),
      },
    ]);
  });

  it("the global switch does the same for every clinic", async () => {
    const x = await clinicWithAccount();
    const ai = await queue(x.clinic, x.user, "account.revoke_sessions", "ai_operator");
    await setGlobal(true);
    try {
      expect(await claim(x.clinic)).toEqual([]);
    } finally {
      await setGlobal(false);
    }
    expect((await command(ai)).status).toBe("cancelled");
    expect((await audit(ai))[0]!.detail).toMatchObject({ reason: "global_switch_on" });
  });

  it("an AI command queued before a switch was turned off is not run afterwards", async () => {
    const x = await clinicWithAccount();
    const before = await queue(x.clinic, x.user, "account.lock", "ai_operator");
    await setClinic(x.clinic, true);
    await setClinic(x.clinic, false);
    const after = await queue(x.clinic, x.user, "account.unlock", "ai_operator");
    expect((await claim(x.clinic)).map((c) => c.command_id)).toEqual([after]);
    expect((await command(before)).status).toBe("cancelled");
    expect((await audit(before))[0]!.detail).toMatchObject({ reason: "created_before_switch_off" });
  });

  it("an AI command already claimed is cancelled at the next claim, and when the connector tries to start it", async () => {
    const x = await clinicWithAccount();
    const a = await queue(x.clinic, x.user, "account.lock", "ai_operator");
    const b = await queue(x.clinic, x.user, "account.unlock", "ai_operator");
    expect((await claim(x.clinic)).length).toBe(2);
    await setClinic(x.clinic, true);
    // b: the connector that claimed it asks to start.
    expect(await started(b)).toBe(false);
    expect(await command(b)).toMatchObject({ status: "cancelled", started: false, request: "cancelled" });
    expect((await audit(b)).at(-1)).toMatchObject({
      event: "command.cancelled_by_kill_switch",
      detail: expect.objectContaining({ was: "sent", reason: "clinic_switch_on" }),
    });
    // a: swept by the next claim.
    expect(await claim(x.clinic)).toEqual([]);
    expect((await command(a)).status).toBe("cancelled");
    // What a connector reports for a cancelled command is recorded, and it stays cancelled.
    expect(await result(a, "refused", "cancelled before it ran")).toBe(true);
    expect(await command(a)).toMatchObject({ status: "cancelled", request: "cancelled", result_status: "refused" });
    expect((await events(a)).at(-1)).toBe("command.result_after_cancel");
    // That result is final too.
    expect(await result(a, "failed", "second")).toBe(false);
    expect((await command(a)).result_detail).toBe("cancelled before it ran");
  });

  // The two tests below need a command to change between the steps of one
  // claim, which only a concurrent transaction does in production. A
  // trigger, installed for the test and removed after it, stands in for it.
  async function duringClaim(body: string, run: () => Promise<void>) {
    await db.query(
      `create function pg_temp.during_claim() returns trigger language plpgsql as $t$ begin ${body} return null; end $t$`,
    );
    await db.query("create trigger during_claim after update on commands for each row execute function pg_temp.during_claim()");
    try {
      await run();
    } finally {
      await db.query("drop trigger during_claim on commands");
      await db.query("drop function pg_temp.during_claim()");
    }
  }

  it("an AI command that appears after the cancel step is left for the next claim, not handed out", async () => {
    const x = await clinicWithAccount();
    const first = await queue(x.clinic, x.user, "account.lock", "ai_operator");
    await setClinic(x.clinic, true);
    // When the first is cancelled, a second AI command arrives.
    await duringClaim(
      `if new.status = 'cancelled' and old.status = 'queued' then
         insert into commands (clinic_id, action_request_id, target_kind, target_id, action)
           values (new.clinic_id, new.action_request_id, 'account', new.target_id, 'account.unlock');
       end if;`,
      async () => {
        expect(await claim(x.clinic)).toEqual([]);
      },
    );
    expect((await command(first)).status).toBe("cancelled");
    const late = await db.query<{ status: string }>(
      "select status from commands where clinic_id = $1 and action = 'account.unlock'",
      [x.clinic],
    );
    expect(late.rows).toEqual([{ status: "queued" }]);
    expect(await claim(x.clinic)).toEqual([]);
    expect((await db.query("select status from commands where clinic_id = $1 and action = 'account.unlock'", [x.clinic])).rows).toEqual([{ status: "cancelled" }]);
  });

  it("a started command that the interrupted step did not see is still never handed out again", async () => {
    const x = await clinicWithAccount();
    const seen = await queue(x.clinic, x.user, "account.lock");
    const unseen = await queue(x.clinic, x.user, "account.unlock");
    await claim(x.clinic);
    expect(await started(seen)).toBe(true);
    await expireLease(seen);
    // While the first is being failed, the second becomes started and overdue.
    await duringClaim(
      `if new.result_status = 'failed' and old.result_status is null then
         update commands set started_at = now(), sent_at = now() - interval '1 hour'
           where id = '${unseen}' and started_at is null;
       end if;`,
      async () => {
        expect(await claim(x.clinic)).toEqual([]);
      },
    );
    expect(await command(unseen)).toMatchObject({ status: "sent", started: true, result_status: null });
    // The next claim fails it; it is never returned.
    expect(await claim(x.clinic)).toEqual([]);
    expect((await command(unseen)).result_status).toBe("failed");
  });
});

describe("starting and reporting", () => {
  async function claimed(action = "account.lock", over: Record<string, unknown> = {}) {
    const x = await clinicWithAccount(over);
    const cmd = await queue(x.clinic, x.user, action);
    await claim(x.clinic);
    return { ...x, cmd };
  }

  it("a command can be marked started exactly once, and only after it was claimed", async () => {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user);
    expect(await started(cmd)).toBe(false);
    expect((await command(cmd)).started).toBe(false);
    await claim(x.clinic);
    expect(await started(cmd)).toBe(true);
    expect(await started(cmd)).toBe(false);
    expect(await started(randomUUID())).toBe(false);
    expect(await events(cmd)).toEqual(["command.sent", "command.started"]);
  });

  it.each([
    ["succeeded", "completed"],
    ["failed", "failed"],
    ["refused", "failed"],
    ["simulated", "dispatched"],
  ])("a %s result leaves the request %s", async (status, request) => {
    const { cmd, user } = await claimed();
    if (status === "succeeded") await started(cmd);
    expect(await result(cmd, status, "what happened")).toBe(true);
    expect(await command(cmd)).toMatchObject({
      status: "delivered",
      result_status: status,
      result_detail: "what happened",
      request,
    });
    expect((await audit(cmd)).at(-1)).toEqual({
      actor: "connector",
      event: "command.result",
      detail: expect.objectContaining({ command_id: cmd, user_id: user, status, detail: "what happened" }),
    });
  });

  it("the first result is final", async () => {
    const { cmd } = await claimed();
    expect(await result(cmd, "refused", "first")).toBe(true);
    expect(await result(cmd, "failed", "second")).toBe(false);
    expect((await command(cmd)).result_detail).toBe("first");
  });

  it("succeeded is not accepted for a command that was never marked started", async () => {
    const { cmd } = await claimed();
    expect(await result(cmd, "succeeded", "x")).toBe(false);
    expect(await command(cmd)).toMatchObject({ status: "sent", result_status: null, request: "dispatched" });
  });

  it("nothing is recorded for a queued command, an unknown status or an unknown command", async () => {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user);
    expect(await result(cmd, "failed", "x")).toBe(false);
    await claim(x.clinic);
    for (const status of ["done", "", "SUCCEEDED"]) expect(await result(cmd, status, "x")).toBe(false);
    expect(await result(randomUUID(), "failed", "x")).toBe(false);
    expect((await command(cmd)).result_status).toBeNull();
  });

  it("stores the detail as printable ASCII, at most 512 bytes", async () => {
    const { cmd } = await claimed();
    await result(cmd, "failed", `line one\nline two\ttab \u00e9\u{1F600} end ${"y".repeat(600)}`);
    const d = (await command(cmd)).result_detail!;
    expect(d).toMatch(/^[\x20-\x7e]*$/);
    expect(d.startsWith("line one?line two?tab ?? end yyy")).toBe(true);
    expect(d.length).toBe(512);
    const { cmd: none } = await claimed();
    await result(none, "refused", null);
    expect((await command(none)).result_detail).toBe("");
  });

  it("a successful lock or unlock is reflected on the stored account", async () => {
    const x = await claimed("account.lock");
    const enabled = async () =>
      (await one<{ enabled: boolean }>("select enabled from identity_accounts where clinic_id = $1 and external_id = $2", [x.clinic, x.externalId])).enabled;
    await started(x.cmd);
    await result(x.cmd, "succeeded", "ok");
    expect(await enabled()).toBe(false);
    const unlock = await queue(x.clinic, x.user, "account.unlock");
    await claim(x.clinic);
    await result(unlock, "simulated", "observe");
    expect(await enabled()).toBe(false);
    const unlock2 = await queue(x.clinic, x.user, "account.unlock");
    await claim(x.clinic);
    await started(unlock2);
    await result(unlock2, "succeeded", "ok");
    expect(await enabled()).toBe(true);
  });
});

// --- Tenant ownership: consent alone links nothing ---------------------------------

/** A clinic with a manager who holds a live token. */
async function clinicWithManager() {
  const clinic = await newClinic(`v-${randomUUID()}`);
  const manager = await newUser(clinic, `manager-${randomUUID()}@v.test`, "manager");
  await issueApiToken(db, { kind: "manager", userId: manager, clinicId: clinic });
  return { clinic, manager };
}
const link = (clinic: string) =>
  one<{ status: string; tenant_id: string | null; unverified_tenant_id: string | null; verified: boolean }>(
    `select status, tenant_id, unverified_tenant_id, verified_at is not null as verified
     from integrations where clinic_id = $1`,
    [clinic],
  );
/** What the consent callback does once it has consumed its state: records the tenant it was told. */
const consentReceived = async (clinic: string, tenantId: string) =>
  appCall<string | null>(clinic, "integration_consent_received($1, 'microsoft365', $2, $3)", [
    clinic,
    tenantId,
    await usedState(clinic),
  ]);
interface SignInResult {
  result: string;
  clinic_name?: string;
  provider_name?: string;
  expires_at?: string;
}
/** What the sign-in callback does after it validated an administrator's sign-in for tenantId. */
const signInVerified = async (clinic: string, tenantId: string, code = "CODE") =>
  appCall<SignInResult | null>(clinic, "integration_sign_in_verified($1, 'microsoft365', $2, $3, $4, 'Tenant')", [
    clinic,
    await usedState(clinic, "verify", tenantId),
    sha(code),
    randomUUID(),
  ]);
type ConfirmResult = { result: string; previous_tenant_id?: string | null; attempts_left?: number; tenant_id?: string } | null;
/** What the confirm route does: the clinic's manager submits a code. */
const confirm = (clinic: string, code = "CODE") =>
  appCall<ConfirmResult>(clinic, "integration_confirm($1, 'microsoft365', $2)", [clinic, sha(code)]);
/**
 * The whole second half of connecting: an administrator of tenantId signs
 * in, and the clinic's manager confirms with the code that sign-in was given.
 */
const verified = async (clinic: string, tenantId: string) => {
  const signIn = await signInVerified(clinic, tenantId);
  if (signIn?.result !== "pending") return signIn === null ? null : { result: signIn.result };
  const r = await confirm(clinic);
  return r?.result === "connected" ? { result: "connected", previous_tenant_id: r.previous_tenant_id ?? null } : r;
};
const reservedFor = async (tenantId: string) =>
  (await db.query<{ clinic_id: string }>("select clinic_id from integration_tenants where tenant_id = $1", [tenantId]))
    .rows[0]?.clinic_id ?? null;
const disconnect = (clinic: string) =>
  appCall<Record<string, unknown> | null>(clinic, "integration_disconnect($1, 'microsoft365')", [clinic]);

describe("a consent that has not been verified", () => {
  it("links nothing: the clinic is unverified, has no tenant, is not synced, and its account commands are refused", async () => {
    const { clinic } = await clinicWithManager();
    const user = await newUser(clinic, "sara@clinic.test");
    const t = randomUUID();
    expect(await appCall<boolean>(clinic, "integration_begin($1, 'microsoft365')", [clinic])).toBe(true);
    expect(await consentReceived(clinic, t)).toBe("recorded");
    expect(await link(clinic)).toEqual({ status: "unverified", tenant_id: null, unverified_tenant_id: t, verified: false });

    // The connector does not see it, and cannot store or fail a sync for it.
    const listed = await connector<{ clinic_id: string }>("select clinic_id from connector_integrations()");
    expect(listed.map((r) => r.clinic_id)).not.toContain(clinic);
    const integration = await id("select id from integrations where clinic_id = $1", [clinic]);
    expect(await sync(integration, t, { accounts: [acct("sara@clinic.test")], mfa_known: true, devices: [] })).toBeNull();
    expect((await connector<{ ok: boolean }>("select connector_sync_failed($1, $2, 'x') as ok", [integration, t]))[0]!.ok).toBe(false);
    expect((await db.query("select 1 from identity_accounts where clinic_id = $1", [clinic])).rowCount).toBe(0);

    // An account command is claimed with no tenant and can never be started.
    const cmd = await queue(clinic, user);
    expect(await claim(clinic)).toEqual([
      expect.objectContaining({ command_id: cmd, link_status: "unverified", link_tenant: null, account_external_id: null }),
    ]);
    expect(await started(cmd, { tenant: t, account: randomUUID() })).toBe(false);
    expect((await command(cmd)).started).toBe(false);
  });

  it("does not reserve the tenant: its real owner can still be linked, and then the claimant is refused", async () => {
    const claimant = await clinicWithManager();
    const owner = await clinicWithManager();
    const t = randomUUID();
    expect(await consentReceived(claimant.clinic, t)).toBe("recorded");
    expect(await reservedFor(t)).toBeNull();

    expect(await consentReceived(owner.clinic, t)).toBe("recorded");
    expect(await verified(owner.clinic, t)).toEqual({ result: "connected", previous_tenant_id: null });
    expect(await link(owner.clinic)).toEqual({ status: "connected", tenant_id: t, unverified_tenant_id: null, verified: true });
    expect(await reservedFor(t)).toBe(owner.clinic);

    expect(await verified(claimant.clinic, t)).toEqual({ result: "tenant_reserved" });
    expect((await link(claimant.clinic)).tenant_id).toBeNull();
    // The claim itself is still only recorded: what the callback answers does not depend on the tenant.
    expect(await consentReceived(claimant.clinic, t)).toBe("recorded");
    expect(await verified(claimant.clinic, t)).toEqual({ result: "tenant_reserved" });
    expect(await reservedFor(t)).toBe(owner.clinic);
  });

  it("only the tenant whose consent is waiting can be verified", async () => {
    const { clinic } = await clinicWithManager();
    const t = randomUUID();
    expect(await verified(clinic, t)).toEqual({ result: "no_consent" });
    await consentReceived(clinic, t);
    expect(await verified(clinic, randomUUID())).toEqual({ result: "no_consent" });
    expect((await link(clinic)).status).toBe("unverified");
    expect((await verified(clinic, t))!.result).toBe("connected");
    // Verified once; the same proof does not work again.
    expect(await verified(clinic, t)).toEqual({ result: "no_consent" });
  });

  it("the table refuses a live link that was never verified, whoever writes it", async () => {
    const { clinic } = await clinicWithManager();
    await expect(
      db.query(
        `insert into integrations (clinic_id, kind, tenant_id, status, consented_at)
         values ($1, 'microsoft365', $2, 'connected', now())`,
        [clinic, randomUUID()],
      ),
    ).rejects.toThrow(/integrations_live_has_tenant/);
    await consentReceived(clinic, randomUUID());
    for (const status of ["connected", "error"]) {
      await expect(db.query("update integrations set status = $2 where clinic_id = $1", [clinic, status])).rejects.toThrow(
        /integrations_live_has_tenant/,
      );
    }
  });

  it("a clinic that is connected stays on its verified tenant while another consent waits", async () => {
    const x = await clinicWithAccount();
    const t2 = randomUUID();
    expect(await consentReceived(x.clinic, t2)).toBe("recorded");
    expect(await link(x.clinic)).toEqual({ status: "connected", tenant_id: x.tenantId, unverified_tenant_id: t2, verified: true });
    expect(await reservedFor(t2)).toBeNull();
    const cmd = await queue(x.clinic, x.user);
    expect((await claim(x.clinic))[0]).toMatchObject({ link_status: "connected", link_tenant: x.tenantId });
    expect(await started(cmd)).toBe(true);
  });
});

describe("sign-in states", () => {
  const verifyState = (clinic: string, by: string, tenantId: string, kind = "manager") => signInState(clinic, by, tenantId, { kind });
  const consume = (raw: string) => verifyConsume(raw);
  const consumeConsent = (raw: string) => as("cyreva_app", "select * from integration_consent_consume($1)", [hashToken(raw)]);

  it("hands back the tenant, the verifier and the nonce hash once, and erases the verifier", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    const s = await verifyState(clinic, manager, t);
    expect(await consume(s.raw)).toEqual([
      {
        clinic_id: clinic,
        kind: "microsoft365",
        started_by_kind: "manager",
        started_by_id: manager,
        tenant_id: t,
        code_verifier: s.verifier,
        nonce_hash: s.nonceHash,
        outcome: "ok",
      },
    ]);
    expect(await consume(s.raw)).toEqual([]);
    const row = await one<{ code_verifier: string | null; used: boolean }>(
      "select code_verifier, used_at is not null as used from integration_consent_states where state_hash = $1",
      [hashToken(s.raw)],
    );
    expect(row).toEqual({ code_verifier: null, used: true });
  });

  it("a consent state is not a sign-in state, and the other way round", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    const s = await verifyState(clinic, manager, t);
    expect(await consumeConsent(s.raw)).toEqual([]);
    expect((await consume(s.raw)).length).toBe(1);
    const raw = randomBytes(24).toString("base64url");
    await app(
      clinic,
      `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at)
       values ($1, $2, 'microsoft365', 'manager', $3, $4, now() + interval '10 minutes')`,
      [hashToken(raw), clinic, manager, await sessionOf(manager)],
    );
    expect(await consume(raw)).toEqual([]);
    expect((await consumeConsent(raw)).length).toBe(1);
  });

  it("is refused, and spent, when another tenant's consent has replaced the one it was for", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    const s = await verifyState(clinic, manager, t);
    await consentReceived(clinic, randomUUID());
    expect(await consume(s.raw)).toEqual([]);
    await consentReceived(clinic, t);
    expect(await consume(s.raw)).toEqual([]);
  });

  it("must name a tenant and the consent it follows; a consent state must not; the application role cannot write a verifier, a nonce or a browser hash", async () => {
    const { clinic, manager } = await clinicWithManager();
    const insert = (cols: string, vals: string, params: unknown[]) =>
      app(
        clinic,
        `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at, ${cols})
         values ($1, $2, 'microsoft365', 'manager', $3, gen_random_uuid(), now() + interval '5 minutes', ${vals})`,
        [randomBytes(32), clinic, manager, ...params],
      );
    await expect(insert("purpose", "'verify'", [])).rejects.toThrow(/integration_consent_states_purpose/);
    await expect(insert("purpose, tenant_id", "'verify', $4", [randomUUID()])).rejects.toThrow(/integration_consent_states_purpose/);
    await expect(insert("purpose, tenant_id", "'consent', $4", [randomUUID()])).rejects.toThrow(/integration_consent_states_purpose/);
    // What a begun sign-in carries is written by integration_sign_in_begin alone.
    for (const [col, value] of [
      ["code_verifier", randomBytes(32).toString("base64url")],
      ["nonce_hash", randomBytes(32)],
      ["browser_hash", randomBytes(32)],
      ["begun_at", new Date()],
    ] as const) {
      await expect(insert(`purpose, ${col}`, "'consent', $4", [value]), col).rejects.toThrow(/permission denied/);
      await expect(
        db.query(
          `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at, ${col})
           values ($1, $2, 'microsoft365', 'manager', $3, gen_random_uuid(), now() + interval '5 minutes', $4)`,
          [randomBytes(32), clinic, manager, value],
        ),
        col,
      ).rejects.toThrow(/integration_consent_states_(purpose|begun_short_lived)/);
    }
    // A sign-in row is either not begun and carries none of the three, or begun and carries the nonce and browser hashes.
    const verifyRow = (cols: string, vals: string, params: unknown[]) =>
      db.query(
        `insert into integration_consent_states
           (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at, purpose, tenant_id, consent_state_hash${cols})
         values ($1, $2, 'microsoft365', 'manager', $3, gen_random_uuid(), now() + interval '5 minutes', 'verify', gen_random_uuid(), sha256('c')${vals})`,
        [randomBytes(32), clinic, manager, ...params],
      );
    await verifyRow("", "", []);
    await verifyRow(", begun_at, nonce_hash, browser_hash", ", now(), sha256('n'), sha256('b')", []);
    await expect(verifyRow(", nonce_hash", ", sha256('n')", [])).rejects.toThrow(/integration_consent_states_purpose/);
    await expect(verifyRow(", browser_hash", ", sha256('b')", [])).rejects.toThrow(/integration_consent_states_purpose/);
    await expect(verifyRow(", code_verifier", ", $4", [randomBytes(32).toString("base64url")])).rejects.toThrow(/integration_consent_states_purpose/);
    await expect(verifyRow(", begun_at", ", now()", [])).rejects.toThrow(/integration_consent_states_purpose/);
    await expect(verifyRow(", begun_at, nonce_hash", ", now(), sha256('n')", [])).rejects.toThrow(/integration_consent_states_purpose/);
  });

  it("the verifier of a state that expired unused is erased", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    const s = await verifyState(clinic, manager, t);
    await db.query(
      `update integration_consent_states
       set created_at = now() - interval '16 minutes', begun_at = now() - interval '6 minutes', expires_at = now() - interval '1 minute'
       where state_hash = $1`,
      [hashToken(s.raw)],
    );
    expect(await consume(randomBytes(8).toString("hex"))).toEqual([]);
    const row = await one<{ code_verifier: string | null }>(
      "select code_verifier from integration_consent_states where state_hash = $1",
      [hashToken(s.raw)],
    );
    expect(row.code_verifier).toBeNull();
    expect(await consume(s.raw)).toEqual([]);
  });
});

describe("a state needs a starter who can still act", () => {
  async function consentState(clinic: string, kind: string, by: string) {
    const raw = randomBytes(24).toString("base64url");
    await app(
      clinic,
      `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at)
       values ($1, $2, 'microsoft365', $3, $4, $5, now() + interval '10 minutes')`,
      [hashToken(raw), clinic, kind, by, await sessionOf(by)],
    );
    return raw;
  }
  const consume = (raw: string) => as("cyreva_app", "select * from integration_consent_consume($1)", [hashToken(raw)]);

  it("a manager's state is refused once the manager's token is revoked or has expired", async () => {
    const { clinic, manager } = await clinicWithManager();
    const live = await consentState(clinic, "manager", manager);
    expect((await consume(live)).length).toBe(1);

    const revoked = await consentState(clinic, "manager", manager);
    await db.query("update api_tokens set revoked_at = now() where user_id = $1", [manager]);
    expect(await consume(revoked)).toEqual([]);

    const other = await clinicWithManager();
    const expired = await consentState(other.clinic, "manager", other.manager);
    await db.query("update api_tokens set expires_at = now() - interval '1 second' where user_id = $1", [other.manager]);
    expect(await consume(expired)).toEqual([]);

    // A manager who never had a token cannot have started anything.
    const tokenless = await newUser(other.clinic, "tokenless@v.test", "manager");
    expect(await consume(await consentState(other.clinic, "manager", tokenless))).toEqual([]);
    // A token of the same person for another clinic does not count: there is none, by the table's own rules.
  });

  it("disconnecting spends every state still open for the clinic, of both kinds, and drops a waiting consent", async () => {
    const { clinic, manager } = await clinicWithManager();
    const other = await clinicWithManager();
    const t = randomUUID();
    await appCall(clinic, "integration_begin($1, 'microsoft365')", [clinic]);
    const before = await consentState(clinic, "manager", manager);
    const untouched = await consentState(other.clinic, "manager", other.manager);
    await consentReceived(clinic, t);
    const signIn = (await signInState(clinic, manager, t)).raw;

    expect(await disconnect(clinic)).toEqual({ tenant_id: null, accounts_removed: 0, devices_removed: 0 });
    expect(await link(clinic)).toEqual({ status: "disconnected", tenant_id: null, unverified_tenant_id: null, verified: false });
    expect(await consume(before)).toEqual([]);
    expect(await verifyConsume(signIn)).toEqual([]);
    const open = await db.query(
      "select 1 from integration_consent_states where clinic_id = $1 and (used_at is null or code_verifier is not null)",
      [clinic],
    );
    expect(open.rowCount).toBe(0);
    // Another clinic's states are not touched, and a state started after the disconnect works.
    expect((await consume(untouched)).length).toBe(1);
    expect((await consume(await consentState(clinic, "manager", manager))).length).toBe(1);
  });
});

describe("a tenant stays reserved for its clinic", () => {
  it("also after the clinic has moved to another tenant", async () => {
    const d = await clinicWithAccount();
    const c = await clinicWithManager();
    const t2 = randomUUID();
    expect(await reservedFor(d.tenantId)).toBe(d.clinic);
    await consentReceived(d.clinic, t2);
    expect(await verified(d.clinic, t2)).toEqual({ result: "connected", previous_tenant_id: d.tenantId });
    expect((await link(d.clinic)).tenant_id).toBe(t2);
    // What the first tenant synced is retired.
    expect((await db.query("select 1 from identity_accounts where clinic_id = $1 and removed_at is null", [d.clinic])).rowCount).toBe(0);

    // No row of integrations names the first tenant any more, and it is still D's.
    expect((await db.query("select 1 from integrations where tenant_id = $1", [d.tenantId])).rowCount).toBe(0);
    expect(await reservedFor(d.tenantId)).toBe(d.clinic);
    expect(await reservedFor(t2)).toBe(d.clinic);
    // C's claim is recorded like any other (the callback's answer never depends on the tenant),
    // and is refused when an administrator's sign-in arrives for it.
    expect(await consentReceived(c.clinic, d.tenantId)).toBe("recorded");
    expect(await verified(c.clinic, d.tenantId)).toEqual({ result: "tenant_reserved" });
    expect((await link(c.clinic)).tenant_id).toBeNull();
    await expect(
      db.query(
        "update integrations set tenant_id = $2, status = 'connected', consented_at = now(), verified_at = now() where clinic_id = $1",
        [c.clinic, d.tenantId],
      ),
    ).rejects.toThrow(/integrations_tenant/);
    // D itself can go back.
    await consentReceived(d.clinic, d.tenantId);
    expect(await verified(d.clinic, d.tenantId)).toEqual({ result: "connected", previous_tenant_id: t2 });
  });

  it("is released only by a technician of the clinic's provider, and not while the link is live", async () => {
    const d = await clinicWithAccount();
    const c = await clinicWithManager();
    const asProvider = async (provider: string, clinic: string, tenantId: string) =>
      (
        await withScope(db, { providerId: provider }, (x) =>
          x.query<{ r: string | null }>("select integration_release_tenant($1, 'microsoft365', $2) as r", [clinic, tenantId]),
        )
      ).rows[0]!.r;
    const otherProvider = (await one<{ provider_id: string }>("select provider_id from clinics where id = $1", [ids.other])).provider_id;

    // A manager's scope is the clinic, not the provider.
    expect(await appCall<string | null>(d.clinic, "integration_release_tenant($1, 'microsoft365', $2)", [d.clinic, d.tenantId])).toBeNull();
    expect(await asProvider(otherProvider, d.clinic, d.tenantId)).toBeNull();
    expect(await asProvider(ids.prov, d.clinic, d.tenantId)).toBe("in_use");
    expect(await reservedFor(d.tenantId)).toBe(d.clinic);
    // The connector may not release anything.
    await expect(connector("select integration_release_tenant($1, 'microsoft365', $2)", [d.clinic, d.tenantId])).rejects.toThrow(/permission denied/);

    await disconnect(d.clinic);
    expect(await consentReceived(c.clinic, d.tenantId)).toBe("recorded");
    expect(await verified(c.clinic, d.tenantId)).toEqual({ result: "tenant_reserved" });
    // Not through another clinic's name.
    expect(await asProvider(ids.prov, c.clinic, d.tenantId)).toBe("not_reserved");
    expect(await asProvider(ids.prov, d.clinic, d.tenantId)).toBe("released");
    expect(await asProvider(ids.prov, d.clinic, d.tenantId)).toBe("not_reserved");
    expect(await reservedFor(d.tenantId)).toBeNull();
    expect(await link(d.clinic)).toMatchObject({ status: "disconnected", tenant_id: null, verified: false });

    expect((await verified(c.clinic, d.tenantId))!.result).toBe("connected");
    expect(await reservedFor(d.tenantId)).toBe(c.clinic);
  });
});

// --- Old commands -----------------------------------------------------------------

describe("account commands that have waited too long", () => {
  const age = (cmd: string, interval: string) =>
    db.query("update commands set created_at = now() - $2::interval where id = $1", [cmd, interval]);

  it("the limit is a platform setting: 15 minutes unless changed, and never under a minute", async () => {
    const s = await one<{ account_command_max_age_seconds: number }>("select account_command_max_age_seconds from platform_settings");
    expect(s.account_command_max_age_seconds).toBe(900);
    for (const bad of [0, 59, 86401]) {
      await expect(db.query("update platform_settings set account_command_max_age_seconds = $1", [bad])).rejects.toThrow(
        /account_command_max_age_seconds/,
      );
    }
  });

  it("an old queued command is cancelled and audited as expired, not handed out; a fresh one is", async () => {
    const x = await clinicWithAccount();
    const old = await queue(x.clinic, x.user, "account.lock");
    const second = await queue(x.clinic, x.user, "account.revoke_sessions", "manager");
    const fresh = await queue(x.clinic, x.user, "account.unlock");
    await age(old, "90 days");
    await age(second, "16 minutes");
    await age(fresh, "14 minutes");
    expect((await connector<{ clinic_id: string }>("select * from connector_command_clinics()")).map((r) => r.clinic_id)).toContain(x.clinic);
    expect((await claim(x.clinic)).map((c) => c.command_id)).toEqual([fresh]);
    for (const cmd of [old, second]) {
      expect(await command(cmd)).toEqual({ status: "cancelled", result_status: null, result_detail: null, started: false, request: "cancelled" });
      expect(await audit(cmd)).toEqual([
        {
          actor: "connector",
          event: "command.expired",
          detail: expect.objectContaining({ command_id: cmd, user_id: x.user, was: "queued", max_age_seconds: 900 }),
        },
      ]);
    }
    // It never comes back.
    await expireLease(fresh);
    expect((await claim(x.clinic)).map((c) => c.command_id)).toEqual([fresh]);
  });

  it("a command that grew old after it was claimed cannot be started, and is expired", async () => {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user);
    await claim(x.clinic);
    await age(cmd, "16 minutes");
    expect(await started(cmd)).toBe(false);
    expect(await command(cmd)).toMatchObject({ status: "cancelled", started: false, request: "cancelled" });
    expect(await events(cmd)).toEqual(["command.sent", "command.expired"]);

    // Claimed by a connector that then stalled: the next claim expires it instead of handing it out again.
    const stalled = await queue(x.clinic, x.user);
    await claim(x.clinic);
    await age(stalled, "1 hour");
    await expireLease(stalled);
    expect(await claim(x.clinic)).toEqual([]);
    expect((await command(stalled)).status).toBe("cancelled");
    expect((await audit(stalled)).at(-1)!.detail).toMatchObject({ was: "sent" });
  });

  it("a command that was started is never expired: it is finished or reported interrupted", async () => {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user);
    await claim(x.clinic);
    expect(await started(cmd)).toBe(true);
    await age(cmd, "2 hours");
    expect(await claim(x.clinic)).toEqual([]);
    expect((await command(cmd)).status).toBe("sent");
    expect(await result(cmd, "succeeded", "done")).toBe(true);
  });

  it("the limit follows the setting", async () => {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user);
    await age(cmd, "3 minutes");
    await db.query("update platform_settings set account_command_max_age_seconds = 120");
    try {
      expect(await claim(x.clinic)).toEqual([]);
    } finally {
      await db.query("update platform_settings set account_command_max_age_seconds = 900");
    }
    expect((await audit(cmd))[0]).toMatchObject({ event: "command.expired", detail: expect.objectContaining({ max_age_seconds: 120 }) });
  });
});

// --- Lease, start and late results ------------------------------------------------

describe("the link is checked again when a command is started", () => {
  const refusedDetail =
    "the clinic's Microsoft 365 link or the user's account changed after the command was claimed; not run";
  async function claimedFor(action = "account.lock") {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user, action);
    const [c] = await claim(x.clinic);
    return { ...x, cmd, claimed: c! };
  }
  const startAsClaimed = (x: { cmd: string; claimed: Claimed }) =>
    started(x.cmd, { tenant: x.claimed.link_tenant, account: x.claimed.account_external_id });

  async function expectRefused(cmd: string, reason: string) {
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result_status: "refused",
      result_detail: refusedDetail,
      started: false,
      request: "failed",
    });
    expect((await audit(cmd)).at(-1)).toEqual({
      actor: "connector",
      event: "command.result",
      detail: expect.objectContaining({ command_id: cmd, status: "refused", refused_at_start: true, reason }),
    });
  }

  it("refused, with a final audited result, when the clinic disconnected after the claim", async () => {
    const x = await claimedFor();
    await disconnect(x.clinic);
    expect(await startAsClaimed(x)).toBe(false);
    await expectRefused(x.cmd, "link_not_connected");
    // Final: no later result, no second start, never claimed again.
    expect(await result(x.cmd, "succeeded", "x")).toBe(false);
    expect(await startAsClaimed(x)).toBe(false);
    await expireLease(x.cmd);
    expect(await claim(x.clinic)).toEqual([]);
  });

  it("refused when the clinic moved to another tenant after the claim", async () => {
    const x = await claimedFor();
    const t2 = randomUUID();
    await consentReceived(x.clinic, t2);
    expect((await verified(x.clinic, t2))!.result).toBe("connected");
    // Same object ID in the new tenant, to show the tenant itself is compared.
    await sync(x.integration, t2, { accounts: [acct("sara@clinic.test", { external_id: x.externalId })], mfa_known: true, devices: [] });
    expect(await startAsClaimed(x)).toBe(false);
    await expectRefused(x.cmd, "tenant_changed");
  });

  it("refused when the user is now linked to another account, or to none", async () => {
    const x = await claimedFor();
    await sync(x.integration, x.tenantId, { accounts: [acct("sara@clinic.test")], mfa_known: true, devices: [] });
    expect(await startAsClaimed(x)).toBe(false);
    await expectRefused(x.cmd, "account_changed");

    const y = await claimedFor("account.unlock");
    await sync(y.integration, y.tenantId, { accounts: [acct("someone-else@clinic.test")], mfa_known: true, devices: [] });
    expect(await startAsClaimed(y)).toBe(false);
    await expectRefused(y.cmd, "account_changed");
  });

  it("refused while the link is in error, and when the connector names no tenant or account", async () => {
    const x = await claimedFor();
    await connector("select connector_sync_failed($1, $2, 'HTTP 500')", [x.integration, x.tenantId]);
    expect(await startAsClaimed(x)).toBe(false);
    await expectRefused(x.cmd, "link_not_connected");

    const y = await claimedFor();
    expect(await started(y.cmd, { tenant: null })).toBe(false);
    await expectRefused(y.cmd, "nothing_to_act_on");
    const z = await claimedFor();
    expect(await started(z.cmd, { account: null })).toBe(false);
    await expectRefused(z.cmd, "nothing_to_act_on");
  });

  it("started when nothing changed, whatever the letter case of the account ID; and a worker must name itself", async () => {
    const x = await claimedFor();
    expect(await started(x.cmd, { worker: "" })).toBe(false);
    expect((await command(x.cmd)).status).toBe("sent");
    expect(await started(x.cmd, { account: x.externalId.toUpperCase() })).toBe(true);
    expect((await audit(x.cmd)).at(-1)).toMatchObject({ event: "command.started", detail: expect.objectContaining({ worker: WORKER }) });
  });

  it("a disconnect that is not yet committed makes the start wait, then refuse", async () => {
    const x = await claimedFor();
    const other = new pg.Client({ connectionString: dbUrl });
    await other.connect();
    try {
      await other.query("begin");
      await other.query("set local role cyreva_app");
      await other.query("select set_config('app.clinic_id', $1, true)", [x.clinic]);
      await other.query("select integration_disconnect($1, 'microsoft365')", [x.clinic]);
      let done = false;
      const pending = startAsClaimed(x).then((ok) => {
        done = true;
        return ok;
      });
      await new Promise((r) => setTimeout(r, 300));
      expect(done).toBe(false);
      await other.query("commit");
      expect(await pending).toBe(false);
    } finally {
      await other.end();
    }
    await expectRefused(x.cmd, "link_not_connected");
  });
});

describe("the lease of a started command, and a late result", () => {
  const backdate = (cmd: string, seconds: number) =>
    db.query("update commands set sent_at = now() - make_interval(secs => $2) where id = $1", [cmd, seconds]);
  async function claimedCommand(action = "account.lock") {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user, action);
    await claim(x.clinic);
    return { ...x, cmd };
  }
  const enabled = async (x: { clinic: string; externalId: string }) =>
    (await one<{ enabled: boolean }>("select enabled from identity_accounts where clinic_id = $1 and external_id = $2", [x.clinic, x.externalId])).enabled;

  it("starting renews the lease: time spent waiting in a claimed batch does not count against the work", async () => {
    const x = await claimedCommand();
    // Claimed 110 s ago, behind other commands of the batch; the lease is 120 s.
    await backdate(x.cmd, 110);
    expect(await started(x.cmd)).toBe(true);
    // 15 s later a second connector claims: the command is 125 s from its claim, 15 s from its start.
    await db.query("update commands set sent_at = sent_at - interval '15 seconds', started_at = started_at - interval '15 seconds' where id = $1", [x.cmd]);
    expect(await claim(x.clinic)).toEqual([]);
    expect(await command(x.cmd)).toMatchObject({ status: "sent", result_status: null });
    expect(await result(x.cmd, "succeeded", "account disabled and sign-in sessions revoked")).toBe(true);
  });

  it("the result of the connector that started the command replaces 'interrupted', once, and is audited", async () => {
    const x = await claimedCommand("account.lock");
    expect(await started(x.cmd, { worker: "worker-a" })).toBe(true);
    await expireLease(x.cmd);
    // Another connector's claim finds it overdue.
    expect(await claim(x.clinic)).toEqual([]);
    expect(await command(x.cmd)).toMatchObject({ status: "delivered", result_status: "failed", request: "failed" });
    expect(await enabled(x)).toBe(true);

    // Nobody else can speak for it.
    expect(await resultFrom("worker-b", x.cmd, "succeeded", "forged")).toBe(false);
    expect(await resultFrom(null, x.cmd, "succeeded", "forged")).toBe(false);
    expect(await resultFrom("", x.cmd, "succeeded", "forged")).toBe(false);
    // Only what a started command can end in.
    expect(await resultFrom("worker-a", x.cmd, "simulated", "x")).toBe(false);
    expect(await resultFrom("worker-a", x.cmd, "refused", "x")).toBe(false);

    expect(await resultFrom("worker-a", x.cmd, "succeeded", "account disabled and sign-in sessions revoked")).toBe(true);
    expect(await command(x.cmd)).toEqual({
      status: "delivered",
      result_status: "succeeded",
      result_detail: "account disabled and sign-in sessions revoked",
      started: true,
      request: "completed",
    });
    // The stored account now matches the tenant.
    expect(await enabled(x)).toBe(false);
    expect(await events(x.cmd)).toEqual(["command.sent", "command.started", "command.result", "command.late_result"]);
    expect((await audit(x.cmd)).at(-1)).toEqual({
      actor: "connector",
      event: "command.late_result",
      detail: expect.objectContaining({
        command_id: x.cmd,
        user_id: x.user,
        status: "succeeded",
        replaces: "failed",
        worker: "worker-a",
      }),
    });
    // Once.
    expect(await resultFrom("worker-a", x.cmd, "failed", "again")).toBe(false);
    expect((await command(x.cmd)).result_status).toBe("succeeded");
  });

  it("a late failure replaces the detail and leaves the request failed", async () => {
    const x = await claimedCommand("account.lock");
    await started(x.cmd, { worker: "worker-a" });
    await expireLease(x.cmd);
    await claim(x.clinic);
    const detail = "account disabled, but its sessions could not be revoked (HTTP 429)";
    expect(await resultFrom("worker-a", x.cmd, "failed", detail)).toBe(true);
    expect(await command(x.cmd)).toMatchObject({ status: "delivered", result_status: "failed", result_detail: detail, request: "failed" });
    expect(await enabled(x)).toBe(true);
  });

  it("an ordinary final result cannot be replaced, by anyone", async () => {
    const x = await claimedCommand("account.unlock");
    await started(x.cmd, { worker: "worker-a" });
    expect(await resultFrom("worker-a", x.cmd, "failed", "could not enable the account (HTTP 403)")).toBe(true);
    expect(await resultFrom("worker-a", x.cmd, "succeeded", "second thoughts")).toBe(false);
    expect((await command(x.cmd)).result_status).toBe("failed");

    // Nor one that was refused when it was started.
    const y = await claimedCommand();
    await disconnect(y.clinic);
    expect(await started(y.cmd, { tenant: y.tenantId, account: y.externalId, worker: "worker-a" })).toBe(false);
    expect(await resultFrom("worker-a", y.cmd, "succeeded", "x")).toBe(false);
    expect((await command(y.cmd)).result_status).toBe("refused");
  });
});

// --- The manager's confirmation -----------------------------------------------------

describe("an administrator's sign-in connects nothing until the clinic's manager confirms it", () => {
  type Confirmation = { code_hash: Buffer; attempts: number; tenant_id: string };
  const confirmation = async (clinic: string): Promise<Confirmation | undefined> =>
    (await db.query<Confirmation>("select code_hash, attempts, tenant_id from integration_confirmations where clinic_id = $1", [clinic]))
      .rows[0];
  const pending = (clinic: string) =>
    appCall<{ tenant_id: string; expires_at: string; attempts_left: number } | null>(
      clinic,
      "integration_confirmation($1, 'microsoft365')",
      [clinic],
    );

  it("the sign-in leaves the link unverified and the tenant unreserved, and hands back the clinic and provider to show", async () => {
    const { clinic } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    const before = Date.now();
    const r = await signInVerified(clinic, t, "ABCD2345");
    const names = await one<{ clinic: string; provider: string }>(
      "select c.name as clinic, p.name as provider from clinics c join providers p on p.id = c.provider_id where c.id = $1",
      [clinic],
    );
    expect(r).toEqual({ result: "pending", clinic_name: names.clinic, provider_name: "Cyreva", expires_at: expect.any(String) });
    const life = new Date(r!.expires_at!).getTime() - before;
    expect(life).toBeGreaterThan(9 * 60_000);
    expect(life).toBeLessThanOrEqual(10 * 60_000 + 5000);

    expect(await link(clinic)).toEqual({ status: "unverified", tenant_id: null, unverified_tenant_id: t, verified: false });
    expect(await reservedFor(t)).toBeNull();
    const listed = await connector<{ clinic_id: string }>("select clinic_id from connector_integrations()");
    expect(listed.map((x) => x.clinic_id)).not.toContain(clinic);
    expect(await pending(clinic)).toMatchObject({ tenant_id: t, attempts_left: 5 });
    // Only the hash of the code is kept.
    const row = await confirmation(clinic);
    expect(row!.code_hash.equals(sha("ABCD2345"))).toBe(true);
    expect(JSON.stringify(await db.query("select * from integration_confirmations where clinic_id = $1", [clinic]))).not.toContain("ABCD2345");

    expect(await confirm(clinic, "ABCD2345")).toMatchObject({ result: "connected", tenant_id: t, previous_tenant_id: null });
    expect(await link(clinic)).toEqual({ status: "connected", tenant_id: t, unverified_tenant_id: null, verified: true });
    expect(await reservedFor(t)).toBe(clinic);
    // Used once.
    expect(await confirmation(clinic)).toBeUndefined();
    expect(await pending(clinic)).toBeNull();
    expect(await confirm(clinic, "ABCD2345")).toEqual({ result: "no_pending" });
  });

  it("only a caller scoped to that clinic can confirm: not the provider's technician, not another clinic", async () => {
    const { clinic } = await clinicWithManager();
    const other = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    await signInVerified(clinic, t, "ABCD2345");
    const asProvider = await withScope(db, { providerId: ids.prov }, (c) =>
      c.query<{ r: unknown }>("select integration_confirm($1, 'microsoft365', $2) as r", [clinic, sha("ABCD2345")]),
    );
    expect(asProvider.rows[0]!.r).toBeNull();
    expect(await appCall(other.clinic, "integration_confirm($1, 'microsoft365', $2)", [clinic, sha("ABCD2345")])).toBeNull();
    expect(await appCall(other.clinic, "integration_confirm($1, 'microsoft365', $2)", [other.clinic, sha("ABCD2345")])).toEqual({
      result: "no_pending",
    });
    for (const role of ["cyreva_connector", "cyreva_gateway"]) {
      await expect(as(role, "select integration_confirm($1, 'microsoft365', $2)", [clinic, sha("ABCD2345")])).rejects.toThrow(
        /permission denied/,
      );
    }
    // None of that used up an attempt or connected anything.
    expect((await confirmation(clinic))!.attempts).toBe(0);
    expect((await link(clinic)).status).toBe("unverified");
    expect((await confirm(clinic, "ABCD2345"))!.result).toBe("connected");
  });

  it("a wrong code is counted; the fifth discards the confirmation, and the right code is then too late", async () => {
    const { clinic } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    await signInVerified(clinic, t, "ABCD2345");
    for (const left of [4, 3, 2, 1]) {
      expect(await confirm(clinic, `WRONG${left}`)).toEqual({ result: "wrong_code", tenant_id: t, attempts_left: left });
      expect((await pending(clinic))!.attempts_left).toBe(left);
    }
    expect(await confirm(clinic, "WRONG0")).toEqual({ result: "discarded", tenant_id: t });
    expect(await confirmation(clinic)).toBeUndefined();
    expect(await confirm(clinic, "ABCD2345")).toEqual({ result: "no_pending" });
    expect(await link(clinic)).toEqual({ status: "unverified", tenant_id: null, unverified_tenant_id: t, verified: false });
    expect(await reservedFor(t)).toBeNull();
    // A new sign-in gives a new confirmation with all its attempts.
    await signInVerified(clinic, t, "EFGH6789");
    expect((await pending(clinic))!.attempts_left).toBe(5);
    expect(await confirm(clinic, "ABCD2345")).toMatchObject({ result: "wrong_code", attempts_left: 4 });
    expect((await confirm(clinic, "EFGH6789"))!.result).toBe("connected");
  });

  it("a confirmation lasts ten minutes, and the table refuses a longer one", async () => {
    const { clinic } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    await signInVerified(clinic, t, "ABCD2345");
    await expect(
      db.query("update integration_confirmations set expires_at = created_at + interval '11 minutes' where clinic_id = $1", [clinic]),
    ).rejects.toThrow(/integration_confirmations_short_lived/);
    await db.query(
      "update integration_confirmations set created_at = now() - interval '10 minutes', expires_at = now() - interval '1 second' where clinic_id = $1",
      [clinic],
    );
    expect(await pending(clinic)).toBeNull();
    expect(await confirm(clinic, "ABCD2345")).toEqual({ result: "expired" });
    expect(await confirmation(clinic)).toBeUndefined();
    expect((await link(clinic)).status).toBe("unverified");
  });

  it("a sign-in counts only for a sign-in state of that clinic that was just used, once, and for the consent still waiting", async () => {
    const { clinic } = await clinicWithManager();
    const other = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    await consentReceived(other.clinic, t);
    const call = (c: string, state: Buffer) =>
      appCall<SignInResult | null>(c, "integration_sign_in_verified($1, 'microsoft365', $2, $3, null, 'T')", [c, state, sha("ABCD2345")]);

    // A state nobody issued, another clinic's sign-in state, and a consent state.
    expect(await call(clinic, randomBytes(32))).toEqual({ result: "no_consent" });
    expect(await call(clinic, await usedState(other.clinic, "verify", t))).toEqual({ result: "no_consent" });
    expect(await call(clinic, await usedState(clinic, "consent"))).toEqual({ result: "no_consent" });
    // A sign-in state that was never consumed, and one consumed too long ago.
    const unused = await usedState(clinic, "verify", t);
    await db.query("update integration_consent_states set used_at = null where state_hash = $1", [unused]);
    expect(await call(clinic, unused)).toEqual({ result: "no_consent" });
    const old = await usedState(clinic, "verify", t);
    await db.query("update integration_consent_states set used_at = now() - interval '6 minutes' where state_hash = $1", [old]);
    expect(await call(clinic, old)).toEqual({ result: "no_consent" });
    // A sign-in state for another tenant than the one waiting.
    expect(await call(clinic, await usedState(clinic, "verify", randomUUID()))).toEqual({ result: "no_consent" });
    expect(await confirmation(clinic)).toBeUndefined();

    // The real one works, once.
    const good = await usedState(clinic, "verify", t);
    expect((await call(clinic, good))!.result).toBe("pending");
    expect(await call(clinic, good)).toEqual({ result: "no_consent" });
    // The code's hash must be a SHA-256.
    await expect(
      appCall(clinic, "integration_sign_in_verified($1, 'microsoft365', $2, $3, null, 'T')", [clinic, randomBytes(32), Buffer.from("short")]),
    ).rejects.toThrow(/SHA-256/);
  });

  it("the sign-in and the confirmation must belong to the consent that is waiting: a newer consent, even for the same tenant, breaks the chain", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    // A sign-in started for this consent ...
    const raw = (await signInState(clinic, manager, t)).raw;
    // ... is refused once another consent callback has been recorded, although it names the same tenant.
    await consentReceived(clinic, t);
    expect(await verifyConsume(raw)).toEqual([]);

    // A confirmation that was waiting is discarded by a newer consent, and by a disconnect.
    await signInVerified(clinic, t, "ABCD2345");
    expect(await confirmation(clinic)).toBeDefined();
    await consentReceived(clinic, t);
    expect(await confirmation(clinic)).toBeUndefined();
    expect(await confirm(clinic, "ABCD2345")).toEqual({ result: "no_pending" });

    await signInVerified(clinic, t, "ABCD2345");
    await disconnect(clinic);
    expect(await confirmation(clinic)).toBeUndefined();
    expect(await confirm(clinic, "ABCD2345")).toEqual({ result: "no_pending" });
    expect((await link(clinic)).status).toBe("disconnected");

    // Whoever writes the tables: a confirmation whose consent is not the one waiting connects nothing.
    await consentReceived(clinic, t);
    await signInVerified(clinic, t, "ABCD2345");
    await db.query("update integrations set unverified_state_hash = $2 where clinic_id = $1", [clinic, randomBytes(32)]);
    expect(await confirm(clinic, "ABCD2345")).toEqual({ result: "no_pending" });
    expect((await link(clinic)).tenant_id).toBeNull();
  });

  it("a consent is recorded only for a consent state of that clinic that the callback has just consumed, once", async () => {
    const { clinic } = await clinicWithManager();
    const other = await clinicWithManager();
    const t = randomUUID();
    const record = (c: string, state: Buffer) =>
      appCall<string | null>(c, "integration_consent_received($1, 'microsoft365', $2, $3)", [c, t, state]);
    expect(await record(clinic, randomBytes(32))).toBe("no_state");
    expect(await record(clinic, await usedState(other.clinic))).toBe("no_state");
    const unused = await usedState(clinic);
    await db.query("update integration_consent_states set used_at = null where state_hash = $1", [unused]);
    expect(await record(clinic, unused)).toBe("no_state");
    expect((await db.query("select 1 from integrations where clinic_id = $1", [clinic])).rowCount).toBe(0);
    const good = await usedState(clinic);
    expect(await record(clinic, good)).toBe("recorded");
    expect(await record(clinic, good)).toBe("no_state");
    expect(await waitingConsent(clinic)).toEqual(good);
  });

  it("the answer to a consent callback does not depend on the tenant: unknown, unconsented or another clinic's", async () => {
    const owner = await clinicWithAccount();
    const { clinic } = await clinicWithManager();
    for (const t of [randomUUID(), owner.tenantId]) {
      expect(await consentReceived(clinic, t)).toBe("recorded");
      expect(await link(clinic)).toEqual({ status: "unverified", tenant_id: null, unverified_tenant_id: t, verified: false });
    }
    expect(await reservedFor(owner.tenantId)).toBe(owner.clinic);
  });

  it("nobody but the functions can read or write a pending confirmation", async () => {
    const { clinic } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    await signInVerified(clinic, t, "ABCD2345");
    for (const sql of [
      "select code_hash from integration_confirmations",
      "select 1 from integration_confirmations",
      "update integration_confirmations set attempts = 0",
      "delete from integration_confirmations",
      "insert into integration_confirmations (clinic_id, kind, tenant_id, consent_state_hash, verify_state_hash, code_hash, started_by_kind, started_by_id, expires_at) select clinic_id, kind, tenant_id, consent_state_hash, verify_state_hash, code_hash, started_by_kind, started_by_id, expires_at from integration_confirmations",
      "update integration_consent_states set completed_at = now()",
      "update integrations set unverified_state_hash = null",
    ]) {
      await expect(withScope(db, { clinicId: clinic }, (c) => c.query(sql)), sql).rejects.toThrow(/permission denied/);
    }
    for (const role of ["cyreva_connector", "cyreva_gateway"]) {
      await expect(as(role, "select 1 from integration_confirmations")).rejects.toThrow(/permission denied/);
    }
    const table = await one<{ rls: boolean; policy: string | null; grants: number }>(
      `select c.relrowsecurity as rls,
              (select pg_get_expr(p.polqual, p.polrelid) from pg_policy p where p.polrelid = c.oid and p.polname = 'tenant') as policy,
              (select count(*)::int from aclexplode(c.relacl) a where a.grantee <> c.relowner) as grants
       from pg_class c where c.oid = 'integration_confirmations'::regclass`,
    );
    expect(table).toEqual({ rls: true, policy: "app_can_access(clinic_id)", grants: 0 });
    // The old one-step function is gone: nothing connects a clinic on a sign-in alone.
    expect((await db.query("select 1 from pg_proc where proname = 'integration_verified'")).rowCount).toBe(0);
    const connects = await db.query<{ proname: string }>(
      `select p.proname from pg_proc p where p.pronamespace = 'public'::regnamespace
         and p.prosrc ~ 'status = ''connected''' and p.proname like 'integration%' order by 1`,
    );
    expect(connects.rows.map((r) => r.proname)).toEqual(["integration_confirm"]);
  });
});

describe("a state is good only while the API session that started it is", () => {
  it("a manager's second, live token does not keep alive a state started with a token that was revoked", async () => {
    const { clinic, manager } = await clinicWithManager();
    const first = (await one<{ id: string }>("select id from api_tokens where user_id = $1", [manager])).id;
    await issueApiToken(db, { kind: "manager", userId: manager, clinicId: clinic });
    const second = (await one<{ id: string }>("select id from api_tokens where user_id = $1 and id <> $2", [manager, first])).id;
    const state = async (session: string) => {
      const raw = randomBytes(24).toString("base64url");
      await app(
        clinic,
        `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at)
         values ($1, $2, 'microsoft365', 'manager', $3, $4, now() + interval '10 minutes')`,
        [hashToken(raw), clinic, manager, session],
      );
      return raw;
    };
    const consume = (raw: string) => as("cyreva_app", "select * from integration_consent_consume($1)", [hashToken(raw)]);
    const withFirst = await state(first);
    const withSecond = await state(second);
    const t = randomUUID();
    await consentReceived(clinic, t);
    const signIn = (await signInState(clinic, manager, t, { session: first })).raw;
    await db.query("update api_tokens set revoked_at = now() where id = $1", [first]);
    expect(await consume(withFirst)).toEqual([]);
    expect(await verifyConsume(signIn)).toEqual([]);
    expect((await consume(withSecond)).length).toBe(1);
    // A session of somebody else, or one that does not exist, starts nothing either.
    const other = await clinicWithManager();
    const foreign = (await one<{ id: string }>("select id from api_tokens where user_id = $1", [other.manager])).id;
    expect(await consume(await state(foreign))).toEqual([]);
    expect(await consume(await state(randomUUID()))).toEqual([]);
  });

  it("a state cannot be stored without the session, and the application role gets a session's ID only for a live token", async () => {
    const { clinic, manager } = await clinicWithManager();
    await expect(
      app(
        clinic,
        `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, expires_at)
         values ($1, $2, 'microsoft365', 'manager', $3, now() + interval '10 minutes')`,
        [randomBytes(32), clinic, manager],
      ),
    ).rejects.toThrow(/started_with/);
    const token = await issueApiToken(db, { kind: "manager", userId: manager, clinicId: clinic });
    const idOf = async () => (await as<{ id: string | null }>("cyreva_app", "select integration_starter_token($1) as id", [hashToken(token)]))[0]!.id;
    const row = await one<{ id: string }>("select id from api_tokens where token_hash = $1", [hashToken(token)]);
    expect(await idOf()).toBe(row.id);
    await db.query("update api_tokens set revoked_at = now() where id = $1", [row.id]);
    expect(await idOf()).toBeNull();
    await expect(connector("select integration_starter_token($1)", [hashToken(token)])).rejects.toThrow(/permission denied/);
  });
});

describe("a lock that disabled the account and then failed", () => {
  async function startedLock(action = "account.lock") {
    const x = await clinicWithAccount();
    const cmd = await queue(x.clinic, x.user, action);
    await claim(x.clinic);
    return { ...x, cmd };
  }
  const enabled = async (x: { clinic: string; externalId: string }) =>
    (await one<{ enabled: boolean }>("select enabled from identity_accounts where clinic_id = $1 and external_id = $2", [x.clinic, x.externalId])).enabled;
  const partial = async (cmd: string, status: string, worker: string | null = WORKER) =>
    (await connector<{ ok: boolean }>("select connector_command_result($1, $2, 'account disabled, but its sessions could not be revoked (HTTP 429)', $3, true) as ok", [cmd, status, worker]))[0]!.ok;

  it("is recorded failed, and the stored account is marked disabled, as it is in the tenant", async () => {
    const x = await startedLock();
    expect(await started(x.cmd)).toBe(true);
    expect(await enabled(x)).toBe(true);
    expect(await partial(x.cmd, "failed")).toBe(true);
    expect(await command(x.cmd)).toMatchObject({ status: "delivered", result_status: "failed", request: "failed" });
    expect(await enabled(x)).toBe(false);
    expect((await audit(x.cmd)).at(-1)).toMatchObject({
      event: "command.result",
      detail: { status: "failed", account_disabled: true },
    });
  });

  it("the flag is believed only from a started lock that failed", async () => {
    // Never started: the connector cannot have called Microsoft.
    const a = await startedLock();
    expect(await partial(a.cmd, "failed")).toBe(true);
    expect(await enabled(a)).toBe(true);
    expect((await audit(a.cmd)).at(-1)!.detail).not.toHaveProperty("account_disabled");
    // Another action.
    const b = await startedLock("account.revoke_sessions");
    await started(b.cmd);
    expect(await partial(b.cmd, "failed")).toBe(true);
    expect(await enabled(b)).toBe(true);
    // A refusal or a simulation changed nothing.
    for (const status of ["refused", "simulated"]) {
      const c = await startedLock();
      await started(c.cmd);
      expect(await partial(c.cmd, status)).toBe(true);
      expect(await enabled(c)).toBe(true);
    }
    // Without the flag a failed lock leaves the stored account as it was.
    const d = await startedLock();
    await started(d.cmd);
    expect(await result(d.cmd, "failed", "could not disable the account (HTTP 429)")).toBe(true);
    expect(await enabled(d)).toBe(true);
  });

  it("also when it arrives late, from the connector that started the command", async () => {
    const x = await startedLock();
    await started(x.cmd);
    await expireLease(x.cmd);
    await claim(x.clinic);
    expect((await command(x.cmd)).result_detail).toMatch(/interrupted/);
    expect(await partial(x.cmd, "failed", "someone-else")).toBe(false);
    expect(await enabled(x)).toBe(true);
    expect(await partial(x.cmd, "failed")).toBe(true);
    expect(await enabled(x)).toBe(false);
    expect((await audit(x.cmd)).at(-1)).toMatchObject({ event: "command.late_result", detail: { account_disabled: true } });
  });
});

// --- Lock order ---------------------------------------------------------------------

describe("lock order", () => {
  /**
   * While another session holds the clinic's audit chain lock, the function
   * must be waiting for that lock and hold no row lock on the link yet.
   */
  async function holdsNoRowWhileWaiting(x: { clinic: string; integration: string }, run: () => Promise<unknown>) {
    const holder = new pg.Client({ connectionString: dbUrl });
    await holder.connect();
    try {
      await holder.query("begin");
      await holder.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [x.clinic]);
      let done = false;
      const pending = run().then((r) => {
        done = true;
        return r;
      });
      await new Promise((r) => setTimeout(r, 300));
      expect(done).toBe(false);
      // Fails with "could not obtain lock" if the waiting function already holds the row.
      await holder.query("select 1 from integrations where id = $1 for update nowait", [x.integration]);
      await holder.query("commit");
      await pending;
    } finally {
      await holder.query("rollback").catch(() => {});
      await holder.end();
    }
  }
  /** A second connection, so the holder above is not the one that waits. */
  async function elsewhere<T>(role: string, clinic: string | null, sql: string, params: unknown[]): Promise<T[]> {
    const c = new pg.Client({ connectionString: dbUrl });
    await c.connect();
    try {
      await c.query("begin");
      await c.query(`set local role ${role}`);
      if (clinic) await c.query("select set_config('app.clinic_id', $1, true)", [clinic]);
      const r = await c.query(sql, params);
      await c.query("commit");
      return r.rows as T[];
    } finally {
      await c.end();
    }
  }

  it("storing a sync takes the audit chain lock before the link's row", async () => {
    const x = await clinicWithAccount();
    const batch = JSON.stringify({ accounts: [acct("sara@clinic.test")], mfa_known: true, devices: [] });
    await holdsNoRowWhileWaiting(x, () =>
      elsewhere("cyreva_connector", null, "select connector_store_sync($1, $2, $3::jsonb)", [x.integration, x.tenantId, batch]),
    );
  });

  it("so do a failed sync, a disconnect, a consent and a verification", async () => {
    const x = await clinicWithAccount();
    await holdsNoRowWhileWaiting(x, () =>
      elsewhere("cyreva_connector", null, "select connector_sync_failed($1, $2, 'x')", [x.integration, x.tenantId]),
    );
    const t2 = randomUUID();
    const consentState = await usedState(x.clinic);
    await holdsNoRowWhileWaiting(x, () =>
      elsewhere("cyreva_app", x.clinic, "select integration_consent_received($1, 'microsoft365', $2, $3)", [x.clinic, t2, consentState]),
    );
    expect((await link(x.clinic)).unverified_tenant_id).toBe(t2);
    const signInState = await usedState(x.clinic, "verify", t2);
    await holdsNoRowWhileWaiting(x, () =>
      elsewhere("cyreva_app", x.clinic, "select integration_sign_in_verified($1, 'microsoft365', $2, $3, null, 'T')", [
        x.clinic,
        signInState,
        sha("CODE"),
      ]),
    );
    await holdsNoRowWhileWaiting(x, () =>
      elsewhere("cyreva_app", x.clinic, "select integration_confirm($1, 'microsoft365', $2)", [x.clinic, sha("CODE")]),
    );
    expect((await link(x.clinic)).tenant_id).toBe(t2);
    await holdsNoRowWhileWaiting(x, () =>
      elsewhere("cyreva_app", x.clinic, "select integration_disconnect($1, 'microsoft365')", [x.clinic]),
    );
    expect((await link(x.clinic)).status).toBe("disconnected");
  });
});

// --- Upgrading, and the database encoding ------------------------------------------

const MIGRATIONS = join(dirname(fileURLToPath(import.meta.url)), "..", "migrations");

/** A second database, dropped by the caller. */
async function scratchDatabase(suffix: string, options = "") {
  const name = `${dbName}_${suffix}`;
  await admin.query(`create database ${name} ${options}`);
  const url = new URL(ADMIN_URL!);
  url.pathname = `/${name}`;
  const client = new pg.Client({ connectionString: url.toString() });
  await client.connect();
  return {
    client,
    drop: async () => {
      await client.end();
      await admin.query(`drop database if exists ${name} with (force)`);
    },
  };
}

describe("a sign-in is begun on our own page, in one browser", () => {
  const row = (hash: Buffer) =>
    one<{ used: boolean; begun: boolean; verifier: string | null; nonce: Buffer | null; browser: Buffer | null; life: number }>(
      `select used_at is not null as used, begun_at is not null as begun, code_verifier as verifier, nonce_hash as nonce,
              browser_hash as browser, extract(epoch from expires_at - coalesce(begun_at, created_at))::float8 as life
       from integration_consent_states where state_hash = $1`,
      [hash],
    ) as Promise<{ used: boolean; begun: boolean; verifier: string | null; nonce: Buffer | null; browser: Buffer | null; life: number } | undefined>;
  const startInfo = (start: string) => as("cyreva_app", "select * from integration_sign_in_start($1)", [hashToken(start)]);
  const begin = (start: string, raw: string, browser = randomBytes(32)) =>
    as("cyreva_app", "select * from integration_sign_in_begin($1, $2, $3, $4, $5)", [
      hashToken(start),
      hashToken(raw),
      randomBytes(32),
      randomBytes(32).toString("base64url"),
      browser,
    ]);
  const live = async (raw: string) =>
    (await as<{ l: boolean }>("cyreva_app", "select integration_state_live($1) as l", [hashToken(raw)]))[0]!.l;
  const spend = (raw: string) => as("cyreva_app", "select * from integration_state_spend($1)", [hashToken(raw)]);

  it("the start token names the clinic and provider and opens nothing; 'continue' exchanges it once for a state that lives five minutes", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    const s = await signInState(clinic, manager, t, { begin: false });
    expect(await row(hashToken(s.start))).toMatchObject({ used: false, begun: false, verifier: null, nonce: null, browser: null });
    const names = await one<{ c: string; p: string }>(
      "select cl.name as c, p.name as p from clinics cl join providers p on p.id = cl.provider_id where cl.id = $1",
      [clinic],
    );
    // Reading the names spends nothing, however often.
    for (let i = 0; i < 3; i++) expect(await startInfo(s.start)).toEqual([{ clinic_name: names.c, provider_name: names.p }]);
    expect(await live(s.start)).toBe(true);
    // A start token is not a state: the callback's functions do not know it.
    expect(await verifyConsume(s.start, s.browser)).toEqual([]);
    expect(await spend(s.start)).toEqual([]);
    expect(await row(hashToken(s.start))).toMatchObject({ used: false, begun: false });

    const raw = randomBytes(24).toString("base64url");
    const begun = await begin(s.start, raw, s.browser);
    expect(begun).toMatchObject([{ clinic_id: clinic, kind: "microsoft365", started_by_kind: "manager", started_by_id: manager, tenant_id: t }]);
    // The start token is gone; the row now answers to the state.
    expect(await row(hashToken(s.start))).toBeUndefined();
    expect(await startInfo(s.start)).toEqual([]);
    expect(await live(s.start)).toBe(false);
    expect(await begin(s.start, randomBytes(24).toString("base64url"))).toEqual([]);
    const now = (await row(hashToken(raw)))!;
    expect(now).toMatchObject({ used: false, begun: true });
    expect(now.browser!.equals(s.browser)).toBe(true);
    expect(now.life).toBeCloseTo(300, 3);
    // A begun state cannot be begun again as if it were a start token.
    expect(await begin(raw, randomBytes(24).toString("base64url"))).toEqual([]);
    expect(await live(raw)).toBe(true);
    expect((await verifyConsume(raw, s.browser))[0]).toMatchObject({ outcome: "ok", tenant_id: t });
    expect(await live(raw)).toBe(false);
  });

  it("the table refuses a begun sign-in that lives longer than five minutes, and a start later than fifteen minutes after the link was made", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    const s = await signInState(clinic, manager, t);
    const set = (sql: string) => db.query(`update integration_consent_states set ${sql} where state_hash = $1`, [hashToken(s.raw)]);
    await expect(set("expires_at = begun_at + interval '5 minutes 1 second'")).rejects.toThrow(/integration_consent_states_(begun_)?short_lived/);
    await expect(set("expires_at = created_at + interval '10 minutes'")).rejects.toThrow(/integration_consent_states_begun_short_lived/);
    await expect(
      set("created_at = now() - interval '20 minutes', begun_at = now() - interval '4 minutes', expires_at = now() + interval '1 minute'"),
    ).rejects.toThrow(/integration_consent_states_begun_short_lived/);
    await set("created_at = now() - interval '14 minutes', begun_at = now(), expires_at = now() + interval '5 minutes'");
    // Not begun: fifteen minutes at most, as for a consent state.
    const u = await signInState(clinic, manager, t, { begin: false });
    await expect(
      db.query("update integration_consent_states set expires_at = created_at + interval '16 minutes' where state_hash = $1", [hashToken(u.start)]),
    ).rejects.toThrow(/integration_consent_states_short_lived/);
    // Begun at the end of those fifteen minutes, it still gets its five, and no more.
    await db.query(
      "update integration_consent_states set created_at = now() - interval '14 minutes 50 seconds', expires_at = now() + interval '10 seconds' where state_hash = $1",
      [hashToken(u.start)],
    );
    const raw = randomBytes(24).toString("base64url");
    expect((await begin(u.start, raw)).length).toBe(1);
    expect((await row(hashToken(raw)))!.life).toBeCloseTo(300, 3);
    // And an expired start token begins nothing.
    const late = await signInState(clinic, manager, t, { begin: false });
    await db.query(
      "update integration_consent_states set created_at = now() - interval '16 minutes', expires_at = now() - interval '1 minute' where state_hash = $1",
      [hashToken(late.start)],
    );
    expect(await startInfo(late.start)).toEqual([]);
    expect(await begin(late.start, randomBytes(24).toString("base64url"))).toEqual([]);
  });

  it("nothing begins, and the link is spent, when the starter's session has ended or the consent has been replaced", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    const replaced = await signInState(clinic, manager, t, { begin: false });
    await consentReceived(clinic, t);
    expect(await startInfo(replaced.start)).toEqual([]);
    expect(await begin(replaced.start, randomBytes(24).toString("base64url"))).toEqual([]);
    expect(await row(hashToken(replaced.start))).toMatchObject({ used: true, begun: false, verifier: null });

    const ended = await signInState(clinic, manager, t, { begin: false });
    await db.query("update api_tokens set revoked_at = now() where user_id = $1", [manager]);
    expect(await startInfo(ended.start)).toEqual([]);
    expect(await begin(ended.start, randomBytes(24).toString("base64url"))).toEqual([]);
    expect(await row(hashToken(ended.start))).toMatchObject({ used: true, begun: false, verifier: null });
  });

  it("presented by any browser but the one that began it, the state is spent and neither the verifier nor the nonce hash is handed out", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    for (const presented of [null, randomBytes(32), Buffer.alloc(32)]) {
      const s = await signInState(clinic, manager, t);
      expect(await verifyConsume(s.raw, presented)).toEqual([
        {
          clinic_id: clinic,
          kind: "microsoft365",
          started_by_kind: "manager",
          started_by_id: manager,
          tenant_id: t,
          code_verifier: null,
          nonce_hash: null,
          outcome: "wrong_browser",
        },
      ]);
      expect(await row(hashToken(s.raw))).toMatchObject({ used: true, verifier: null });
      // The right browser, a moment later: too late.
      expect(await verifyConsume(s.raw, s.browser)).toEqual([]);
      // And the sign-in cannot be recorded for a state that was spent that way without its API having the proof;
      // what the function checks is that it was used, so this is the API's promise, kept by the outcome above.
    }
  });

  it("a state can be spent without being read: a consent state or a begun sign-in state, once, and only while its starter's session lives", async () => {
    const { clinic, manager } = await clinicWithManager();
    const t = randomUUID();
    await consentReceived(clinic, t);
    const s = await signInState(clinic, manager, t);
    expect(await spend(s.raw)).toEqual([
      { clinic_id: clinic, kind: "microsoft365", started_by_kind: "manager", started_by_id: manager, purpose: "verify", tenant_id: t },
    ]);
    expect(await row(hashToken(s.raw))).toMatchObject({ used: true, verifier: null });
    expect(await spend(s.raw)).toEqual([]);
    expect(await verifyConsume(s.raw, s.browser)).toEqual([]);

    const consentRaw = randomBytes(24).toString("base64url");
    await app(
      clinic,
      `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at)
       values ($1, $2, 'microsoft365', 'manager', $3, $4, now() + interval '10 minutes')`,
      [hashToken(consentRaw), clinic, manager, await sessionOf(manager)],
    );
    expect(await live(consentRaw)).toBe(true);
    expect(await spend(consentRaw)).toMatchObject([{ clinic_id: clinic, purpose: "consent", tenant_id: null }]);
    expect(await live(consentRaw)).toBe(false);
    expect(await as("cyreva_app", "select * from integration_consent_consume($1)", [hashToken(consentRaw)])).toEqual([]);
    expect(await spend(randomBytes(24).toString("base64url"))).toEqual([]);
    expect(await live(randomBytes(24).toString("base64url"))).toBe(false);

    // Spent all the same, but nobody is named, when the starter's session has ended.
    const gone = await signInState(clinic, manager, t);
    await db.query("update api_tokens set revoked_at = now() where user_id = $1", [manager]);
    expect(await spend(gone.raw)).toEqual([]);
    expect(await row(hashToken(gone.raw))).toMatchObject({ used: true, verifier: null });
  });

  it("only the application role may call these functions", async () => {
    const calls = [
      "select integration_state_live(sha256('x'))",
      "select * from integration_sign_in_start(sha256('x'))",
      "select * from integration_sign_in_begin(sha256('x'), sha256('y'), sha256('n'), repeat('v', 43), sha256('b'))",
      "select * from integration_verify_consume(sha256('x'), sha256('b'))",
      "select * from integration_state_spend(sha256('x'))",
    ];
    for (const sql of calls) {
      await as("cyreva_app", sql);
      for (const role of ["cyreva_connector", "cyreva_gateway"]) {
        await expect(as(role, sql), `${role}: ${sql}`).rejects.toThrow(/permission denied/);
      }
    }
    // Still nothing of a state can be read or changed directly.
    for (const sql of [
      "select browser_hash from integration_consent_states",
      "update integration_consent_states set browser_hash = sha256('mine')",
      "update integration_consent_states set begun_at = now()",
      "update integration_consent_states set state_hash = sha256('mine')",
    ]) {
      await expect(as("cyreva_app", sql), sql).rejects.toThrow(/permission denied/);
    }
  });
});

describe("a pending confirmation ends with the session that started the sign-in", () => {
  it("once the starter's token is revoked or expired, or the starter is no longer an active manager, the confirmation is not shown and the right code discards it", async () => {
    const ends: ((manager: string) => Promise<unknown>)[] = [
      (m) => db.query("update api_tokens set revoked_at = now() where user_id = $1", [m]),
      (m) => db.query("update api_tokens set expires_at = now() - interval '1 second' where user_id = $1", [m]),
      (m) => db.query("update users set status = 'disabled' where id = $1", [m]),
      (m) => db.query("update users set role = 'staff' where id = $1", [m]),
    ];
    for (const end of ends) {
      const { clinic, manager } = await clinicWithManager();
      const t = randomUUID();
      await consentReceived(clinic, t);
      expect((await signInVerified(clinic, t, "ABCD2345"))!.result).toBe("pending");
      const waiting = () => appCall<Record<string, unknown> | null>(clinic, "integration_confirmation($1, 'microsoft365')", [clinic]);
      expect(await waiting()).toMatchObject({ attempts_left: 5 });
      expect(
        (await one<{ w: string }>("select started_with as w from integration_confirmations where clinic_id = $1", [clinic])).w,
      ).toBe(await sessionOf(manager));
      await end(manager);
      expect(await waiting()).toBeNull();
      // A wrong code is not even counted: the answer is the same, and the row is gone.
      expect(await confirm(clinic, "ABCD2345")).toEqual({ result: "starter_session_ended" });
      expect((await db.query("select 1 from integration_confirmations where clinic_id = $1", [clinic])).rowCount).toBe(0);
      expect(await confirm(clinic, "ABCD2345")).toEqual({ result: "no_pending" });
      expect(await link(clinic)).toMatchObject({ status: "unverified", tenant_id: null });
      expect(await reservedFor(t)).toBeNull();
    }
  });

  it("the table keeps the session with the confirmation and refuses a row without one", async () => {
    const { clinic } = await clinicWithManager();
    await expect(
      db.query(
        `insert into integration_confirmations (clinic_id, kind, tenant_id, consent_state_hash, verify_state_hash, code_hash,
                                                started_by_kind, started_by_id, expires_at)
         values ($1, 'microsoft365', gen_random_uuid(), sha256('c'), sha256('v'), sha256('k'), 'manager', 'x', now() + interval '5 minutes')`,
        [clinic],
      ),
    ).rejects.toThrow(/started_with/);
  });
});

describe("losing the race for a tenant", () => {
  it("leaves the clinic's current tenant, and everything synced from it, as it was", async () => {
    const x = await clinicWithManager();
    const y = await clinicWithManager();
    const t1 = randomUUID();
    const t2 = randomUUID();
    await consentReceived(x.clinic, t1);
    expect(await verified(x.clinic, t1)).toMatchObject({ result: "connected" });
    const integration = (await one<{ id: string }>("select id from integrations where clinic_id = $1", [x.clinic])).id;
    const user = await newUser(x.clinic, "one@race.test");
    await sync(integration, t1, {
      accounts: [acct("one@race.test"), acct("two@race.test"), acct("three@race.test")],
      mfa_known: true,
      devices: [dev("pc-1")],
    });
    const synced = async () =>
      one<{ accounts: number; linked: number; devices: number }>(
        `select (select count(*)::int from identity_accounts where clinic_id = $1 and removed_at is null) as accounts,
                (select count(*)::int from identity_accounts where clinic_id = $1 and user_id = $2) as linked,
                (select count(*)::int from managed_devices where clinic_id = $1 and removed_at is null) as devices`,
        [x.clinic, user],
      );
    expect(await synced()).toEqual({ accounts: 3, linked: 1, devices: 1 });

    // Both clinics hold a valid code for the same new tenant.
    await consentReceived(x.clinic, t2);
    expect((await signInVerified(x.clinic, t2, "XCODE"))!.result).toBe("pending");
    await consentReceived(y.clinic, t2);
    expect((await signInVerified(y.clinic, t2, "YCODE"))!.result).toBe("pending");

    // Y confirms in a transaction that stays open ...
    const other = new pg.Client({ connectionString: dbUrl });
    await other.connect();
    // A third connection, as the superuser, to see who waits.
    const watch = new pg.Client({ connectionString: dbUrl });
    await watch.connect();
    let mine: Promise<ConfirmResult>;
    try {
      await other.query("begin");
      await other.query("set local role cyreva_app");
      await other.query("select set_config('app.clinic_id', $1, true)", [y.clinic]);
      const theirs = await other.query<{ r: ConfirmResult }>("select integration_confirm($1, 'microsoft365', $2) as r", [y.clinic, sha("YCODE")]);
      expect(theirs.rows[0]!.r).toMatchObject({ result: "connected" });
      // ... X confirms meanwhile and has to wait for the reservation ...
      mine = confirm(x.clinic, "XCODE");
      let waiting = 0;
      for (let i = 0; i < 100 && waiting === 0; i++) {
        await new Promise((r) => setTimeout(r, 50));
        waiting = (
          await watch.query<{ n: number }>(
            "select count(*)::int as n from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock' and query like '%integration_confirm%' and pid <> pg_backend_pid()",
          )
        ).rows[0]!.n;
      }
      expect(waiting).toBe(1);
      // ... and Y commits first.
      await other.query("commit");
    } finally {
      await other.end();
      await watch.end();
    }
    expect(await mine).toEqual({ result: "tenant_reserved", tenant_id: t2 });
    expect(await reservedFor(t2)).toBe(y.clinic);
    // X is still connected to its tenant, and nothing synced from it was retired.
    expect(await link(x.clinic)).toMatchObject({ status: "connected", tenant_id: t1 });
    expect(await synced()).toEqual({ accounts: 3, linked: 1, devices: 1 });
    // An account command for X's user finds its account.
    const cmd = await queue(x.clinic, user);
    expect((await claim(x.clinic))[0]).toMatchObject({ command_id: cmd, link_tenant: t1 });
    expect((await claim(x.clinic)).length).toBe(0);
  });

  it("a move that does happen still retires what the old tenant synced", async () => {
    const x = await clinicWithManager();
    const t1 = randomUUID();
    const t2 = randomUUID();
    await consentReceived(x.clinic, t1);
    await verified(x.clinic, t1);
    const integration = (await one<{ id: string }>("select id from integrations where clinic_id = $1", [x.clinic])).id;
    await sync(integration, t1, { accounts: [acct("a@move.test")], mfa_known: true, devices: [dev("pc-m")] });
    await consentReceived(x.clinic, t2);
    expect(await verified(x.clinic, t2)).toEqual({ result: "connected", previous_tenant_id: t1 });
    expect(
      await one("select (select count(*)::int from identity_accounts where clinic_id = $1 and removed_at is null) as a, (select count(*)::int from managed_devices where clinic_id = $1 and removed_at is null) as d", [x.clinic]),
    ).toEqual({ a: 0, d: 0 });
  });
});

describe("clinic and provider names are short, plain, single-line text", () => {
  const clean = async (text: string) => (await one<{ c: string }>("select display_name_clean($1) as c", [text])).c;

  it("display_name_clean turns control characters into spaces, removes direction and invisible characters, and cuts at 80", async () => {
    expect(await clean("  Victim Dental\u202E\u2066 (your  own clinic)\n\r\t")).toBe("Victim Dental (your own clinic)");
    expect(await clean("a\u200Bb\u200Fc\u061Cd\uFEFFe\u00ADf\u2028g\u2029h\u0085i\u{E0041}j")).toBe("abcdef g h ij");
    expect(await clean("x".repeat(5000))).toBe("x".repeat(80));
    expect(await clean(`${"y".repeat(79)} z`)).toBe("y".repeat(79));
    expect(await clean("é".repeat(100))).toBe("é".repeat(80));
    expect(await clean("\u202E \n")).toBe("");
    for (const name of ["Clinique dentaire Sainte-Thérèse", "مركز طب الأسنان", "東京デンタルクリニック", "O'Brien <Dental> & Co"]) {
      expect(await clean(name)).toBe(name);
    }
  });

  it("the tables refuse any other name, for every role that can write them", async () => {
    const bad = ["", " ", " x", "x ", "a  b", "x".repeat(81), "a\nb", "a\rb", "a\tb", "a\u202Eb", "a\u202Ab", "a\u2066b", "a\u2069b", "a\u200Bb", "a\u200Eb", "a\uFEFFb", "a\u0085b", "a\u2028b", "a\u007Fb"];
    const clinic = await newClinic("names");
    for (const name of bad) {
      await expect(db.query("insert into providers (name) values ($1)", [name]), JSON.stringify(name)).rejects.toThrow(/providers_name_displayable/);
      await expect(db.query("update providers set name = $1 where id = $2", [name, ids.prov]), JSON.stringify(name)).rejects.toThrow(/providers_name_displayable/);
      await expect(newClinic(name), JSON.stringify(name)).rejects.toThrow(/clinics_name_displayable/);
      await expect(db.query("update clinics set name = $1 where id = $2", [name, clinic]), JSON.stringify(name)).rejects.toThrow(/clinics_name_displayable/);
    }
    for (const name of ["x".repeat(80), "é".repeat(80), "Clinique dentaire Sainte-Thérèse", "מרפאת שיניים"]) {
      await db.query("update clinics set name = $1 where id = $2", [name, clinic]);
    }
    // The sign-in functions hand the names back as stored.
    const names = await one<{ c: string }>("select name as c from clinics where id = $1", [clinic]);
    expect(names.c).toBe("מרפאת שיניים");
  });
});

describe("upgrading a database that already holds account commands", () => {
  it("cancels and audits the account commands queued before the connector existed, and nothing else", async () => {
    const scratch = await scratchDatabase("upgrade");
    const d = scratch.client;
    try {
      // The database as the previous release left it: migrations up to 0006.
      await d.query("create table schema_migrations (name text primary key, applied_at timestamptz not null default now())");
      for (const file of (await readdir(MIGRATIONS)).filter((f) => f.endsWith(".sql") && f < "0007").sort()) {
        await d.query(await readFile(join(MIGRATIONS, file), "utf8"));
        await d.query("insert into schema_migrations (name) values ($1)", [file]);
      }
      const v = async (sql: string, params: unknown[] = []) => (await d.query<{ id: string }>(sql, params)).rows[0]!.id;
      const prov = await v("insert into providers (name) values ('P') returning id");
      const clinic = await v("insert into clinics (provider_id, name, jurisdiction) values ($1, 'C', 'CA-MB') returning id", [prov]);
      const user = await v("insert into users (clinic_id, email, display_name, role) values ($1, 'u@c.test', 'U', 'staff') returning id", [clinic]);
      const device = await v("insert into devices (clinic_id, hostname, platform) values ($1, 'pc', 'windows') returning id", [clinic]);
      const add = async (kind: string, targetId: string, action: string, by: string, status: string, ageDays: number) => {
        const req = await v(
          `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
           values ($1, $2, $3, $4, 't', 'execute', 'test', 'dispatched') returning id`,
          [clinic, action, targetId, by],
        );
        return v(
          `insert into commands (clinic_id, action_request_id, target_kind, target_id, action, status, created_at, delivered_at)
           values ($1, $2, $3, $4, $5, $6, now() - make_interval(days => $7), case when $6 = 'delivered' then now() end)
           returning id`,
          [clinic, req, kind, targetId, action, status, ageDays],
        );
      };
      // Names stored before 0007 had no rule at all.
      const longProv = await v("insert into providers (name) values ($1) returning id", ["P".repeat(300)]);
      const emptyProv = await v("insert into providers (name) values ('\u200B') returning id");
      const trick = await v("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [
        prov,
        "Victim Dental\u202E\u2066 (your own clinic)\n\r\t",
      ]);
      const blank = await v("insert into clinics (provider_id, name, jurisdiction) values ($1, ' \n ', 'US') returning id", [prov]);
      const oldLock = await add("account", user, "account.lock", "manager", "queued", 90);
      const oldRevoke = await add("account", user, "account.revoke_sessions", "ai_operator", "queued", 90);
      const recent = await add("account", user, "account.unlock", "technician", "queued", 0);
      const deviceCmd = await add("device", device, "device.restart", "technician", "queued", 90);
      const doneBefore = await add("device", device, "device.lock", "technician", "delivered", 90);

      const applied = await migrate(d);
      expect(applied[0]).toBe("0007_m365.sql");

      const state = async (cmd: string) =>
        (
          await d.query<{ c: string; r: string }>(
            "select c.status as c, ar.status as r from commands c join action_requests ar on ar.id = c.action_request_id where c.id = $1",
            [cmd],
          )
        ).rows[0];
      // Every account command that was waiting, however recent: none of them was requested with a connector in place.
      for (const cmd of [oldLock, oldRevoke, recent]) expect(await state(cmd), cmd).toEqual({ c: "cancelled", r: "cancelled" });
      expect(await state(deviceCmd)).toEqual({ c: "queued", r: "dispatched" });
      expect(await state(doneBefore)).toEqual({ c: "delivered", r: "dispatched" });
      const audited = await d.query<{ actor: string; detail: Record<string, unknown> }>(
        "select actor, detail from audit_log where clinic_id = $1 and event = 'command.cancelled_by_migration' order by seq",
        [clinic],
      );
      expect(audited.rows.map((r) => r.detail.command_id).sort()).toEqual([oldLock, oldRevoke, recent].sort());
      for (const r of audited.rows) {
        expect(r.actor).toBe("migration");
        expect(r.detail).toMatchObject({ user_id: user, was: "queued", reason: "queued_before_connector" });
      }
      expect((await d.query<{ v: string | null }>("select audit_log_verify($1) as v", [clinic])).rows[0]!.v).toBeNull();

      // Names are brought under the rule; a changed clinic name is audited, an unchanged one is not.
      const name = async (table: string, rowId: string) => (await d.query<{ name: string }>(`select name from ${table} where id = $1`, [rowId])).rows[0]!.name;
      expect(await name("providers", prov)).toBe("P");
      expect(await name("providers", longProv)).toBe("P".repeat(80));
      expect(await name("providers", emptyProv)).toBe("Unnamed provider");
      expect(await name("clinics", clinic)).toBe("C");
      expect(await name("clinics", trick)).toBe("Victim Dental (your own clinic)");
      expect(await name("clinics", blank)).toBe("Unnamed clinic");
      const renamed = await d.query<{ clinic_id: string; actor: string; detail: unknown }>(
        "select clinic_id, actor, detail from audit_log where event = 'clinic.name_normalised_by_migration' order by clinic_id",
      );
      expect(renamed.rows).toEqual(
        [trick, blank].sort().map((c) => ({ clinic_id: c, actor: "migration", detail: { reason: "name_not_displayable" } })),
      );
      for (const c of [trick, blank]) {
        expect((await d.query<{ v: string | null }>("select audit_log_verify($1) as v", [c])).rows[0]!.v).toBeNull();
      }
      await expect(d.query("update clinics set name = $1 where id = $2", ["a\u202Eb", clinic])).rejects.toThrow(/clinics_name_displayable/);

      // A connector started afterwards finds nothing to carry out.
      await d.query("begin");
      await d.query("set local role cyreva_connector");
      const clinics = await d.query("select * from connector_command_clinics()");
      const claimedNow = await d.query("select * from connector_claim_commands($1)", [clinic]);
      await d.query("commit");
      expect(clinics.rows).toEqual([]);
      expect(claimedNow.rows).toEqual([]);
    } finally {
      await scratch.drop();
    }
  });
});

describe("in a database that is not UTF8", () => {
  it("stored reasons and details are the same printable ASCII as in a UTF8 database", async () => {
    const scratch = await scratchDatabase("ascii", "encoding 'SQL_ASCII' template template0 lc_collate 'C' lc_ctype 'C'");
    const d = scratch.client;
    try {
      expect((await d.query<{ e: string }>("select getdatabaseencoding() as e")).rows[0]!.e).toBe("SQL_ASCII");
      await migrate(d);
      const v = async (sql: string, params: unknown[] = []) => (await d.query<{ id: string }>(sql, params)).rows[0]!.id;
      const prov = await v("insert into providers (name) values ('P') returning id");
      const clinic = await v("insert into clinics (provider_id, name, jurisdiction) values ($1, 'C', 'CA-MB') returning id", [prov]);
      // Names: the same characters are refused, matched as their UTF-8 bytes.
      const cleanHere = async (text: string) => (await d.query<{ c: string }>("select display_name_clean($1) as c", [text])).rows[0]!.c;
      expect(await cleanHere("  Victim Dental\u202E\u2066 (your  own clinic)\n\r\t")).toBe("Victim Dental (your own clinic)");
      expect(await cleanHere("a\u200Bb\u200Fc\u061Cd\uFEFFe\u00ADf\u2028g\u2029h\u0085i\u{E0041}j")).toBe("abcdef g h ij");
      expect(await cleanHere("Clinique dentaire Sainte-Thérèse")).toBe("Clinique dentaire Sainte-Thérèse");
      // 80 bytes here, and never half a character.
      expect(await cleanHere("é".repeat(100))).toBe("é".repeat(39));
      await expect(d.query("update clinics set name = $1 where id = $2", ["a\u202Eb", clinic])).rejects.toThrow(/clinics_name_displayable/);
      await d.query("update clinics set name = $1 where id = $2", ["Café Thérèse", clinic]);
      await d.query("update clinics set name = 'C' where id = $1", [clinic]);
      const user = await v("insert into users (clinic_id, email, display_name, role) values ($1, 'u@c.test', 'U', 'staff') returning id", [clinic]);
      const t = randomUUID();
      const integration = await v(
        `insert into integrations (clinic_id, kind, tenant_id, status, consented_at, verified_at)
         values ($1, 'microsoft365', $2, 'connected', now(), now()) returning id`,
        [clinic, t],
      );
      const req = await v(
        `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
         values ($1, 'account.lock', $2, 'technician', 't', 'execute', 'test', 'dispatched') returning id`,
        [clinic, user],
      );
      const cmd = await v(
        "insert into commands (clinic_id, action_request_id, target_kind, target_id, action) values ($1, $2, 'account', $3, 'account.lock') returning id",
        [clinic, req, user],
      );
      await d.query("begin");
      await d.query("set local role cyreva_connector");
      await d.query("select connector_sync_failed($1, $2, $3)", [integration, t, `HTTP 403\nAuthorization_RequestDenied \u00e9 ${"x".repeat(400)}`]);
      await d.query("select * from connector_claim_commands($1)", [clinic]);
      await d.query("select connector_command_result($1, 'failed', $2)", [cmd, `line one\nline two\ttab \u00e9\u{1F600} end ${"y".repeat(600)}`]);
      await d.query("commit");

      const error = (await d.query<{ last_error: string }>("select last_error from integrations where id = $1", [integration])).rows[0]!.last_error;
      expect(error).toMatch(/^HTTP 403\?Authorization_RequestDenied \? x+$/);
      expect(error.length).toBe(256);
      const detail = (await d.query<{ result_detail: string }>("select result_detail from commands where id = $1", [cmd])).rows[0]!.result_detail;
      expect(detail).toMatch(/^[\x20-\x7e]*$/);
      expect(detail.startsWith("line one?line two?tab ?? end yyy")).toBe(true);
      expect(detail.length).toBe(512);
    } finally {
      await scratch.drop();
    }
  });
});

describe("audit chain", () => {
  it("verifies for every clinic after everything above", async () => {
    const clinics = await db.query<{ id: string }>("select id from clinics");
    expect(clinics.rows.length).toBeGreaterThan(20);
    for (const c of clinics.rows) {
      expect((await one<{ v: string | null }>("select audit_log_verify($1) as v", [c.id])).v, c.id).toBeNull();
    }
    const r = await one<{ n: number }>(
      "select count(*)::int as n from audit_log where actor = 'connector'",
    );
    expect(r.n).toBeGreaterThan(40);
  });
});
