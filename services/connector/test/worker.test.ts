/**
 * The connector against a real database (through PgStore, as
 * cyreva_connector) and a fake Microsoft Graph. Nothing here reaches the
 * network.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { migrate } from "@cyreva/db";
import { GLOBAL_ADMINISTRATOR_ROLE, GraphClient, secretCredential, type FetchLike } from "@cyreva/m365";
import { FakeGraph } from "@cyreva/m365/testing";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { PgStore, type Store } from "../src/store.ts";
import { DETAIL, commandBudgetMs, runCommands, safeDetail, syncDue, syncIntegration, type WorkerDeps } from "../src/worker.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_connector_${process.pid}_${Date.now()}`;
// Made up for each run.
const SECRET = `test-${randomBytes(18).toString("base64url")}`;
let admin: pg.Client;
let pool: pg.Pool;
let store: PgStore;
let fake: FakeGraph;
let prov = "";
let logs: { level: string; message: string; fields: Record<string, unknown> }[] = [];

async function q<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T[]> {
  return (await pool.query<T>(sql, params)).rows;
}
const id = async (sql: string, params: unknown[] = []) => (await q<{ id: string }>(sql, params))[0]!.id;

function deps(over: Partial<WorkerDeps> = {}): WorkerDeps {
  return {
    store,
    graph: new GraphClient({
      clientId: "11111111-2222-3333-4444-555555555555",
      credential: secretCredential(SECRET),
      fetch: fake.fetch,
      sleep: async () => {},
    }),
    enforce: false,
    log: (level, message, fields = {}) => logs.push({ level, message, fields }),
    sleep: async () => {},
    ...over,
  };
}
const enforcing = (over: Partial<WorkerDeps> = {}) => deps({ enforce: true, ...over });

interface Fixture {
  clinic: string;
  tenant: string;
  integration: string;
  staff: string; // users.id of sara, an ordinary account
  boss: string; // users.id of the clinic manager, a Global Administrator in the tenant
  unlinked: string; // a user with no account in the tenant
  staffAccount: string;
  bossAccount: string;
}

/** A clinic linked to its own fake tenant and synced once. */
async function linkedClinic(): Promise<Fixture> {
  const n = randomUUID().slice(0, 8);
  const clinic = await id("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [prov, n]);
  const user = (email: string, role: string) =>
    id("insert into users (clinic_id, email, display_name, role) values ($1, $2, $2, $3) returning id", [clinic, email, role]);
  const f: Fixture = {
    clinic,
    tenant: randomUUID(),
    integration: "",
    staff: await user(`sara@${n}.test`, "staff"),
    boss: await user(`boss@${n}.test`, "manager"),
    unlinked: await user(`paper-only@${n}.test`, "staff"),
    staffAccount: randomUUID(),
    bossAccount: randomUUID(),
  };
  f.integration = await id(
    `insert into integrations (clinic_id, kind, tenant_id, status, consented_at, verified_at)
     values ($1, 'microsoft365', $2, 'connected', now(), now()) returning id`,
    [clinic, f.tenant],
  );
  fake.addTenant(f.tenant, {
    users: [
      { id: f.staffAccount, userPrincipalName: `Sara@${n}.test` },
      { id: f.bossAccount, userPrincipalName: `boss@${n}.test` },
      { id: randomUUID(), userPrincipalName: `visitor_gmail.com#EXT#@${n}.test`, userType: "Guest" },
    ],
    roles: new Map([[GLOBAL_ADMINISTRATOR_ROLE, [f.bossAccount]]]),
    mfa: new Map([[f.staffAccount, true], [f.bossAccount, false]]),
    devices: [{ id: randomUUID(), deviceName: "FRONT-1", operatingSystem: "Windows", osVersion: "10.0", complianceState: "compliant", isEncrypted: true }],
  });
  expect(await syncNow(f)).toBe(true);
  fake.calls.length = 0;
  logs = [];
  return f;
}

const integrationOf = async (f: Fixture) => (await store.integrations()).find((i) => i.integrationId === f.integration)!;
const syncNow = async (f: Fixture, d = deps()) => syncIntegration(d, await integrationOf(f));

async function queue(f: Fixture, target: string, action: string, by = "technician"): Promise<string> {
  const req = await id(
    `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
     values ($1, $2, $3, $4, 't', 'execute', 'test', 'dispatched') returning id`,
    [f.clinic, action, target, by],
  );
  return id(
    `insert into commands (clinic_id, action_request_id, target_kind, target_id, action)
     values ($1, $2, 'account', $3, $4) returning id`,
    [f.clinic, req, target, action],
  );
}

const command = async (cmd: string) =>
  (
    await q<{ status: string; result: string | null; detail: string | null; started: boolean; request: string }>(
      `select c.status, c.result_status as result, c.result_detail as detail, c.started_at is not null as started,
              ar.status as request
       from commands c join action_requests ar on ar.id = c.action_request_id where c.id = $1`,
      [cmd],
    )
  )[0]!;
const events = async (cmd: string) =>
  (await q<{ event: string }>("select event from audit_log where detail->>'command_id' = $1 order by seq", [cmd])).map((r) => r.event);
const accounts = (f: Fixture) =>
  q<{ upn: string; is_admin: boolean; mfa: boolean | null; removed: boolean; user_id: string | null; enabled: boolean; user_type: string }>(
    `select user_principal_name as upn, is_admin, mfa_registered as mfa, removed_at is not null as removed, user_id, enabled, user_type
     from identity_accounts where clinic_id = $1 order by lower(user_principal_name) collate "C"`,
    [f.clinic],
  );
const link = async (f: Fixture) =>
  (await q<{ status: string; last_error: string | null }>("select status, last_error from integrations where id = $1", [f.integration]))[0]!;
const expireLease = (cmd: string) => q("update commands set sent_at = now() - interval '1 hour' where id = $1", [cmd]);
const writes = () => fake.writes().map((c) => `${c.method} ${c.path.replace("/v1.0", "")}`);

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
  pool = new pg.Pool({ connectionString: url.toString(), max: 4 });
  store = new PgStore(pool);
  prov = await id("insert into providers (name) values ('Cyreva') returning id");
});

afterAll(async () => {
  await pool?.end();
  await admin?.query(`drop database if exists ${dbName}`);
  await admin?.end();
});

beforeEach(() => {
  fake = new FakeGraph();
  logs = [];
});

describe("sync", () => {
  it("stores accounts with admin and MFA state, links them to users, and stores Intune devices", async () => {
    const f = await linkedClinic();
    const n = (await accounts(f)).map((a) => ({ ...a, upn: a.upn.split("@")[0] }));
    expect(n).toEqual([
      { upn: "boss", is_admin: true, mfa: false, removed: false, user_id: f.boss, enabled: true, user_type: "member" },
      { upn: "Sara", is_admin: false, mfa: true, removed: false, user_id: f.staff, enabled: true, user_type: "member" },
      { upn: "visitor_gmail.com#EXT#", is_admin: false, mfa: null, removed: false, user_id: null, enabled: true, user_type: "guest" },
    ]);
    const devices = await q("select name, os, compliance_state, encrypted from managed_devices where clinic_id = $1", [f.clinic]);
    expect(devices).toEqual([{ name: "FRONT-1", os: "Windows", compliance_state: "compliant", encrypted: true }]);
    // Sync does not make the tenant's administrator anything in our users table, or add anyone.
    expect(await q("select role from users where clinic_id = $1 order by email", [f.clinic])).toEqual([
      { role: "manager" }, { role: "staff" }, { role: "staff" },
    ]);
  });

  it("makes no request that could change the tenant", async () => {
    const f = await linkedClinic();
    await syncNow(f);
    expect(fake.calls.length).toBeGreaterThan(5);
    expect(fake.writes()).toEqual([]);
  });

  it("marks an account removed when the tenant no longer returns it", async () => {
    const f = await linkedClinic();
    const t = fake.tenants.get(f.tenant)!;
    t.users = t.users.filter((u) => u.id !== f.staffAccount);
    expect(await syncNow(f)).toBe(true);
    const sara = (await accounts(f)).find((a) => a.upn.startsWith("Sara"))!;
    expect(sara).toMatchObject({ removed: true, user_id: null });
    expect((await accounts(f)).length).toBe(3);
  });

  it("a tenant without the MFA report or Intune still syncs; those are stored as unknown", async () => {
    const f = await linkedClinic();
    const t = fake.tenants.get(f.tenant)!;
    t.mfa = "forbidden";
    t.devices = "forbidden";
    expect(await syncNow(f)).toBe(true);
    expect(await link(f)).toEqual({ status: "connected", last_error: null });
    expect((await accounts(f)).map((a) => a.mfa)).toEqual([null, null, null]);
    // The devices stored by the earlier sync are neither deleted nor marked removed.
    expect(await q("select removed_at from managed_devices where clinic_id = $1", [f.clinic])).toEqual([{ removed_at: null }]);
    const audit = await q<{ detail: Record<string, unknown> }>(
      "select detail from audit_log where clinic_id = $1 and event = 'integration.synced' order by seq desc limit 1",
      [f.clinic],
    );
    expect(audit[0]!.detail).toMatchObject({ accounts: 3, mfa_known: false, devices_known: false });
  });

  it("a failed read is recorded as an error with a short reason and changes no stored data", async () => {
    const f = await linkedClinic();
    const before = await accounts(f);
    fake.intercept = (c) =>
      c.path === "/v1.0/users" ? { status: 403, body: { error: { code: "Authorization_RequestDenied", message: "FAKE-BODY-TEXT" } } } : undefined;
    expect(await syncNow(f)).toBe(false);
    expect(await link(f)).toEqual({ status: "error", last_error: "HTTP 403 Authorization_RequestDenied" });
    expect(await accounts(f)).toEqual(before);
    const audit = await q<{ event: string; detail: unknown }>(
      "select event, detail from audit_log where clinic_id = $1 order by seq desc limit 1",
      [f.clinic],
    );
    expect(audit[0]).toEqual({
      event: "integration.sync_failed",
      detail: { integration_id: f.integration, error: "HTTP 403 Authorization_RequestDenied" },
    });
    // It is tried again, and a good sync clears the error.
    fake.intercept = undefined;
    expect((await store.integrations()).map((i) => i.integrationId)).toContain(f.integration);
    expect(await syncNow(f)).toBe(true);
    expect(await link(f)).toEqual({ status: "connected", last_error: null });
  });

  it("an empty user list is a failed read: nobody is marked removed", async () => {
    const f = await linkedClinic();
    fake.tenants.get(f.tenant)!.users = [];
    expect(await syncNow(f)).toBe(false);
    expect(await link(f)).toEqual({ status: "error", last_error: "no users returned" });
    expect((await accounts(f)).every((a) => !a.removed)).toBe(true);
  });

  it("a failure to read the administrator roles fails the sync rather than clearing the admin flags", async () => {
    const f = await linkedClinic();
    fake.intercept = (c) => (c.path.includes("directoryRoles") ? { status: 500 } : undefined);
    expect(await syncNow(f)).toBe(false);
    expect((await accounts(f)).find((a) => a.user_id === f.boss)!.is_admin).toBe(true);
  });

  it("waits out throttling and then stores the sync", async () => {
    const f = await linkedClinic();
    let throttled = 0;
    fake.intercept = (c) => (c.path === "/v1.0/users" && throttled < 2 && ++throttled ? { status: 429, headers: { "retry-after": "1" } } : undefined);
    expect(await syncNow(f)).toBe(true);
    expect(throttled).toBe(2);
  });

  it("each clinic is read with its own tenant's token and stored under its own clinic", async () => {
    const a = await linkedClinic();
    const b = await linkedClinic();
    const beforeB = await q("select * from identity_accounts where clinic_id = $1 order by id", [b.clinic]);
    await syncNow(a);
    const graphCalls = fake.calls.filter((c) => c.host === "graph.microsoft.com");
    expect(new Set(graphCalls.map((c) => c.tenant))).toEqual(new Set([a.tenant]));
    expect(fake.tokenRequests().every((c) => c.path.startsWith(`/${a.tenant}/`))).toBe(true);
    expect(await q("select * from identity_accounts where clinic_id = $1 order by id", [b.clinic])).toEqual(beforeB);
    const upnsA = (await accounts(a)).map((x) => x.upn.split("@")[1]);
    const upnsB = (await accounts(b)).map((x) => x.upn.split("@")[1]);
    expect(new Set(upnsA).size).toBe(1);
    expect(upnsA[0]).not.toBe(upnsB[0]);
  });

  it("discards what it read if the clinic disconnected while the sync ran", async () => {
    const f = await linkedClinic();
    const stale = await integrationOf(f);
    await q("update integrations set status = 'disconnected' where id = $1", [f.integration]);
    await q("update identity_accounts set removed_at = now(), user_id = null where clinic_id = $1", [f.clinic]);
    expect(await syncIntegration(deps(), stale)).toBe(false);
    expect((await accounts(f)).every((a) => a.removed)).toBe(true);
    expect(logs.some((l) => /link changed/.test(l.message))).toBe(true);
  });

  it("syncs only links that are due, and waits before retrying a failed one", async () => {
    const f = await linkedClinic();
    let now = Date.now();
    const schedule = { intervalMs: 900_000, retryMs: 300_000, attempts: new Map<string, number>() };
    const only = (d: WorkerDeps): WorkerDeps => ({
      ...d,
      now: () => now,
      store: { ...wrap(store), integrations: async () => (await store.integrations()).filter((i) => i.integrationId === f.integration) },
    });
    expect(await syncDue(only(deps()), schedule)).toBe(0); // synced moments ago
    now += 899_000;
    expect(await syncDue(only(deps()), schedule)).toBe(0);
    now += 2_000;
    fake.intercept = (c) => (c.path === "/v1.0/users" ? { status: 500 } : undefined);
    expect(await syncDue(only(deps()), schedule)).toBe(0); // due, tried, failed
    const tried = fake.calls.length;
    expect(tried).toBeGreaterThan(0);
    fake.intercept = undefined;
    now += 299_000;
    expect(await syncDue(only(deps()), schedule)).toBe(0); // too soon after the failure
    expect(fake.calls.length).toBe(tried);
    now += 2_000;
    expect(await syncDue(only(deps()), schedule)).toBe(1);
  });

  it("logs counts and reasons, never names, addresses, tokens or the credential", async () => {
    const f = await linkedClinic();
    await syncNow(f);
    fake.intercept = (c) => (c.path === "/v1.0/users" ? { status: 403, body: { error: { code: "Authorization_RequestDenied", message: "FAKE-BODY-TEXT" } } } : undefined);
    await syncNow(f);
    const text = JSON.stringify(logs);
    expect(logs.length).toBeGreaterThan(1);
    expect(text).not.toMatch(/\.test|Sara|boss|fake-access-token|FAKE-BODY-TEXT|FRONT-1/);
    expect(text).not.toContain(SECRET);
  });
});

/** A Store that passes everything through, for tests that override one call. */
function wrap(s: Store): Store {
  return {
    integrations: () => s.integrations(),
    storeSync: (i, b) => s.storeSync(i, b),
    syncFailed: (i, e) => s.syncFailed(i, e),
    commandClinics: () => s.commandClinics(),
    claimCommands: (c) => s.claimCommands(c),
    commandStarted: (c) => s.commandStarted(c),
    commandResult: (c, st, d) => s.commandResult(c, st, d),
  };
}

describe("observe mode (the default)", () => {
  it.each(["account.lock", "account.unlock", "account.revoke_sessions"])(
    "%s is reported simulated and no write endpoint is called",
    async (action) => {
      const f = await linkedClinic();
      const cmd = await queue(f, f.staff, action);
      expect(await runCommands(deps())).toBe(1);
      expect(await command(cmd)).toEqual({
        status: "delivered",
        result: "simulated",
        detail: "observe mode: nothing was changed",
        started: false,
        request: "dispatched",
      });
      expect(fake.writes()).toEqual([]);
      expect(fake.calls).toEqual([]); // observe mode decides from what the last sync stored
      expect(await events(cmd)).toEqual(["command.sent", "command.result"]);
    },
  );

  it("a WorkerDeps without enforce set to true does not act", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.lock");
    await runCommands(deps({ enforce: false }));
    expect((await command(cmd)).result).toBe("simulated");
    expect(fake.tenants.get(f.tenant)!.users.find((u) => u.id === f.staffAccount)!.accountEnabled).toBeUndefined();
  });
});

describe("enforce mode", () => {
  it("account.lock disables the account and revokes its sessions, after recording the start", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.lock");
    const startedAtWrite: boolean[] = [];
    const spy: FetchLike = async (url, init) => {
      if (init.method !== "GET" && url.startsWith("https://graph.microsoft.com/")) {
        // Read through another connection: the start must already be committed.
        startedAtWrite.push((await command(cmd)).started);
      }
      return fake.fetch(url, init);
    };
    const graph = new GraphClient({ clientId: randomUUID(), credential: secretCredential(SECRET), fetch: spy });
    expect(await runCommands(enforcing({ graph }))).toBe(1);
    expect(writes()).toEqual([`PATCH /users/${f.staffAccount}`, `POST /users/${f.staffAccount}/revokeSignInSessions`]);
    expect(startedAtWrite).toEqual([true, true]);
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result: "succeeded",
      detail: "account disabled and sign-in sessions revoked",
      started: true,
      request: "completed",
    });
    expect(await events(cmd)).toEqual(["command.sent", "command.started", "command.result"]);
    expect((await accounts(f)).find((a) => a.user_id === f.staff)!.enabled).toBe(false);
    // Only that clinic's tenant was called.
    expect(new Set(fake.calls.filter((c) => c.host === "graph.microsoft.com").map((c) => c.tenant))).toEqual(new Set([f.tenant]));
  });

  it("account.unlock and account.revoke_sessions call their one endpoint", async () => {
    const f = await linkedClinic();
    const unlock = await queue(f, f.staff, "account.unlock");
    const revoke = await queue(f, f.staff, "account.revoke_sessions");
    expect(await runCommands(enforcing())).toBe(2);
    expect(writes()).toEqual([`PATCH /users/${f.staffAccount}`, `POST /users/${f.staffAccount}/revokeSignInSessions`]);
    expect((await command(unlock)).detail).toBe("account enabled");
    expect((await command(revoke)).detail).toBe("sign-in sessions revoked");
  });

  it.each(["account.reset_password", "account.delete", "account.disable_extended", "account.offboard_permanent"])(
    "%s is refused: not built",
    async (action) => {
      const f = await linkedClinic();
      const cmd = await queue(f, f.staff, action);
      await runCommands(enforcing());
      expect(await command(cmd)).toMatchObject({
        result: "refused",
        detail: "not supported by this connector version",
        started: false,
        request: "failed",
      });
      expect(fake.calls).toEqual([]);
    },
  );
});

describe("never lock a clinic out of its own tenant", () => {
  it.each([false, true])("refuses to lock a privileged administrator (enforce: %s)", async (enforce) => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.boss, "account.lock");
    await runCommands(deps({ enforce }));
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result: "refused",
      detail: DETAIL.admin,
      started: false,
      request: "failed",
    });
    expect((await command(cmd)).detail).toMatch(/privileged directory role.*not locked.*locked out of its own tenant/);
    expect(fake.calls).toEqual([]);
  });

  it("asks the tenant again before locking, and refuses an account made administrator since the last sync", async () => {
    const f = await linkedClinic();
    fake.tenants.get(f.tenant)!.roles.set(GLOBAL_ADMINISTRATOR_ROLE, [f.bossAccount, f.staffAccount]);
    const cmd = await queue(f, f.staff, "account.lock");
    await runCommands(enforcing());
    expect(await command(cmd)).toMatchObject({ result: "refused", detail: DETAIL.admin, started: false });
    expect(fake.calls.some((c) => c.path.includes("directoryRoles"))).toBe(true);
    expect(fake.writes()).toEqual([]);
  });

  it("does not lock when the administrator check cannot be made", async () => {
    const f = await linkedClinic();
    fake.intercept = (c) => (c.path.includes("directoryRoles") ? { status: 503, headers: { "retry-after": "0" } } : undefined);
    const cmd = await queue(f, f.staff, "account.lock");
    await runCommands(enforcing());
    expect(await command(cmd)).toMatchObject({
      result: "failed",
      detail: "could not confirm that the account is not an administrator (HTTP 503); not locked",
      started: false,
    });
    expect(fake.writes()).toEqual([]);
  });

  it("an administrator's sessions can still be revoked and the account unlocked", async () => {
    const f = await linkedClinic();
    await queue(f, f.boss, "account.revoke_sessions");
    await queue(f, f.boss, "account.unlock");
    await runCommands(enforcing());
    expect(writes()).toEqual([`POST /users/${f.bossAccount}/revokeSignInSessions`, `PATCH /users/${f.bossAccount}`]);
  });
});

describe("refusals that need no call to Microsoft", () => {
  it("the user has no linked account", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.unlinked, "account.lock");
    await runCommands(enforcing());
    expect(await command(cmd)).toMatchObject({ result: "refused", detail: DETAIL.noAccount, started: false, request: "failed" });
    expect(fake.calls).toEqual([]);
  });

  it.each(["disconnected", "error", "pending"])("the clinic's link is %s", async (status) => {
    const f = await linkedClinic();
    await q("update integrations set status = $2 where id = $1", [f.integration, status]);
    const cmd = await queue(f, f.staff, "account.lock");
    await runCommands(enforcing());
    expect(await command(cmd)).toMatchObject({ result: "refused", detail: DETAIL.notConnected, started: false });
    expect(fake.calls).toEqual([]);
  });

  it("the clinic has no link at all", async () => {
    const clinic = await id("insert into clinics (provider_id, name, jurisdiction) values ($1, 'bare', 'CA-MB') returning id", [prov]);
    const user = await id("insert into users (clinic_id, email, display_name, role) values ($1, 'u@bare.test', 'u', 'staff') returning id", [clinic]);
    const cmd = await queue({ clinic } as Fixture, user, "account.revoke_sessions");
    await runCommands(enforcing());
    expect(await command(cmd)).toMatchObject({ result: "refused", detail: DETAIL.notConnected });
    expect(fake.calls).toEqual([]);
  });

  it("an account of clinic A is never acted on for a command in clinic B", async () => {
    const a = await linkedClinic();
    const b = await linkedClinic();
    // B's user has no account in B's tenant; A's tenant has plenty.
    const cmd = await queue(b, b.unlinked, "account.lock");
    await runCommands(enforcing());
    expect((await command(cmd)).detail).toBe(DETAIL.noAccount);
    expect(fake.calls.filter((c) => c.tenant === a.tenant)).toEqual([]);
  });
});

describe("at most once", () => {
  it("a second pass does not run a finished command again", async () => {
    const f = await linkedClinic();
    await queue(f, f.staff, "account.revoke_sessions");
    await runCommands(enforcing());
    await runCommands(enforcing());
    expect(writes().length).toBe(1);
  });

  it("a command that was started and never finished is reported failed and not run again", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.revoke_sessions");
    // The process dies after calling Graph and before recording the result.
    const dying: Store = { ...wrap(store), commandResult: async () => { throw new Error("connection lost"); } };
    await runCommands(enforcing({ store: dying }));
    expect(writes().length).toBe(1);
    expect(await command(cmd)).toMatchObject({ status: "sent", started: true, result: null });

    // Within the lease nothing happens; after it the command is failed, not repeated.
    expect(await runCommands(enforcing())).toBe(0);
    expect((await command(cmd)).result).toBeNull();
    await expireLease(cmd);
    expect(await runCommands(enforcing())).toBe(0);
    expect(writes().length).toBe(1);
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result: "failed",
      detail: "interrupted before completion; not run again",
      started: true,
      request: "failed",
    });
  });

  it("does not call Microsoft when the start cannot be recorded", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.revoke_sessions");
    const down: Store = { ...wrap(store), commandStarted: async () => { throw new Error("connection lost"); } };
    await runCommands(enforcing({ store: down }));
    expect(fake.writes()).toEqual([]);
    expect(await command(cmd)).toMatchObject({ status: "sent", started: false, result: null });
    // Never started, so after the lease it is claimed and run normally.
    await expireLease(cmd);
    await runCommands(enforcing());
    expect(writes().length).toBe(1);
    expect((await command(cmd)).result).toBe("succeeded");
  });

  it("does not act on a command another connector has already started", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.revoke_sessions");
    const racing: Store = {
      ...wrap(store),
      claimCommands: async (c) => {
        const claimed = await store.claimCommands(c);
        for (const x of claimed) expect(await store.commandStarted(x)).toBe(true); // the other connector
        return claimed;
      },
    };
    expect(await runCommands(enforcing({ store: racing }))).toBe(0);
    expect(fake.writes()).toEqual([]);
    expect((await command(cmd)).result).toBeNull();
  });

  it("a timed-out write is reported failed with the outcome unknown, and is not repeated", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.revoke_sessions");
    let posts = 0;
    const hang: FetchLike = (url, init) => {
      if (init.method !== "POST" || !url.startsWith("https://graph.microsoft.com/")) return fake.fetch(url, init);
      posts++;
      return new Promise((_r, rej) => init.signal.addEventListener("abort", () => rej(init.signal.reason)));
    };
    const graph = new GraphClient({ clientId: randomUUID(), credential: secretCredential(SECRET), fetch: hang, timeoutMs: 40 });
    await runCommands(enforcing({ graph }));
    expect(posts).toBe(1);
    expect(await command(cmd)).toMatchObject({
      result: "failed",
      detail: "could not revoke sessions (timed out; whether it took effect is unknown)",
      request: "failed",
    });
    await expireLease(cmd);
    await runCommands(enforcing({ graph }));
    expect(posts).toBe(1);
  });
});

describe("kill switch", () => {
  it("cancels AI-requested account commands at claim time; a person's still run", async () => {
    const f = await linkedClinic();
    const ai = await queue(f, f.staff, "account.lock", "ai_operator");
    const person = await queue(f, f.staff, "account.revoke_sessions", "manager");
    await q("update clinics set ai_kill_switch = true where id = $1", [f.clinic]);
    expect(await runCommands(enforcing())).toBe(1);
    expect(await command(ai)).toMatchObject({ status: "cancelled", result: null, started: false, request: "cancelled" });
    expect(await events(ai)).toEqual(["command.cancelled_by_kill_switch"]);
    expect((await command(person)).result).toBe("succeeded");
    expect(writes()).toEqual([`POST /users/${f.staffAccount}/revokeSignInSessions`]);
  });

  it("the global switch cancels them too", async () => {
    const f = await linkedClinic();
    const ai = await queue(f, f.staff, "account.lock", "ai_operator");
    await q("update platform_settings set ai_kill_switch = true");
    try {
      await runCommands(enforcing());
    } finally {
      await q("update platform_settings set ai_kill_switch = false");
    }
    expect((await command(ai)).status).toBe("cancelled");
    expect(fake.writes()).toEqual([]);
    const detail = await q<{ reason: string }>(
      "select detail->>'reason' as reason from audit_log where detail->>'command_id' = $1",
      [ai],
    );
    expect(detail).toEqual([{ reason: "global_switch_on" }]);
  });

  it("a switch turned on after the claim still stops the command before any write", async () => {
    const f = await linkedClinic();
    const ai = await queue(f, f.staff, "account.revoke_sessions", "ai_operator");
    const late: Store = {
      ...wrap(store),
      claimCommands: async (c) => {
        const claimed = await store.claimCommands(c);
        await q("update clinics set ai_kill_switch = true where id = $1", [c]);
        return claimed;
      },
    };
    expect(await runCommands(enforcing({ store: late }))).toBe(0);
    expect(fake.writes()).toEqual([]);
    expect(await command(ai)).toMatchObject({ status: "cancelled", started: false, request: "cancelled" });
  });

  it("without a switch an AI-requested command runs", async () => {
    const f = await linkedClinic();
    const ai = await queue(f, f.staff, "account.revoke_sessions", "ai_operator");
    await runCommands(enforcing());
    expect((await command(ai)).result).toBe("succeeded");
  });
});

describe("result detail", () => {
  it("a Graph failure is reported by status and error code, never by its body", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.unlock");
    fake.intercept = (c) =>
      c.method === "PATCH"
        ? { status: 403, body: { error: { code: "Authorization_RequestDenied", message: "FAKE-BODY-TEXT Insufficient privileges \u00e9" } } }
        : undefined;
    await runCommands(enforcing());
    const row = await command(cmd);
    expect(row).toMatchObject({ result: "failed", detail: "could not enable the account (HTTP 403 Authorization_RequestDenied)", request: "failed" });
    const audit = JSON.stringify(await q("select detail from audit_log where clinic_id = $1", [f.clinic]));
    expect(audit + JSON.stringify(logs)).not.toMatch(/FAKE-BODY-TEXT|fake-access-token|Insufficient/);
    expect(audit + JSON.stringify(logs)).not.toContain(SECRET);
  });

  it("every stored detail is short printable ASCII", async () => {
    const rows = await q<{ d: string }>("select result_detail as d from commands where result_detail is not null");
    expect(rows.length).toBeGreaterThan(20);
    for (const r of rows) {
      expect(r.d).toMatch(/^[\x20-\x7e]*$/);
      expect(r.d.length).toBeLessThanOrEqual(512);
    }
  });

  it("safeDetail removes anything that is not printable ASCII, token-like runs, and the excess", () => {
    expect(safeDetail("ok")).toBe("ok");
    expect(safeDetail("a\nb\tc\u0000d \u00e9 \u{1F600}")).toBe("a?b?c?d ? ??");
    const jwt = `eyJhbGciOiJSUzI1NiJ9.${"a".repeat(60)}.${"b".repeat(40)}`;
    expect(safeDetail(`failed: Bearer ${jwt} was rejected`)).toBe("failed: Bearer [removed] was rejected");
    expect(safeDetail("word ".repeat(200)).length).toBe(512);
    expect(safeDetail(DETAIL.admin)).toBe(DETAIL.admin);
  });
});

describe("a command has a deadline well inside its lease", () => {
  /** A connector whose Graph client and worker share one clock that only sleeping moves. */
  function timed(over: Partial<WorkerDeps> = {}, onSleep: (ms: number) => Promise<void> = async () => {}) {
    const t = { now: Date.parse("2026-12-24T10:00:00Z"), slept: [] as number[] };
    const graph = new GraphClient({
      clientId: randomUUID(),
      credential: secretCredential(SECRET),
      fetch: fake.fetch,
      now: () => t.now,
      sleep: async (ms) => {
        t.slept.push(ms);
        t.now += ms;
        await onSleep(ms);
      },
    });
    fake.now = () => t.now;
    return { t, d: enforcing({ graph, now: () => t.now, ...over }) };
  }
  const throttleWrites = (method?: string) => {
    fake.intercept = (c) =>
      c.host === "graph.microsoft.com" && c.method !== "GET" && (method === undefined || c.method === method)
        ? { status: 429, headers: { "Retry-After": "30" } }
        : undefined;
  };

  it("the budget is 60 seconds, and never more than half the lease the claim reported", () => {
    expect(commandBudgetMs({}, { leaseSeconds: 120 })).toBe(60_000);
    expect(commandBudgetMs({}, { leaseSeconds: 600 })).toBe(60_000);
    expect(commandBudgetMs({}, { leaseSeconds: 40 })).toBe(20_000);
    expect(commandBudgetMs({ commandBudgetMs: 600_000 }, { leaseSeconds: 120 })).toBe(60_000);
    expect(commandBudgetMs({ commandBudgetMs: 5000 }, { leaseSeconds: 120 })).toBe(5000);
  });

  it("a lock throttled at every attempt is given up inside the budget and reported as it is", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.lock");
    throttleWrites();
    const { t, d } = timed();
    const began = t.now;
    expect(await runCommands(d)).toBe(1);
    // 180 s of waiting before this was fixed; the lease is 120 s.
    expect(t.now - began).toBeLessThanOrEqual(60_000);
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result: "failed",
      detail: "could not disable the account (HTTP 429)",
      started: true,
      request: "failed",
    });
    // True to the tenant: nothing was changed there, and the stored account says the same.
    expect(fake.tenants.get(f.tenant)!.users.find((u) => u.id === f.staffAccount)!.accountEnabled ?? true).toBe(true);
    expect((await accounts(f)).find((a) => a.user_id === f.staff)!.enabled).toBe(true);
    expect(logs.some((l) => l.message === "command result not accepted")).toBe(false);
  });

  it("a lock whose session revocation is throttled away is reported failed, and the stored account is disabled like the tenant's", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.lock");
    // The PATCH that disables the account works; revokeSignInSessions (a POST) is throttled until the budget is spent.
    throttleWrites("POST");
    const { d } = timed();
    expect(await runCommands(d)).toBe(1);
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result: "failed",
      detail: "account disabled, but its sessions could not be revoked (HTTP 429)",
      started: true,
      request: "failed",
    });
    // The tenant's account is disabled, and the stored one says so at once, not at the next sync.
    expect(fake.tenants.get(f.tenant)!.users.find((u) => u.id === f.staffAccount)!.accountEnabled).toBe(false);
    expect((await accounts(f)).find((a) => a.user_id === f.staff)!.enabled).toBe(false);
    const last = (await q<{ detail: Record<string, unknown> }>("select detail from audit_log where detail->>'command_id' = $1 order by seq desc limit 1", [cmd]))[0]!;
    expect(last.detail).toMatchObject({ status: "failed", account_disabled: true });
    // Nobody else's account was touched.
    expect((await accounts(f)).filter((a) => !a.enabled).length).toBe(1);
  });

  it("with a second connector running, a throttled lock is never recorded as interrupted", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.lock");
    // The disable goes through at once; the session revocation is throttled for ever.
    throttleWrites("POST");
    const other = enforcing({ store: new PgStore(pool) });
    let elapsed = 0;
    const { d } = timed({}, async (ms) => {
      // Time passes for the database too, and the second connector keeps claiming.
      elapsed += ms;
      await q(
        `update commands set sent_at = sent_at - make_interval(secs => $2), started_at = started_at - make_interval(secs => $2)
         where id = $1`,
        [cmd, ms / 1000],
      );
      await runCommands(other);
    });
    expect(await runCommands(d)).toBe(1);
    expect(elapsed).toBeLessThanOrEqual(60_000);
    // One more claim after the first connector has finished.
    await runCommands(other);
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result: "failed",
      detail: "account disabled, but its sessions could not be revoked (HTTP 429)",
      started: true,
      request: "failed",
    });
    expect(await events(cmd)).toEqual(["command.sent", "command.started", "command.result"]);
    expect(logs.some((l) => l.message === "command result not accepted")).toBe(false);
  });

  it("the administrator check before a lock has the same budget, and a lock is not started without it", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.lock");
    fake.intercept = (c) =>
      c.path.includes("/directoryRoles") ? { status: 429, headers: { "Retry-After": "30" } } : undefined;
    const { t, d } = timed();
    const began = t.now;
    await runCommands(d);
    expect(t.now - began).toBeLessThanOrEqual(60_000);
    expect(await command(cmd)).toMatchObject({ result: "failed", started: false });
    expect((await command(cmd)).detail).toBe("could not confirm that the account is not an administrator (HTTP 429); not locked");
    expect(fake.writes()).toEqual([]);
  });

  it("a shorter lease in the settings shortens the budget", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.unlock");
    throttleWrites();
    await q("update platform_settings set command_lease_seconds = 40");
    const { t, d } = timed();
    const began = t.now;
    try {
      await runCommands(d);
    } finally {
      await q("update platform_settings set command_lease_seconds = 120");
    }
    expect(t.now - began).toBeLessThanOrEqual(20_000);
    expect((await command(cmd)).detail).toBe("could not enable the account (HTTP 429)");
  });
});

describe("a result that arrives after the lease", () => {
  it("from the connector that started the command it is accepted, audited, and the stored account then matches the tenant", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.lock");
    const second = enforcing({ store: new PgStore(pool) });
    let stalled = false;
    // The first connector stalls inside its first write (a frozen process, a
    // machine that slept): the lease runs out and the second connector claims.
    const stall: FetchLike = async (url, init) => {
      if (init.method === "PATCH" && !stalled) {
        stalled = true;
        await expireLease(cmd);
        expect(await runCommands(second)).toBe(0);
        expect(await command(cmd)).toMatchObject({ status: "delivered", result: "failed", request: "failed" });
      }
      return fake.fetch(url, init);
    };
    const graph = new GraphClient({ clientId: randomUUID(), credential: secretCredential(SECRET), fetch: stall });
    logs = [];
    expect(await runCommands(enforcing({ graph }))).toBe(1);

    // The account really is disabled in the tenant...
    expect(fake.tenants.get(f.tenant)!.users.find((u) => u.id === f.staffAccount)!.accountEnabled).toBe(false);
    // ...and the record says so, instead of "failed: interrupted".
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result: "succeeded",
      detail: "account disabled and sign-in sessions revoked",
      started: true,
      request: "completed",
    });
    expect((await accounts(f)).find((a) => a.user_id === f.staff)!.enabled).toBe(false);
    expect(await events(cmd)).toEqual(["command.sent", "command.started", "command.result", "command.late_result"]);
    expect(logs.some((l) => l.message === "command result recorded")).toBe(true);
    expect(logs.some((l) => l.message === "command result not accepted")).toBe(false);
    // Each write was made once.
    expect(writes()).toEqual([`PATCH /users/${f.staffAccount}`, `POST /users/${f.staffAccount}/revokeSignInSessions`]);
  });

  it("from any other connector it is not accepted", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.revoke_sessions");
    const first = new PgStore(pool);
    const [claimed] = await first.claimCommands(f.clinic);
    expect(await first.commandStarted(claimed!)).toBe(true);
    await expireLease(cmd);
    await runCommands(enforcing());
    expect((await command(cmd)).result).toBe("failed");
    expect(await new PgStore(pool).commandResult(cmd, "succeeded", "forged")).toBe(false);
    expect(await store.commandResult(cmd, "succeeded", "forged")).toBe(false);
    expect((await command(cmd)).detail).toBe("interrupted before completion; not run again");
    expect(await first.commandResult(cmd, "succeeded", "sign-in sessions revoked")).toBe(true);
    expect((await command(cmd)).result).toBe("succeeded");
  });
});

describe("the link is checked again just before the first write", () => {
  const changed = "the clinic's Microsoft 365 link or the user's account changed after the command was claimed; not run";
  /** A store that lets something happen between the claim and the handling of the commands. */
  const between = (after: (clinic: string) => Promise<void>): Store => ({
    ...wrap(store),
    claimCommands: async (c) => {
      const claimed = await store.claimCommands(c);
      await after(c);
      return claimed;
    },
  });
  const disconnect = async (clinic: string) => {
    const c = await pool.connect();
    try {
      await c.query("begin");
      await c.query("set local role cyreva_app");
      await c.query("select set_config('app.clinic_id', $1, true)", [clinic]);
      await c.query("select integration_disconnect($1, 'microsoft365')", [clinic]);
      await c.query("commit");
    } finally {
      c.release();
    }
  };

  it("a clinic that disconnected after the claim is not touched: no write, and the command is refused", async () => {
    const f = await linkedClinic();
    const lock = await queue(f, f.staff, "account.lock");
    const revoke = await queue(f, f.staff, "account.revoke_sessions");
    expect(await runCommands(enforcing({ store: between(disconnect) }))).toBe(0);
    expect(fake.writes()).toEqual([]);
    for (const cmd of [lock, revoke]) {
      expect(await command(cmd)).toEqual({ status: "delivered", result: "refused", detail: changed, started: false, request: "failed" });
      expect(await events(cmd)).toEqual(["command.sent", "command.result"]);
    }
    expect((await link(f)).status).toBe("disconnected");
    expect(fake.tenants.get(f.tenant)!.users.find((u) => u.id === f.staffAccount)!.accountEnabled ?? true).toBe(true);
  });

  it("nor a clinic that was moved to another tenant, even if the same account ID exists there", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.unlock");
    const t2 = randomUUID();
    fake.addTenant(t2, { users: [{ id: f.staffAccount, userPrincipalName: "sara@elsewhere.test" }] });
    const move = async (clinic: string) => {
      await q(
        "update integrations set tenant_id = $2, last_sync_at = null where clinic_id = $1",
        [clinic, t2],
      );
    };
    expect(await runCommands(enforcing({ store: between(move) }))).toBe(0);
    expect(fake.writes()).toEqual([]);
    expect(await command(cmd)).toMatchObject({ result: "refused", detail: changed, started: false });
  });

  it("nor a user whose linked account changed in a sync after the claim", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.revoke_sessions");
    const resync = async () => {
      // The person's old account is gone; a new one carries the address.
      const users = fake.tenants.get(f.tenant)!.users;
      users.find((u) => u.id === f.staffAccount)!.id = randomUUID();
      expect(await syncNow(f)).toBe(true);
    };
    expect(await runCommands(enforcing({ store: between(resync) }))).toBe(0);
    expect(fake.writes()).toEqual([]);
    expect(await command(cmd)).toMatchObject({ result: "refused", detail: changed, started: false });
  });

  it("in observe mode nothing is started, so nothing is checked and the command is simulated", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.lock");
    expect(await runCommands(deps())).toBe(1);
    expect(await command(cmd)).toMatchObject({ result: "simulated", started: false });
  });
});

describe("old commands", () => {
  it("a command queued long ago is not carried out: it is cancelled and audited as expired", async () => {
    const f = await linkedClinic();
    const lock = await queue(f, f.staff, "account.lock", "manager");
    const revoke = await queue(f, f.staff, "account.revoke_sessions", "technician");
    await q("update commands set created_at = now() - interval '90 days' where id = any($1::uuid[])", [[lock, revoke]]);
    const fresh = await queue(f, f.staff, "account.unlock");
    expect(await runCommands(enforcing())).toBe(1);
    expect(writes()).toEqual([`PATCH /users/${f.staffAccount}`]);
    expect(fake.writes()[0]!.body).toBe('{"accountEnabled":true}');
    for (const cmd of [lock, revoke]) {
      expect(await command(cmd)).toEqual({ status: "cancelled", result: null, detail: null, started: false, request: "cancelled" });
      expect(await events(cmd)).toEqual(["command.expired"]);
    }
    expect((await command(fresh)).result).toBe("succeeded");
    expect(fake.tenants.get(f.tenant)!.users.find((u) => u.id === f.staffAccount)!.accountEnabled).toBe(true);
  });

  it("the same after an outage of just over the limit, also when the command had been claimed and never started", async () => {
    const f = await linkedClinic();
    const cmd = await queue(f, f.staff, "account.lock");
    const stalled: Store = { ...wrap(store), commandStarted: async () => { throw new Error("connection lost"); } };
    await runCommands(enforcing({ store: stalled }));
    expect(await command(cmd)).toMatchObject({ status: "sent", started: false });
    await q("update commands set created_at = now() - interval '16 minutes' where id = $1", [cmd]);
    await expireLease(cmd);
    expect(await runCommands(enforcing())).toBe(0);
    expect(fake.writes()).toEqual([]);
    expect((await command(cmd)).status).toBe("cancelled");
  });
});

describe("audit chain", () => {
  it("verifies for every clinic after all of the above", async () => {
    const clinics = await q<{ id: string }>("select id from clinics");
    expect(clinics.length).toBeGreaterThan(30);
    for (const c of clinics) {
      expect((await q<{ v: string | null }>("select audit_log_verify($1) as v", [c.id]))[0]!.v, c.id).toBeNull();
    }
  });
});
