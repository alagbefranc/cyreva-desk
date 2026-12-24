/**
 * Microsoft 365 connection routes, against a real database and a fake
 * Microsoft Graph. Nothing here reaches the network.
 */
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hashToken, issueApiToken, migrate } from "@cyreva/db";
import { GraphClient, secretCredential } from "@cyreva/m365";
import { FakeGraph, type FakeSignIn } from "@cyreva/m365/testing";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.ts";
import { pathOnly, requestLogOptions } from "../src/logging.ts";
import { newConfirmationCode, windowLimiter } from "../src/m365.ts";
import { ProxyConfigError, fastifyCompile, trustProxyFromEnv, trustProxyWarning } from "../src/proxy.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_api_m365_${process.pid}_${Date.now()}`;
const CLIENT_ID = randomUUID();
const REDIRECT = "https://desk.example.test/v1/integrations/microsoft365/callback";
const CALLBACK = "/v1/integrations/microsoft365/callback";
// Made up for each run.
const SECRET = `test-${randomBytes(18).toString("base64url")}`;

let admin: pg.Client;
let pool: pg.Pool;
let app: FastifyInstance;
let fake: FakeGraph;
let prov = "";
let prov2 = "";
const t = { ai: "", tech: "", techOther: "" };

async function q<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T[]> {
  return (await pool.query<T>(sql, params)).rows;
}
const id = async (sql: string, params: unknown[] = []) => (await q<{ id: string }>(sql, params))[0]!.id;

function build(
  limit = { perAddress: 100_000, total: 100_000, windowMs: 60_000 },
  trustProxy?: number | string[],
): FastifyInstance {
  const graph = new GraphClient({ clientId: CLIENT_ID, credential: secretCredential(SECRET), fetch: (u, i) => fake.fetch(u, i) });
  return buildApp(pool, {
    m365: {
      clientId: CLIENT_ID,
      redirectUri: REDIRECT,
      verifyTenant: (tenant) => graph.getOrganization(tenant),
      verifySignIn: (tenant, proof) => graph.verifyAdministratorSignIn(tenant, { ...proof, redirectUri: REDIRECT }),
      callbackLimit: limit,
    },
    ...(trustProxy === undefined ? {} : { trustProxy }),
  });
}
/** A verifier for apps built by hand in a test that never reaches the sign-in step. */
const noSignIn = async (): Promise<{ objectId: string | null }> => {
  throw new Error("not expected in this test");
};

function call(token: string, method: "GET" | "POST" | "PUT" | "DELETE", url: string, body?: unknown) {
  return app.inject({
    method,
    url,
    headers: token ? { authorization: `Bearer ${token}` } : {},
    ...(body === undefined ? {} : { payload: body as object }),
  });
}

interface Clinic {
  id: string;
  mgr: string; // manager's API token
  mgrId: string;
  tenant: string; // a consenting fake tenant for this clinic
}

/** A fresh clinic with a manager, and a tenant in the fake that has consented. */
async function newClinic(provider = prov): Promise<Clinic> {
  const n = randomUUID().slice(0, 8);
  const clinic = await id("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [provider, n]);
  const mgrId = await id(
    "insert into users (clinic_id, email, display_name, role) values ($1, $2, $2, 'manager') returning id",
    [clinic, `manager@${n}.test`],
  );
  const c = await pool.connect();
  let mgr: string;
  try {
    mgr = await issueApiToken(c, { kind: "manager", userId: mgrId, clinicId: clinic });
  } finally {
    c.release();
  }
  const tenant = randomUUID();
  fake.addTenant(tenant, { displayName: `Tenant ${n}`, users: [{ id: randomUUID(), userPrincipalName: `manager@${n}.test` }] });
  return { id: clinic, mgr, mgrId, tenant };
}

const base = (c: Clinic) => `/v1/clinics/${c.id}/integrations/microsoft365`;

/** Starts a connection and returns the state from the consent URL. */
async function start(c: Clinic, token = c.mgr): Promise<string> {
  const r = await call(token, "POST", `${base(c)}/connect`);
  expect(r.statusCode, r.body).toBe(201);
  return new URL(r.json().consentUrl).searchParams.get("state")!;
}

function callback(params: Record<string, string | string[]>, method: "GET" | "HEAD" | "POST" = "GET", target = app) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) for (const x of [v].flat()) qs.append(k, x);
  return target.inject({ method, url: `${CALLBACK}?${qs.toString()}` });
}
const consent = (state: string, tenant: string, extra: Record<string, string> = {}, target = app) =>
  callback({ admin_consent: "True", tenant, state, ...extra }, "GET", target);

/** Step two: asks for the sign-in address of the tenant whose consent is waiting. */
async function startVerify(c: Clinic, token = c.mgr): Promise<string> {
  const r = await call(token, "POST", `${base(c)}/verify`);
  expect(r.statusCode, r.body).toBe(201);
  return r.json().signInUrl as string;
}
/** Someone signs in at the fake Microsoft, and their browser comes back to the callback. */
function signedIn(signInUrl: string, who: FakeSignIn = {}, target = app) {
  const back = new URL(fake.signIn(signInUrl, who));
  return callback({ code: back.searchParams.get("code")!, state: back.searchParams.get("state")! }, "GET", target);
}

/** The confirmation code on the page an administrator sees after signing in. */
const codeOn = (body: string) => /<code id="code">([A-Z2-9]{4}-[A-Z2-9]{4})<\/code>/.exec(body)?.[1];
/** Step three: somebody submits a confirmation code for the clinic. */
const confirmCode = (c: Clinic, code: string, token = c.mgr) => call(token, "POST", `${base(c)}/confirm`, { code });
/**
 * A Global Administrator signs in, and the clinic's manager confirms with the
 * code the administrator was shown. Returns the sign-in's own response.
 */
async function signedInAndConfirmed(c: Clinic, signInUrl: string, who: FakeSignIn = {}) {
  const v = await signedIn(signInUrl, who);
  expect(v.statusCode, v.body).toBe(200);
  expect(v.body).toMatch(CONFIRM_PAGE);
  const r = await confirmCode(c, codeOn(v.body)!);
  expect(r.statusCode, r.body).toBe(200);
  return v;
}

/** All three steps: consent, a Global Administrator's sign-in, and the manager's confirmation. */
async function connect(c: Clinic, tenant = c.tenant): Promise<void> {
  const r = await consent(await start(c), tenant);
  expect(r.statusCode, r.body).toBe(200);
  expect(r.body).toMatch(CONSENT_PAGE);
  await signedInAndConfirmed(c, await startVerify(c));
}

const link = async (c: Clinic) =>
  (
    await q<{ status: string; tenant_id: string | null; tenant_name: string | null; consented: boolean }>(
      "select status, tenant_id, tenant_name, consented_at is not null as consented from integrations where clinic_id = $1",
      [c.id],
    )
  )[0];
const audit = (c: Clinic) =>
  q<{ actor: string; event: string; detail: Record<string, unknown> }>(
    "select actor, event, detail from audit_log where clinic_id = $1 order by seq",
    [c.id],
  );
const lastAudit = async (c: Clinic) => (await audit(c)).at(-1)!;

/** Stores a sync the way the connector does: through its function, as its role. */
async function sync(c: Clinic, upns: string[], devices: string[] = []): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("begin");
    await client.query("set local role cyreva_connector");
    const r = await client.query<{ counts: unknown }>(
      `select connector_store_sync(i.integration_id, i.tenant_id, $2::jsonb) as counts
       from connector_integrations() i where i.clinic_id = $1`,
      [
        c.id,
        JSON.stringify({
          accounts: upns.map((u) => ({ external_id: randomUUID(), user_principal_name: u, display_name: u, enabled: true, user_type: "member", is_admin: false, mfa_registered: true })),
          mfa_known: true,
          devices: devices.map((d) => ({ external_id: randomUUID(), name: d, os: "Windows", os_version: "10", compliance_state: "compliant", encrypted: true })),
        }),
      ],
    );
    await client.query("commit");
    expect(r.rows[0]?.counts).toBeTruthy();
  } finally {
    client.release();
  }
}

const CONFIRM_PAGE = /<h1>Confirm this connection in Cyreva Desk<\/h1>/;
const FAILED_PAGE = /<h1>Microsoft 365 was not connected<\/h1>/;
const CONSENT_PAGE = /<h1>One more step<\/h1>/;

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
  fake = new FakeGraph();
  app = build();
  prov = await id("insert into providers (name) values ('Cyreva') returning id");
  prov2 = await id("insert into providers (name) values ('Other') returning id");
  const c = await pool.connect();
  try {
    t.ai = await issueApiToken(c, { kind: "ai_operator", principalId: "ai", providerId: prov });
    t.tech = await issueApiToken(c, { kind: "technician", principalId: "tech-1", providerId: prov });
    t.techOther = await issueApiToken(c, { kind: "technician", principalId: "tech-x", providerId: prov2 });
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

beforeEach(() => {
  fake.calls.length = 0;
  fake.intercept = undefined;
});

describe("starting a connection", () => {
  it("returns Microsoft's admin-consent address with a random state, and stores only the state's hash", async () => {
    const c = await newClinic();
    const before = Date.now();
    const r = await call(c.mgr, "POST", `${base(c)}/connect`);
    expect(r.statusCode).toBe(201);
    const u = new URL(r.json().consentUrl);
    expect(u.origin + u.pathname).toBe("https://login.microsoftonline.com/organizations/v2.0/adminconsent");
    const state = u.searchParams.get("state")!;
    expect(Object.fromEntries(u.searchParams)).toEqual({
      client_id: CLIENT_ID,
      scope: "https://graph.microsoft.com/.default",
      redirect_uri: REDIRECT,
      state,
    });
    expect(state).toMatch(/^m365_[A-Za-z0-9_-]{32}$/);
    const expires = new Date(r.json().expiresAt).getTime();
    expect(expires - before).toBeGreaterThan(14 * 60_000);
    expect(expires - before).toBeLessThanOrEqual(15 * 60_000 + 5000);

    const rows = await q<{ state_hash: Buffer; started_by_kind: string; started_by_id: string; used_at: Date | null }>(
      "select state_hash, started_by_kind, started_by_id, used_at from integration_consent_states where clinic_id = $1",
      [c.id],
    );
    expect(rows).toEqual([{ state_hash: hashToken(state), started_by_kind: "manager", started_by_id: c.mgrId, used_at: null }]);
    expect(await link(c)).toEqual({ status: "pending", tenant_id: null, tenant_name: null, consented: false });
    const a = await lastAudit(c);
    expect(a).toMatchObject({ actor: `manager:${c.mgrId}`, event: "integration.connect_started" });
    expect(JSON.stringify(await audit(c))).not.toContain(state.slice(5));
    // No request was made to Microsoft yet.
    expect(fake.calls).toEqual([]);
  });

  it("gives a different state every time", async () => {
    const c = await newClinic();
    const states = new Set([await start(c), await start(c), await start(c, t.tech)]);
    expect(states.size).toBe(3);
  });

  it("is for a manager or technician of that clinic only", async () => {
    const c = await newClinic();
    const other = await newClinic();
    expect((await call("", "POST", `${base(c)}/connect`)).statusCode).toBe(401);
    expect((await call(t.ai, "POST", `${base(c)}/connect`)).statusCode).toBe(403);
    expect((await call(other.mgr, "POST", `${base(c)}/connect`)).statusCode).toBe(404);
    expect((await call(t.techOther, "POST", `${base(c)}/connect`)).statusCode).toBe(404);
    expect((await call(t.tech, "POST", `${base(c)}/connect`)).statusCode).toBe(201);
    expect((await q("select 1 from integration_consent_states where clinic_id = $1", [c.id])).length).toBe(1);
  });

  it("answers 503 when the server has no Microsoft 365 configuration", async () => {
    const c = await newClinic();
    const bare = buildApp(pool);
    try {
      const r = await bare.inject({ method: "POST", url: `${base(c)}/connect`, headers: { authorization: `Bearer ${c.mgr}` } });
      expect(r.statusCode).toBe(503);
      expect((await bare.inject({ method: "GET", url: `${CALLBACK}?state=m365_${"a".repeat(32)}` })).statusCode).toBe(503);
      const s = await bare.inject({ method: "GET", url: base(c), headers: { authorization: `Bearer ${c.mgr}` } });
      expect(s.json()).toEqual({ configured: false, integration: null });
    } finally {
      await bare.close();
    }
  });
});

describe("the callback", () => {
  it("records the consent without asking Microsoft anything; the sign-in and then the manager's confirmation link the clinic, and all three are audited", async () => {
    const c = await newClinic();
    const state = await start(c);
    const r = await consent(state, c.tenant.toUpperCase());
    expect(r.statusCode).toBe(200);
    // The consent alone connects nothing.
    expect(r.body).toMatch(CONSENT_PAGE);
    expect(r.body).not.toMatch(CONFIRM_PAGE);
    expect(await link(c)).toEqual({ status: "unverified", tenant_id: null, tenant_name: null, consented: true });
    // The tenant in an unsigned callback is only a claim: nothing was asked of Microsoft about it.
    expect(fake.calls).toEqual([]);
    expect(await lastAudit(c)).toEqual({
      actor: `manager:${c.mgrId}`,
      event: "integration.consent_received",
      detail: { kind: "microsoft365", tenant_id: c.tenant, verified: false },
    });

    const administrator = randomUUID();
    const v = await signedIn(await startVerify(c), { oid: administrator });
    expect(v.statusCode).toBe(200);
    // The sign-in alone connects nothing either.
    expect(v.body).toMatch(CONFIRM_PAGE);
    expect(await link(c)).toEqual({ status: "unverified", tenant_id: null, tenant_name: null, consented: true });
    expect(await q("select 1 from integration_tenants where tenant_id = $1", [c.tenant])).toEqual([]);
    // Only after the sign-in was validated is the tenant read, once, with an app token.
    const graph = fake.calls.filter((x) => x.host === "graph.microsoft.com");
    expect(graph.map((x) => `${x.method} ${x.path} ${x.tenant}`)).toEqual([`GET /v1.0/organization ${c.tenant}`]);
    expect(await lastAudit(c)).toEqual({
      actor: `manager:${c.mgrId}`,
      event: "integration.sign_in_verified",
      detail: {
        kind: "microsoft365",
        tenant_id: c.tenant,
        administrator_object_id: administrator,
        confirmation_expires_at: expect.any(String),
        connected: false,
      },
    });

    const done = await confirmCode(c, codeOn(v.body)!);
    expect(done.statusCode).toBe(200);
    expect(done.json()).toEqual({ status: "connected", tenantId: c.tenant });
    expect(await link(c)).toEqual({
      status: "connected",
      tenant_id: c.tenant,
      tenant_name: fake.tenants.get(c.tenant)!.displayName,
      consented: true,
    });
    expect(await lastAudit(c)).toEqual({
      actor: `manager:${c.mgrId}`,
      event: "integration.connected",
      detail: {
        kind: "microsoft365",
        tenant_id: c.tenant,
        previous_tenant_id: null,
        via: "administrator_sign_in_and_manager_confirmation",
        administrator_object_id: administrator,
        sign_in_started_by: `manager:${c.mgrId}`,
      },
    });
    // No credential, token or confirmation code reached the database.
    const dump =
      JSON.stringify(await q("select * from integrations")) +
      JSON.stringify(await q("select * from audit_log")) +
      JSON.stringify(await q("select * from integration_consent_states"));
    expect(dump).not.toContain(SECRET);
    expect(dump).not.toContain("fake-access-token");
    expect(dump).not.toContain(codeOn(v.body)!);
    expect(dump).not.toContain(codeOn(v.body)!.replace("-", ""));
  });

  it("needs no bearer token, and a state works once", async () => {
    const c = await newClinic();
    const state = await start(c);
    expect((await consent(state, c.tenant)).statusCode).toBe(200);
    const again = await consent(state, c.tenant);
    expect(again.statusCode).toBe(400);
    expect(again.body).toMatch(FAILED_PAGE);
    expect((await audit(c)).filter((a) => a.event === "integration.consent_received").length).toBe(1);
    expect((await audit(c)).filter((a) => a.event === "integration.connected").length).toBe(0);
  });

  it("refuses an expired state", async () => {
    const c = await newClinic();
    const state = await start(c);
    await q(
      "update integration_consent_states set created_at = now() - interval '16 minutes', expires_at = now() - interval '1 minute' where clinic_id = $1",
      [c.id],
    );
    expect((await consent(state, c.tenant)).statusCode).toBe(400);
    expect((await link(c))!.status).toBe("pending");
    expect(fake.calls).toEqual([]);
  });

  it("links only the clinic the state was started for, whatever else the URL says", async () => {
    const a = await newClinic();
    const b = await newClinic();
    const stateB = await start(b);
    const r = await consent(stateB, b.tenant, { clinicId: a.id, clinic_id: a.id, clinic: a.id });
    expect(r.statusCode).toBe(200);
    expect((await link(b))!.status).toBe("unverified");
    await signedInAndConfirmed(b, await startVerify(b));
    expect((await link(b))!.status).toBe("connected");
    expect(await link(a)).toBeUndefined();
    expect((await audit(a)).length).toBe(0);
  });

  it("refuses a state whose starter is no longer a manager of the clinic", async () => {
    const c = await newClinic();
    const state = await start(c);
    await q("update users set role = 'staff' where id = $1", [c.mgrId]);
    expect((await consent(state, c.tenant)).statusCode).toBe(400);
    expect((await link(c))!.status).toBe("pending");
  });

  it.each([
    ["no state", {}],
    ["an unknown state", { state: `m365_${"A".repeat(32)}` }],
    ["a state of the wrong shape", { state: "m365_short" }],
    ["a very long state", { state: `m365_${"A".repeat(5000)}` }],
    ["an SQL fragment", { state: "' or 1=1 --" }],
    ["a state given twice", { state: ["m365_" + "A".repeat(32), "m365_" + "B".repeat(32)] }],
  ])("refuses %s without touching the database or Microsoft", async (_n, params) => {
    const before = await q("select count(*) from audit_log");
    const r = await callback({ admin_consent: "True", tenant: randomUUID(), ...params } as Record<string, string | string[]>);
    expect(r.statusCode).toBe(400);
    expect(r.body).toMatch(FAILED_PAGE);
    expect(await q("select count(*) from audit_log")).toEqual(before);
    expect(fake.calls).toEqual([]);
  });

  it.each([
    ["missing", undefined],
    ["a word", "common"],
    ["markup", "<script>alert(1)</script>"],
    ["a path", "../../v1.0/users"],
    ["a GUID with a suffix", `${randomUUID()}/oauth2`],
  ])("refuses a tenant ID that is %s, and the state is spent", async (_n, tenant) => {
    const c = await newClinic();
    const state = await start(c);
    const r = await callback({ admin_consent: "True", state, ...(tenant === undefined ? {} : { tenant }) });
    expect(r.statusCode).toBe(400);
    expect(fake.calls).toEqual([]);
    expect(await lastAudit(c)).toMatchObject({
      event: "integration.connect_refused",
      detail: { kind: "microsoft365", reason: "malformed_callback" },
    });
    expect((await consent(state, c.tenant)).statusCode).toBe(400);
    expect((await link(c))!.status).toBe("pending");
  });

  it("refuses a callback without admin_consent=True", async () => {
    const c = await newClinic();
    expect((await callback({ tenant: c.tenant, state: await start(c) })).statusCode).toBe(400);
    expect((await callback({ admin_consent: "False", tenant: c.tenant, state: await start(c) })).statusCode).toBe(400);
    expect((await link(c))!.status).toBe("pending");
    expect(fake.calls).toEqual([]);
  });

  it("rejects an error callback, spends the state, and records the error code but not its description", async () => {
    const c = await newClinic();
    const state = await start(c);
    const r = await callback({
      error: "access_denied",
      error_description: "AADSTS65004: User declined <b>consent</b> PRIVATE-DESCRIPTION",
      state,
      admin_consent: "True",
      tenant: c.tenant,
    });
    expect(r.statusCode).toBe(400);
    expect(r.body).toMatch(FAILED_PAGE);
    expect(await lastAudit(c)).toEqual({
      actor: `manager:${c.mgrId}`,
      event: "integration.connect_refused",
      detail: { kind: "microsoft365", reason: "consent_not_granted", error: "access_denied" },
    });
    expect(JSON.stringify(await audit(c))).not.toContain("PRIVATE-DESCRIPTION");
    expect((await link(c))!.status).toBe("pending");
    expect((await consent(state, c.tenant)).statusCode).toBe(400);
    expect(fake.calls).toEqual([]);

    const odd = await callback({ error: "<img src=x onerror=1>", state: await start(c) });
    expect(odd.statusCode).toBe(400);
    expect((await lastAudit(c)).detail).toMatchObject({ error: "unrecognised" });
  });

  it("does not link a tenant that has not consented to the app: its administrator's sign-in gets no confirmation code", async () => {
    const c = await newClinic();
    fake.tenants.get(c.tenant)!.consented = false;
    // The callback's answer does not say so: it never depends on the tenant (see "says nothing about a tenant").
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    const r = await signedIn(await startVerify(c));
    expect(r.statusCode).toBe(502);
    expect(r.body).toMatch(FAILED_PAGE);
    expect(codeOn(r.body)).toBeUndefined();
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    expect(await lastAudit(c)).toMatchObject({
      event: "integration.verify_refused",
      detail: { reason: "tenant_not_readable", tenant_id: c.tenant },
    });
    expect((await call(c.mgr, "GET", base(c))).json().integration.confirmation).toBeNull();
  });

  it("does not link when the organisation read fails or names another tenant", async () => {
    const c = await newClinic();
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    fake.intercept = (x) => (x.path === "/v1.0/organization" ? { status: 403, body: { error: { code: "Authorization_RequestDenied", message: "FAKE-BODY-TEXT" } } } : undefined);
    expect((await signedIn(await startVerify(c))).statusCode).toBe(502);
    fake.intercept = (x) => (x.path === "/v1.0/organization" ? { status: 200, body: { value: [{ id: randomUUID(), displayName: "Someone Else" }] } } : undefined);
    expect((await signedIn(await startVerify(c))).statusCode).toBe(502);
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    expect((await call(c.mgr, "GET", base(c))).json().integration.confirmation).toBeNull();
    expect(JSON.stringify(await audit(c))).not.toContain("FAKE-BODY-TEXT");
  });

  it("does not link when the verifier answers for a different tenant than the one that signed in", async () => {
    const c = await newClinic();
    const graph = new GraphClient({ clientId: CLIENT_ID, credential: secretCredential(SECRET), fetch: (u, i) => fake.fetch(u, i) });
    const lax = buildApp(pool, {
      m365: {
        clientId: CLIENT_ID,
        redirectUri: REDIRECT,
        verifyTenant: async () => ({ id: randomUUID(), displayName: "Other" }),
        verifySignIn: (tenant, proof) => graph.verifyAdministratorSignIn(tenant, { ...proof, redirectUri: REDIRECT }),
      },
    });
    try {
      expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
      const r = await signedIn(await startVerify(c), {}, lax);
      expect(r.statusCode).toBe(502);
      expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    } finally {
      await lax.close();
    }
  });

  it("refuses a state of the wrong shape before doing any database work", async () => {
    // This app's pool is closed: any query would fail and answer 5xx.
    const dead = new pg.Pool({ connectionString: ADMIN_URL, max: 1 });
    await dead.end();
    const offline = buildApp(dead, { m365: { clientId: CLIENT_ID, redirectUri: REDIRECT, verifyTenant: async (id) => ({ id, displayName: "x" }), verifySignIn: noSignIn } });
    try {
      for (const state of ["m365_short", "x".repeat(37), `m365_${"A".repeat(31)}!`, `m365_${"A".repeat(33)}`]) {
        expect((await callback({ admin_consent: "True", tenant: randomUUID(), state }, "GET", offline)).statusCode).toBe(400);
      }
      const wellFormed = await callback({ admin_consent: "True", tenant: randomUUID(), state: `m365_${"A".repeat(32)}` }, "GET", offline);
      expect(wellFormed.statusCode).toBeGreaterThanOrEqual(500);
    } finally {
      await offline.close();
    }
  });

  it("does not link a tenant that already belongs to another clinic", async () => {
    const a = await newClinic();
    const b = await newClinic();
    await connect(a);
    // The claim is recorded like any other; what the callback answers never depends on the tenant.
    const r = await consent(await start(b), a.tenant);
    expect(r.statusCode).toBe(200);
    expect((await link(b))!).toMatchObject({ status: "unverified", tenant_id: null });
    // Even a Global Administrator of that tenant signing in for B gets no confirmation code.
    const v = await signedIn(await startVerify(b));
    expect(v.statusCode).toBe(409);
    expect(v.body).toMatch(FAILED_PAGE);
    expect(codeOn(v.body)).toBeUndefined();
    expect((await link(b))!).toMatchObject({ status: "unverified", tenant_id: null });
    expect((await link(a))!).toMatchObject({ status: "connected", tenant_id: a.tenant });
    expect(await lastAudit(b)).toMatchObject({
      event: "integration.verify_refused",
      detail: { reason: "tenant_linked_to_another_clinic" },
    });
    // Still so after clinic A disconnects: the tenant stays A's.
    expect((await call(a.mgr, "DELETE", base(a))).statusCode).toBe(200);
    expect((await consent(await start(b), a.tenant)).statusCode).toBe(200);
    expect((await signedIn(await startVerify(b))).statusCode).toBe(409);
    expect((await link(b))!).toMatchObject({ status: "unverified", tenant_id: null });
    // A itself can come back.
    await connect(a);
    expect((await link(a))!.status).toBe("connected");
  });

  it("moving a clinic to another tenant retires what the old tenant synced", async () => {
    const c = await newClinic();
    await connect(c);
    await sync(c, ["old@tenant.test"], ["OLD-PC"]);
    const second = randomUUID();
    fake.addTenant(second, { displayName: "Second" });
    expect((await consent(await start(c), second)).statusCode).toBe(200);
    // Until an administrator of the second tenant has signed in, the clinic stays on the first.
    expect((await link(c))!).toMatchObject({ status: "connected", tenant_id: c.tenant });
    expect(await q("select removed_at is not null as removed from identity_accounts where clinic_id = $1", [c.id])).toEqual([{ removed: false }]);
    // Nor after the sign-in alone.
    const v = await signedIn(await startVerify(c));
    expect(v.statusCode).toBe(200);
    expect((await link(c))!).toMatchObject({ status: "connected", tenant_id: c.tenant });
    expect(await q("select removed_at is not null as removed from identity_accounts where clinic_id = $1", [c.id])).toEqual([{ removed: false }]);
    expect((await confirmCode(c, codeOn(v.body)!)).statusCode).toBe(200);
    expect((await link(c))!).toMatchObject({ status: "connected", tenant_id: second, tenant_name: "Second" });
    expect((await lastAudit(c)).detail).toMatchObject({ tenant_id: second, previous_tenant_id: c.tenant });
    expect(await q("select removed_at is not null as removed from identity_accounts where clinic_id = $1", [c.id])).toEqual([{ removed: true }]);
    expect(await q("select removed_at is not null as removed from managed_devices where clinic_id = $1", [c.id])).toEqual([{ removed: true }]);
  });

  it("always answers with one of its fixed pages: nothing from the request is reflected, and it never redirects", async () => {
    const c = await newClinic();
    const marker = "REFLECT-ME-7f3a";
    const hostile = {
      redirect_uri: `https://evil.test/${marker}`,
      redirect: `https://evil.test/${marker}`,
      next: `//evil.test/${marker}`,
      return_to: `/${marker}`,
      error_description: `<script>${marker}</script>`,
      error_uri: `https://evil.test/${marker}`,
      scope: marker,
    };
    const responses = [
      await consent(await start(c), c.tenant, hostile),
      await consent(await start(c), `<script>${marker}</script>`, hostile),
      await callback({ state: `${marker}<script>`, ...hostile }),
      await callback({ error: marker, state: await start(c), ...hostile }),
      await callback({ ...hostile }),
    ];
    const bodies = new Set(responses.map((r) => r.body));
    expect(responses.map((r) => r.statusCode)).toEqual([200, 400, 400, 400, 400]);
    expect(bodies.size).toBe(2);
    for (const r of responses) {
      expect(r.body).not.toContain(marker);
      expect(r.body).not.toContain(c.tenant);
      expect(r.headers.location).toBeUndefined();
      expect(r.statusCode < 300 || r.statusCode >= 400).toBe(true);
      expect(r.headers["content-type"]).toBe("text/html; charset=utf-8");
      expect(r.headers["content-security-policy"]).toBe("default-src 'none'; frame-ancestors 'none'");
      expect(r.headers["x-content-type-options"]).toBe("nosniff");
      expect(r.headers["cache-control"]).toBe("no-store");
      expect(r.headers["referrer-policy"]).toBe("no-referrer");
    }
  });

  it("only GET reaches it: a HEAD or POST does not spend the state", async () => {
    const c = await newClinic();
    const state = await start(c);
    for (const method of ["HEAD", "POST"] as const) {
      const r = await callback({ admin_consent: "True", tenant: c.tenant, state }, method);
      expect([401, 404, 405]).toContain(r.statusCode);
    }
    expect((await consent(state, c.tenant)).statusCode).toBe(200);
  });

  it("is rate limited per client address and in total, and a limited request does not spend the state", async () => {
    const c = await newClinic();
    const state = await start(c);
    const limited = build({ perAddress: 3, total: 5, windowMs: 60_000 });
    try {
      const from = (remoteAddress: string, s = `m365_${"x".repeat(32)}`) =>
        limited.inject({ method: "GET", url: `${CALLBACK}?admin_consent=True&tenant=${c.tenant}&state=${s}`, remoteAddress });
      for (let i = 0; i < 3; i++) expect((await from("203.0.113.5")).statusCode).toBe(400);
      const blocked = await from("203.0.113.5", state);
      expect(blocked.statusCode).toBe(429);
      expect(blocked.headers["retry-after"]).toBe("60");
      expect(blocked.body).not.toContain(state);
      // Another address still gets through, until the total is used up. The
      // request that was turned away above does not count towards the total.
      expect((await from("203.0.113.6")).statusCode).toBe(400);
      expect((await from("203.0.113.7")).statusCode).toBe(400);
      expect((await from("203.0.113.8")).statusCode).toBe(429);
    } finally {
      await limited.close();
    }
    expect((await consent(state, c.tenant)).statusCode).toBe(200);
  });
});

describe("a consent is not a connection", () => {
  const asConnector = async <T extends pg.QueryResultRow>(sql: string, params: unknown[] = []) => {
    const client = await pool.connect();
    try {
      await client.query("begin");
      await client.query("set local role cyreva_connector");
      const out = await client.query<T>(sql, params);
      await client.query("commit");
      return out.rows;
    } finally {
      client.release();
    }
  };

  it("after the consent alone nothing is synced, nothing can be read, and no account command can run", async () => {
    const c = await newClinic();
    const user = await id("insert into users (clinic_id, email, display_name, role) values ($1, 'sara@c.test', 'Sara', 'staff') returning id", [c.id]);
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });

    // The connector is not told about the clinic, so it never asks Microsoft for its accounts or devices.
    expect(await asConnector("select 1 from connector_integrations() where clinic_id = $1", [c.id])).toEqual([]);
    expect((await call(c.mgr, "GET", `/v1/clinics/${c.id}/identity-accounts?removed=include`)).json().accounts).toEqual([]);
    expect((await call(c.mgr, "GET", `/v1/clinics/${c.id}/managed-devices?removed=include`)).json().devices).toEqual([]);

    // A lock requested now reaches the connector with no tenant to act on.
    const r = await call(t.tech, "POST", `/v1/clinics/${c.id}/actions`, { action: "account.lock", targetId: user });
    expect(r.statusCode).toBe(201);
    const claimed = await asConnector<{ command_id: string; link_status: string; link_tenant: string | null }>(
      "select command_id, link_status, link_tenant from connector_claim_commands($1)",
      [c.id],
    );
    expect(claimed).toMatchObject([{ link_status: "unverified", link_tenant: null }]);
    const started = await asConnector<{ ok: boolean }>("select connector_command_started($1, $2, $3, 'w') as ok", [
      claimed[0]!.command_id,
      c.tenant,
      fake.tenants.get(c.tenant)!.users[0]!.id,
    ]);
    expect(started).toEqual([{ ok: false }]);
    expect(fake.writes()).toEqual([]);
  });

  it("a clinic that only holds someone else's consent does not keep the tenant's owner out, and cannot complete the link", async () => {
    const owner = await newClinic();
    const claimant = await newClinic();
    // The claimant sends the owner's administrator a consent link; the administrator approves it.
    expect((await consent(await start(claimant), owner.tenant)).statusCode).toBe(200);
    expect(await link(claimant)).toMatchObject({ status: "unverified", tenant_id: null });

    // The owner can still connect its own tenant.
    await connect(owner);
    expect(await link(owner)).toMatchObject({ status: "connected", tenant_id: owner.tenant });

    // The claimant asks for the sign-in. Somebody who is not a Global Administrator of the tenant signs in.
    const url = await startVerify(claimant);
    const r = await signedIn(url, { wids: ["fe930be7-5e62-47db-91af-98c3a49a38b1"] });
    expect(r.statusCode).toBe(403);
    expect(r.body).toMatch(FAILED_PAGE);
    expect(await lastAudit(claimant)).toEqual({
      actor: `manager:${claimant.mgrId}`,
      event: "integration.verify_refused",
      detail: { kind: "microsoft365", tenant_id: owner.tenant, reason: "not_global_administrator" },
    });
    // Even a real Global Administrator signing in for the claimant now is too late: the tenant is the owner's.
    const again = await signedIn(await startVerify(claimant));
    expect(again.statusCode).toBe(409);
    expect((await lastAudit(claimant)).detail).toMatchObject({ reason: "tenant_linked_to_another_clinic" });
    expect(await link(claimant)).toMatchObject({ status: "unverified", tenant_id: null });
    expect(await link(owner)).toMatchObject({ status: "connected", tenant_id: owner.tenant });
    expect(await asConnector("select 1 from connector_integrations() where clinic_id = $1", [claimant.id])).toEqual([]);
  });
});

describe("the administrator sign-in", () => {
  /** A clinic whose consent has been recorded and is waiting. */
  async function waiting(): Promise<Clinic> {
    const c = await newClinic();
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    return c;
  }

  it("is started only when a consent is waiting, by a manager or technician of the clinic", async () => {
    const c = await newClinic();
    const other = await newClinic();
    expect((await call(c.mgr, "POST", `${base(c)}/verify`)).statusCode).toBe(409);
    await start(c);
    expect((await call(c.mgr, "POST", `${base(c)}/verify`)).statusCode).toBe(409);
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    expect((await call("", "POST", `${base(c)}/verify`)).statusCode).toBe(401);
    expect((await call(t.ai, "POST", `${base(c)}/verify`)).statusCode).toBe(403);
    expect((await call(other.mgr, "POST", `${base(c)}/verify`)).statusCode).toBe(404);
    expect((await call(t.techOther, "POST", `${base(c)}/verify`)).statusCode).toBe(404);
    expect((await q("select 1 from integration_consent_states where clinic_id = $1 and purpose = 'verify'", [c.id])).length).toBe(0);
    expect((await signedIn(await startVerify(c, t.tech))).statusCode).toBe(200);
    expect((await lastAudit(c)).actor).toBe("technician:tech-1");
  });

  it("answers 503 without a Microsoft 365 configuration", async () => {
    const c = await waiting();
    const bare = buildApp(pool);
    try {
      const r = await bare.inject({ method: "POST", url: `${base(c)}/verify`, headers: { authorization: `Bearer ${c.mgr}` } });
      expect(r.statusCode).toBe(503);
    } finally {
      await bare.close();
    }
  });

  it("sends the administrator to the tenant's own sign-in address, with PKCE, a state and a nonce", async () => {
    const c = await waiting();
    const before = Date.now();
    const r = await call(c.mgr, "POST", `${base(c)}/verify`);
    expect(r.statusCode).toBe(201);
    expect(r.json().tenantId).toBe(c.tenant);
    const u = new URL(r.json().signInUrl);
    // The tenant's own authority: at "common" or "organizations" an administrator of any tenant could answer.
    expect(u.origin + u.pathname).toBe(`https://login.microsoftonline.com/${c.tenant}/oauth2/v2.0/authorize`);
    const p = Object.fromEntries(u.searchParams);
    expect(Object.keys(p).sort()).toEqual([
      "client_id", "code_challenge", "code_challenge_method", "nonce", "prompt", "redirect_uri", "response_mode",
      "response_type", "scope", "state",
    ]);
    expect(p).toMatchObject({
      client_id: CLIENT_ID,
      response_type: "code",
      response_mode: "query",
      redirect_uri: REDIRECT,
      scope: "openid",
      code_challenge_method: "S256",
      prompt: "select_account",
    });
    expect(p.state).toMatch(/^m365v_[A-Za-z0-9_-]{32}$/);
    expect(p.nonce).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(p.code_challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const expires = new Date(r.json().expiresAt).getTime();
    expect(expires - before).toBeGreaterThan(14 * 60_000);
    expect(expires - before).toBeLessThanOrEqual(15 * 60_000 + 5000);

    // Stored: the state's hash, the nonce's hash, and the verifier until the code is redeemed.
    const rows = await q<{ state_hash: Buffer; tenant_id: string; code_verifier: string | null; nonce_hash: Buffer }>(
      "select state_hash, tenant_id, code_verifier, nonce_hash from integration_consent_states where clinic_id = $1 and purpose = 'verify'",
      [c.id],
    );
    expect(rows.length).toBe(1);
    expect(rows[0]!.state_hash.equals(hashToken(p.state!))).toBe(true);
    expect(rows[0]!.tenant_id).toBe(c.tenant);
    const dump = JSON.stringify(await q("select * from integration_consent_states where clinic_id = $1", [c.id])) + JSON.stringify(await audit(c));
    expect(dump).not.toContain(p.state!.slice(6));
    expect(dump).not.toContain(p.nonce!);
    expect(dump).not.toContain(p.code_challenge!);
    expect(await lastAudit(c)).toMatchObject({
      actor: `manager:${c.mgrId}`,
      event: "integration.verify_started",
      detail: { kind: "microsoft365", tenant_id: c.tenant },
    });

    // Used once; the verifier is gone afterwards.
    const back = new URL(fake.signIn(u.toString()));
    const params = { code: back.searchParams.get("code")!, state: back.searchParams.get("state")! };
    expect((await callback(params)).statusCode).toBe(200);
    expect(await q("select code_verifier, used_at is not null as used from integration_consent_states where clinic_id = $1 and purpose = 'verify'", [c.id])).toEqual([
      { code_verifier: null, used: true },
    ]);
    const replay = await callback(params);
    expect(replay.statusCode).toBe(400);
    expect(replay.body).toMatch(FAILED_PAGE);
    expect((await audit(c)).filter((a) => a.event === "integration.sign_in_verified").length).toBe(1);
    expect((await audit(c)).filter((a) => a.event === "integration.connected").length).toBe(0);
  });

  it("redeems the code at the tenant's token endpoint and reads the tenant's signing keys; only then is the tenant read through Graph, once", async () => {
    const c = await waiting();
    const url = await startVerify(c);
    fake.calls.length = 0;
    expect((await signedIn(url)).statusCode).toBe(200);
    expect(fake.calls.map((x) => `${x.method} ${x.host}${x.path}`)).toEqual([
      `POST login.microsoftonline.com/${c.tenant}/oauth2/v2.0/token`,
      `GET login.microsoftonline.com/${c.tenant}/discovery/v2.0/keys`,
      // The app-only token for the read, and the read.
      `POST login.microsoftonline.com/${c.tenant}/oauth2/v2.0/token`,
      "GET graph.microsoft.com/v1.0/organization",
    ]);
    // A sign-in that is refused never gets that far.
    const d = await waiting();
    const refused = await startVerify(d);
    fake.calls.length = 0;
    expect((await signedIn(refused, { wids: [] })).statusCode).toBe(403);
    expect(fake.calls.filter((x) => x.host === "graph.microsoft.com")).toEqual([]);
  });

  const otherKey = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
  it.each<[string, () => FakeSignIn, string]>([
    ["is not a Global Administrator", () => ({ wids: ["fe930be7-5e62-47db-91af-98c3a49a38b1", "29232cdf-9323-42fd-ade2-1d097af3e4de"] }), "not_global_administrator"],
    ["holds no directory role at all", () => ({ wids: [] }), "not_global_administrator"],
    ["has a token without a roles claim", () => ({ claims: { wids: undefined } }), "not_global_administrator"],
    ["has a token issued for another tenant", () => ({ claims: { tid: randomUUID() } }), "wrong_tenant"],
    ["has a token from another issuer", () => ({ claims: { iss: `https://login.microsoftonline.com/${randomUUID()}/v2.0` } }), "wrong_issuer"],
    ["has a token for another application", () => ({ claims: { aud: randomUUID() } }), "wrong_audience"],
    ["has a token for another sign-in (nonce)", () => ({ claims: { nonce: "someone-elses-nonce" } }), "wrong_nonce"],
    ["has an expired token", () => ({ claims: { exp: Math.floor(Date.now() / 1000) - 60 } }), "expired"],
    ["has a token signed with another key", () => ({ sign: otherKey }), "bad_signature"],
    ["has an unsigned token", () => ({ sign: "none" as const, header: { alg: "none" } }), "wrong_algorithm"],
    ["has a token signed with the public key as an HMAC secret", () => ({ sign: "hs256-public" as const, header: { alg: "HS256" } }), "wrong_algorithm"],
    ["has a token naming a key the tenant does not publish", () => ({ header: { kid: "unknown-key" } }), "unknown_key"],
    ["has a token whose roles were added after it was signed", () => ({ wids: [], alterPayloadAfterSigning: (cl) => ({ ...cl, wids: ["62e90394-69f5-4237-9190-012177145e10"] }) }), "bad_signature"],
  ])("does not link when the person who signed in %s", async (_n, who, reason) => {
    const c = await waiting();
    const r = await signedIn(await startVerify(c), who());
    expect(r.statusCode).toBe(403);
    expect(r.body).toMatch(FAILED_PAGE);
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    expect(await lastAudit(c)).toEqual({
      actor: `manager:${c.mgrId}`,
      event: "integration.verify_refused",
      detail: { kind: "microsoft365", tenant_id: c.tenant, reason },
    });
    expect(await q("select 1 from integration_tenants where tenant_id = $1", [c.tenant])).toEqual([]);
    expect((await call(c.mgr, "GET", base(c))).json().integration.confirmation).toBeNull();
    // The attempt is spent; a new sign-in by a Global Administrator, confirmed by the manager, still works.
    await signedInAndConfirmed(c, await startVerify(c));
    expect((await link(c))!.status).toBe("connected");
  });

  it("does not link with a sign-in made at another tenant", async () => {
    const c = await waiting();
    // An administrator of some other tenant, sent through that tenant's sign-in page with our state.
    const elsewhere = randomUUID();
    fake.addTenant(elsewhere, { displayName: "Elsewhere" });
    const url = new URL(await startVerify(c));
    url.pathname = url.pathname.replace(c.tenant, elsewhere);
    const r = await signedIn(url.toString());
    expect(r.statusCode).toBe(403);
    expect((await lastAudit(c)).detail).toEqual({ kind: "microsoft365", tenant_id: c.tenant, reason: "token_exchange_failed" });
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
  });

  it("does not link with a code that was made up, used before, or started by another sign-in", async () => {
    const c = await waiting();
    const state = () => startVerify(c).then((u) => new URL(u).searchParams.get("state")!);
    expect((await callback({ code: "made-up", state: await state() })).statusCode).toBe(403);
    expect((await lastAudit(c)).detail).toMatchObject({ reason: "token_exchange_failed" });
    // A code issued for one sign-in does not fit the verifier of another.
    const first = new URL(fake.signIn(await startVerify(c)));
    expect((await callback({ code: first.searchParams.get("code")!, state: await state() })).statusCode).toBe(403);
    expect((await lastAudit(c)).detail).toMatchObject({ reason: "token_exchange_failed" });
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    expect(JSON.stringify(await audit(c))).not.toContain("FAKE-BODY-TEXT");
  });

  it.each([
    ["no code", {}],
    ["an empty code", { code: "" }],
    ["a code given twice", { code: ["a", "b"] }],
    ["a very long code", { code: "x".repeat(5000) }],
  ])("refuses a callback with %s, spends the state, and asks Microsoft nothing", async (_n, params) => {
    const c = await waiting();
    const state = new URL(await startVerify(c)).searchParams.get("state")!;
    fake.calls.length = 0;
    const r = await callback({ state, ...params } as Record<string, string | string[]>);
    expect(r.statusCode).toBe(400);
    expect(fake.calls).toEqual([]);
    expect((await lastAudit(c)).detail).toEqual({ kind: "microsoft365", tenant_id: c.tenant, reason: "malformed_callback" });
    expect((await callback({ state, code: "x" })).statusCode).toBe(400);
  });

  it("records an error from the sign-in page by its code only", async () => {
    const c = await waiting();
    const state = new URL(await startVerify(c)).searchParams.get("state")!;
    const r = await callback({ state, error: "access_denied", error_description: "AADSTS50105 PRIVATE-DESCRIPTION", code: "x" });
    expect(r.statusCode).toBe(400);
    expect(await lastAudit(c)).toEqual({
      actor: `manager:${c.mgrId}`,
      event: "integration.verify_refused",
      detail: { kind: "microsoft365", tenant_id: c.tenant, reason: "sign_in_not_completed", error: "access_denied" },
    });
    expect(JSON.stringify(await audit(c))).not.toContain("PRIVATE-DESCRIPTION");
  });

  it("refuses an expired sign-in state, and one whose consent has been replaced by another tenant's", async () => {
    const c = await waiting();
    const expired = await startVerify(c);
    await q("update integration_consent_states set created_at = now() - interval '16 minutes', expires_at = now() - interval '1 minute' where clinic_id = $1", [c.id]);
    expect((await signedIn(expired)).statusCode).toBe(400);

    const stale = await startVerify(c);
    const second = randomUUID();
    fake.addTenant(second, { displayName: "Second" });
    expect((await consent(await start(c), second)).statusCode).toBe(200);
    // The sign-in was for the first tenant; the waiting consent is now the second's.
    expect((await signedIn(stale)).statusCode).toBe(400);
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    await signedInAndConfirmed(c, await startVerify(c));
    expect(await link(c)).toMatchObject({ status: "connected", tenant_id: second });
  });

  it("links nothing when the tenant's signing keys cannot be read", async () => {
    const c = await waiting();
    fake.intercept = (x) => (x.path.endsWith("/discovery/v2.0/keys") ? { status: 404, body: "FAKE-BODY-TEXT" } : undefined);
    const r = await signedIn(await startVerify(c));
    expect(r.statusCode).toBe(403);
    expect((await lastAudit(c)).detail).toEqual({ kind: "microsoft365", tenant_id: c.tenant, reason: "keys_unavailable" });
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    expect(JSON.stringify(await audit(c))).not.toContain("FAKE-BODY-TEXT");
  });

  it("answers with fixed pages only, reflects nothing and never redirects", async () => {
    const c = await waiting();
    const marker = "REFLECT-ME-91c2";
    const hostile = { redirect_uri: `https://evil.test/${marker}`, next: `//evil.test/${marker}`, session_state: marker, error_uri: `https://evil.test/${marker}` };
    const other = await waiting();
    const back = new URL(fake.signIn(await startVerify(c)));
    const responses = [
      await callback({ code: back.searchParams.get("code")!, state: back.searchParams.get("state")!, ...hostile }),
      await callback({ code: `<script>${marker}</script>`, state: new URL(await startVerify(other)).searchParams.get("state")!, ...hostile }),
      await callback({ code: marker, state: `m365v_${"A".repeat(32)}`, ...hostile }),
    ];
    expect(responses.map((r) => r.statusCode)).toEqual([200, 403, 400]);
    expect(new Set(responses.map((r) => r.body)).size).toBe(2);
    for (const r of responses) {
      expect(r.body).not.toContain(marker);
      expect(r.body).not.toContain(c.tenant);
      expect(r.headers.location).toBeUndefined();
      expect(r.headers["content-security-policy"]).toBe("default-src 'none'; frame-ancestors 'none'");
      expect(r.headers["cache-control"]).toBe("no-store");
    }
  });
});

describe("the manager's confirmation", () => {
  const asConnector = async <T extends pg.QueryResultRow>(sql: string, params: unknown[] = []) => {
    const client = await pool.connect();
    try {
      await client.query("begin");
      await client.query("set local role cyreva_connector");
      const out = await client.query<T>(sql, params);
      await client.query("commit");
      return out.rows;
    } finally {
      client.release();
    }
  };
  /** A clinic whose claimed tenant has been signed in to by its Global Administrator; the page with the code. */
  async function signedInClinic(provider = prov) {
    const c = await newClinic(provider);
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    const page = await signedIn(await startVerify(c));
    expect(page.statusCode, page.body).toBe(200);
    return { c, code: codeOn(page.body)!, page };
  }
  const status = async (c: Clinic) => (await call(c.mgr, "GET", base(c))).json().integration;

  it("one sign-in link opened by another organisation's Global Administrator does not link that organisation to the clinic that sent it", async () => {
    // The victim clinic (another provider) has only let the app into its tenant: step 1.
    const victim = await newClinic(prov2);
    expect((await consent(await start(victim), victim.tenant)).statusCode).toBe(200);
    // The attacker's manager makes the consent callback up himself, with the victim's tenant ID ...
    const attacker = await newClinic();
    expect((await consent(await start(attacker), victim.tenant)).statusCode).toBe(200);
    // ... and sends the sign-in link to the victim's Global Administrator, who opens it and signs in.
    const page = await signedIn(await startVerify(attacker));
    expect(page.statusCode).toBe(200);

    // That connected nothing.
    expect(await link(attacker)).toMatchObject({ status: "unverified", tenant_id: null });
    expect(await q("select 1 from integration_tenants where tenant_id = $1", [victim.tenant])).toEqual([]);
    expect(await asConnector("select 1 from connector_integrations() where clinic_id = $1", [attacker.id])).toEqual([]);
    expect((await call(attacker.mgr, "GET", `/v1/clinics/${attacker.id}/identity-accounts?removed=include`)).json().accounts).toEqual([]);

    // The administrator was told whom the sign-in was for: the attacker's clinic and provider, not their own.
    const names = (
      await q<{ clinic: string; provider: string }>(
        "select c.name as clinic, p.name as provider from clinics c join providers p on p.id = c.provider_id where c.id = $1",
        [attacker.id],
      )
    )[0]!;
    expect(page.body).toMatch(CONFIRM_PAGE);
    expect(page.body).toContain(`<dd id="clinic">${names.clinic}</dd>`);
    expect(page.body).toContain('<dd id="provider">Cyreva</dd>');
    expect(page.body).toContain("not connected yet");
    // Nothing of the tenant is on the page.
    expect(page.body).not.toContain(victim.tenant);
    expect(page.body).not.toContain(fake.tenants.get(victim.tenant)!.displayName);

    // The code is only on that page. The attacker's manager does not have it; neither the API's
    // answers nor the audit log give it to him, and guessing ends after five attempts.
    const code = codeOn(page.body)!;
    const seen = JSON.stringify(await status(attacker)) + JSON.stringify(await audit(attacker));
    expect(seen).not.toContain(code);
    expect(seen).not.toContain(code.replace("-", ""));
    for (const left of [4, 3, 2, 1, 0]) {
      const guess = await confirmCode(attacker, `GUESS-${left}AA`);
      expect(guess.statusCode).toBe(403);
      expect(guess.json().attemptsLeft).toBe(left);
    }
    // After the fifth the real code is worth nothing.
    expect((await confirmCode(attacker, code)).statusCode).toBe(409);
    expect(await link(attacker)).toMatchObject({ status: "unverified", tenant_id: null });

    // The victim is not locked out: its own sign-in and its own manager's confirmation connect it.
    await signedInAndConfirmed(victim, await startVerify(victim));
    expect(await link(victim)).toMatchObject({ status: "connected", tenant_id: victim.tenant });
    // And from then on the attacker's sign-in link gets no code at all.
    expect((await signedIn(await startVerify(attacker))).statusCode).toBe(409);
    expect(fake.writes()).toEqual([]);
  });

  it("the page shows the clinic and provider names from the database, HTML-escaped, and a code from an unambiguous alphabet", async () => {
    const hostileProvider = await id("insert into providers (name) values ($1) returning id", ['<b>Prov</b> & "Co" \'x\'']);
    const c = await newClinic(hostileProvider);
    await q("update clinics set name = $2 where id = $1", [c.id, "<script>alert(1)</script> Clinic"]);
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    const first = await signedIn(await startVerify(c));
    expect(first.statusCode).toBe(200);
    expect(first.body).toContain('<dd id="clinic">&#60;script&#62;alert(1)&#60;/script&#62; Clinic</dd>');
    expect(first.body).toContain('<dd id="provider">&#60;b&#62;Prov&#60;/b&#62; &#38; &#34;Co&#34; &#39;x&#39;</dd>');
    expect(first.body).not.toContain("<script>");
    expect(first.body).not.toContain("<b>");
    expect(first.headers["content-security-policy"]).toBe("default-src 'none'; frame-ancestors 'none'");
    expect(first.headers["cache-control"]).toBe("no-store");
    expect(first.headers.location).toBeUndefined();

    // At least eight characters, none of 0, 1, I, L, O; a new one for every sign-in.
    const code = codeOn(first.body)!;
    expect(code).toMatch(/^[A-HJKMNP-Z2-9]{4}-[A-HJKMNP-Z2-9]{4}$/);
    const second = codeOn((await signedIn(await startVerify(c))).body)!;
    expect(second).not.toBe(code);
    const many = new Set(Array.from({ length: 500 }, () => newConfirmationCode()));
    expect(many.size).toBe(500);
    for (const one of many) expect(one).toMatch(/^[A-HJKMNP-Z2-9]{8}$/);

    // Stored hashed only; the newer sign-in replaced the older confirmation.
    const dump =
      JSON.stringify(await q("select * from integration_confirmations where clinic_id = $1", [c.id])) + JSON.stringify(await audit(c));
    for (const x of [code, second]) {
      expect(dump).not.toContain(x);
      expect(dump).not.toContain(x.replace("-", ""));
    }
    expect((await q("select 1 from integration_confirmations where clinic_id = $1", [c.id])).length).toBe(1);
    expect((await confirmCode(c, code)).statusCode).toBe(403);
    // Typed in lower case, with spaces: still the code.
    const typed = ` ${second.toLowerCase().replace("-", " ")} `;
    expect((await confirmCode(c, typed)).statusCode).toBe(200);
    expect(await link(c)).toMatchObject({ status: "connected", tenant_id: c.tenant });
  });

  it("only the clinic's own manager can confirm; nobody else's request counts as an attempt", async () => {
    const { c, code } = await signedInClinic();
    const other = await newClinic();
    expect((await confirmCode(c, code, "")).statusCode).toBe(401);
    expect((await confirmCode(c, code, t.tech)).statusCode).toBe(403);
    expect((await confirmCode(c, code, t.ai)).statusCode).toBe(403);
    expect((await confirmCode(c, code, other.mgr)).statusCode).toBe(404);
    // A technician is turned away for the role, whatever the provider.
    expect((await confirmCode(c, code, t.techOther)).statusCode).toBe(403);
    // Another clinic's manager cannot spend it at their own address either.
    expect((await confirmCode(other, code)).statusCode).toBe(409);
    for (const body of [{}, { code: 12345678 }, { code: "" }, { code, clinicId: other.id }, { code: "x".repeat(65) }]) {
      expect((await call(c.mgr, "POST", `${base(c)}/confirm`, body)).statusCode, JSON.stringify(body)).toBe(400);
    }
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    expect((await status(c)).confirmation.attemptsLeft).toBe(5);
    expect((await confirmCode(c, code)).statusCode).toBe(200);
    // Used once.
    const again = await confirmCode(c, code);
    expect(again.statusCode).toBe(409);
    expect((await audit(c)).filter((a) => a.event === "integration.connected").length).toBe(1);
  });

  it("a wrong code is counted and audited without the code; the fifth discards the confirmation", async () => {
    const { c, code } = await signedInClinic();
    const wrong = ["AAAA-AAAA", "not a code", code.slice(0, 8), "zzzz2222"];
    for (const [i, guess] of wrong.entries()) {
      const r = await confirmCode(c, guess);
      expect(r.statusCode).toBe(403);
      expect(r.json()).toEqual({ error: "the confirmation code is not correct", attemptsLeft: 4 - i });
      expect(await lastAudit(c)).toEqual({
        actor: `manager:${c.mgrId}`,
        event: "integration.confirm_refused",
        detail: { kind: "microsoft365", reason: "wrong_code", tenant_id: c.tenant, attempts_left: 4 - i },
      });
    }
    expect((await status(c)).confirmation.attemptsLeft).toBe(1);
    const fifth = await confirmCode(c, "BBBB-BBBB");
    expect(fifth.statusCode).toBe(403);
    expect(fifth.json().attemptsLeft).toBe(0);
    expect((await lastAudit(c)).detail).toEqual({ kind: "microsoft365", reason: "discarded", tenant_id: c.tenant, attempts_left: 0 });
    expect((await status(c)).confirmation).toBeNull();
    expect(await q("select 1 from integration_confirmations where clinic_id = $1", [c.id])).toEqual([]);
    const late = await confirmCode(c, code);
    expect(late.statusCode).toBe(409);
    expect((await lastAudit(c)).detail).toEqual({ kind: "microsoft365", reason: "no_pending" });
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    const log = JSON.stringify(await audit(c));
    for (const x of [...wrong, "BBBB-BBBB", code, code.replace("-", "")]) expect(log, x).not.toContain(x);
    // The administrator signs in again: a new code, five new attempts.
    await signedInAndConfirmed(c, await startVerify(c));
    expect((await link(c))!.status).toBe("connected");
  });

  it("the code expires after ten minutes", async () => {
    const { c, code } = await signedInClinic();
    const expiresAt = new Date((await status(c)).confirmation.expiresAt).getTime();
    expect(expiresAt - Date.now()).toBeGreaterThan(9 * 60_000);
    expect(expiresAt - Date.now()).toBeLessThanOrEqual(10 * 60_000 + 5000);
    await q(
      "update integration_confirmations set created_at = now() - interval '10 minutes', expires_at = now() - interval '1 second' where clinic_id = $1",
      [c.id],
    );
    expect((await status(c)).confirmation).toBeNull();
    const r = await confirmCode(c, code);
    expect(r.statusCode).toBe(409);
    expect(r.json().error).toMatch(/expired/);
    expect((await lastAudit(c)).detail).toEqual({ kind: "microsoft365", reason: "expired" });
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
  });

  it("the code belongs to one chain: a newer consent callback, or a disconnect, makes it worthless", async () => {
    const a = await signedInClinic();
    // Another consent callback for the same clinic, here even naming the same tenant.
    expect((await consent(await start(a.c), a.c.tenant)).statusCode).toBe(200);
    expect((await confirmCode(a.c, a.code)).statusCode).toBe(409);
    expect(await link(a.c)).toMatchObject({ status: "unverified", tenant_id: null });

    const b = await signedInClinic();
    expect((await call(b.c.mgr, "DELETE", base(b.c))).statusCode).toBe(200);
    expect((await confirmCode(b.c, b.code)).statusCode).toBe(409);
    expect(await link(b.c)).toMatchObject({ status: "disconnected", tenant_id: null });

    // A sign-in link made before the newer consent is refused as well.
    const c = await newClinic();
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    const stale = await startVerify(c);
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    expect((await signedIn(stale)).statusCode).toBe(400);
    expect((await status(c)).confirmation).toBeNull();
  });

  it("a tenant taken by another clinic between the sign-in and the confirmation is not linked", async () => {
    const owner = await newClinic();
    const late = await newClinic();
    expect((await consent(await start(late), owner.tenant)).statusCode).toBe(200);
    const page = await signedIn(await startVerify(late));
    expect(page.statusCode).toBe(200);
    await connect(owner);
    const r = await confirmCode(late, codeOn(page.body)!);
    expect(r.statusCode).toBe(409);
    expect((await lastAudit(late)).detail).toMatchObject({ reason: "tenant_linked_to_another_clinic", tenant_id: owner.tenant });
    expect(await link(late)).toMatchObject({ status: "unverified", tenant_id: null });
    expect(await link(owner)).toMatchObject({ status: "connected", tenant_id: owner.tenant });
  });
});

describe("the consent callback says nothing about a tenant", () => {
  it("the same status, the same page and the same stored claim for a tenant of another clinic, a consented one, an unconsented one and one that does not exist; Microsoft is not asked", async () => {
    const owner = await newClinic(prov2);
    await connect(owner);
    const consented = randomUUID();
    fake.addTenant(consented, { displayName: "Consented, nobody's" });
    const unconsented = randomUUID();
    fake.addTenant(unconsented, { displayName: "Never consented" });
    fake.tenants.get(unconsented)!.consented = false;
    const unknown = randomUUID();

    const prober = await newClinic();
    fake.calls.length = 0;
    const seen: { status: number; body: string; integration: Record<string, unknown>; verify: number }[] = [];
    for (const tenant of [owner.tenant, consented, unconsented, unknown]) {
      const r = await consent(await start(prober), tenant);
      const integration = (await call(prober.mgr, "GET", base(prober))).json().integration as Record<string, unknown>;
      expect(integration.pendingTenantId).toBe(tenant);
      const v = await call(prober.mgr, "POST", `${base(prober)}/verify`);
      seen.push({
        status: r.statusCode,
        body: r.body,
        integration: { ...integration, pendingTenantId: "x", consentedAt: "x" },
        verify: v.statusCode,
      });
      expect((await lastAudit(prober)).event).toBe("integration.verify_started");
    }
    expect(seen.map((x) => x.status)).toEqual([200, 200, 200, 200]);
    expect(seen.map((x) => x.verify)).toEqual([201, 201, 201, 201]);
    expect(new Set(seen.map((x) => x.body)).size).toBe(1);
    expect(new Set(seen.map((x) => JSON.stringify(x.integration))).size).toBe(1);
    expect(seen[0]!.integration).toMatchObject({ status: "unverified", tenantId: null, tenantName: null });
    // No request left the server for any of them.
    expect(fake.calls).toEqual([]);
    expect((await audit(prober)).filter((a) => a.event === "integration.connect_refused")).toEqual([]);
  });
});

describe("a state is tied to the API session that started it", () => {
  it("revoking the token a connection was started with ends it, although the same manager has another live token", async () => {
    const c = await newClinic();
    const client = await pool.connect();
    let second: string;
    try {
      second = await issueApiToken(client, { kind: "manager", userId: c.mgrId, clinicId: c.id });
    } finally {
      client.release();
    }
    const state = await start(c, c.mgr);
    await q("update api_tokens set revoked_at = now() where token_hash = $1", [hashToken(c.mgr)]);
    expect((await call(second, "GET", base(c))).statusCode).toBe(200);
    const r = await consent(state, c.tenant);
    expect(r.statusCode).toBe(400);
    expect(await link(c)).toMatchObject({ status: "pending", tenant_id: null });

    // The same for a sign-in link.
    expect((await consent(await start(c, second), c.tenant)).statusCode).toBe(200);
    const third = await (async () => {
      const cl = await pool.connect();
      try {
        return await issueApiToken(cl, { kind: "manager", userId: c.mgrId, clinicId: c.id });
      } finally {
        cl.release();
      }
    })();
    const url = await startVerify(c, second);
    await q("update api_tokens set revoked_at = now() where token_hash = $1", [hashToken(second)]);
    fake.calls.length = 0;
    expect((await signedIn(url)).statusCode).toBe(400);
    expect(fake.calls).toEqual([]);
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    // What is stored for the session is its ID, never the token or its hash.
    const dump = JSON.stringify(await q("select * from integration_consent_states where clinic_id = $1", [c.id]));
    for (const token of [c.mgr, second, third]) {
      expect(dump).not.toContain(token);
      expect(dump).not.toContain(hashToken(token).toString("hex"));
      expect(dump).not.toContain(hashToken(token).toString("base64"));
    }
    // With the token still live it works.
    await signedInAndConfirmed({ ...c, mgr: third }, await startVerify(c, third));
    expect((await link(c))!.status).toBe("connected");
  });
});

describe("the request log", () => {
  it("never holds a query string: not the sign-in code, not the state, not the tenant", async () => {
    const lines: string[] = [];
    const graph = new GraphClient({ clientId: CLIENT_ID, credential: secretCredential(SECRET), fetch: (u, i) => fake.fetch(u, i) });
    const logged = buildApp(pool, {
      logger: { ...requestLogOptions, level: "trace", stream: { write: (line: string) => void lines.push(line) } },
      m365: {
        clientId: CLIENT_ID,
        redirectUri: REDIRECT,
        verifyTenant: (tenant) => graph.getOrganization(tenant),
        verifySignIn: (tenant, proof) => graph.verifyAdministratorSignIn(tenant, { ...proof, redirectUri: REDIRECT }),
      },
    });
    try {
      const c = await newClinic();
      const state = await start(c);
      expect((await consent(state, c.tenant, {}, logged)).statusCode).toBe(200);
      const back = new URL(fake.signIn(await startVerify(c)));
      const code = back.searchParams.get("code")!;
      const signInState = back.searchParams.get("state")!;
      const page = await callback({ code, state: signInState }, "GET", logged);
      expect(page.statusCode).toBe(200);
      // A refused one, a malformed one, and an authenticated route with a query.
      await callback({ code: "made-up-code-123", state: `m365v_${"B".repeat(32)}` }, "GET", logged);
      await callback({ state: "not-a-state-456" }, "GET", logged);
      await logged.inject({
        method: "GET",
        url: `/v1/clinics/${c.id}/identity-accounts?removed=include`,
        headers: { authorization: `Bearer ${c.mgr}` },
      });
      const r = await logged.inject({
        method: "POST",
        url: `${base(c)}/confirm`,
        headers: { authorization: `Bearer ${c.mgr}` },
        payload: { code: codeOn(page.body)! },
      });
      expect(r.statusCode).toBe(200);

      const log = lines.join("");
      // The requests were logged ...
      const urls = lines.map((l) => (JSON.parse(l) as { req?: { url?: string } }).req?.url).filter((u) => u !== undefined);
      expect(urls.filter((u) => u === CALLBACK).length).toBe(4);
      expect(urls).toContain(`/v1/clinics/${c.id}/identity-accounts`);
      // ... without anything that came after the question mark.
      for (const secret of [code, state, signInState, state.slice(5), signInState.slice(6), "made-up-code-123", "not-a-state-456", c.tenant, c.mgr, codeOn(page.body)!]) {
        expect(log, secret).not.toContain(secret);
      }
      for (const fragment of ["code=", "state=", "tenant=", "admin_consent", "removed=", "?"]) {
        expect(urls.join("\\n"), fragment).not.toContain(fragment);
      }
      expect(log).not.toMatch(/[?&](code|state)=/);
    } finally {
      await logged.close();
    }
  });

  it("pathOnly cuts at the first ? or #", () => {
    expect(pathOnly("/a/b?code=1&state=2")).toBe("/a/b");
    expect(pathOnly("/a/b#code=1")).toBe("/a/b");
    expect(pathOnly("/a/b")).toBe("/a/b");
    expect(pathOnly("?x")).toBe("");
    expect(pathOnly(undefined)).toBeUndefined();
  });
});

describe("TRUST_PROXY cannot be set to believe everyone", () => {
  const WIDE = [
    "0.0.0.0/0",
    "::/0",
    "0.0.0.0/1,128.0.0.0/1",
    "::/1,8000::/1",
    "10.0.0.0/7",
    "10.0.0.1,0.0.0.0/4",
    "::ffff:0:0/96",
    "::ffff:10.0.0.1",
    "0:0:0:0:0:ffff:a00:1/104",
    Array.from({ length: 33 }, (_, i) => `10.0.0.${i}`).join(","),
  ];

  it("ranges wider than /8, IPv4-mapped forms and long lists are refused as a configuration error", () => {
    for (const bad of WIDE) expect(() => trustProxyFromEnv({ TRUST_PROXY: bad }), bad).toThrow(ProxyConfigError);
    for (const good of ["10.0.0.0/8", "fd00::/8", "192.0.2.7", "2001:db8::1", "ffff::1", Array.from({ length: 32 }, (_, i) => `10.0.0.${i}`).join(",")]) {
      expect(() => trustProxyFromEnv({ TRUST_PROXY: good }), good).not.toThrow();
    }
  });

  it("everything the parser accepts, Fastify accepts too: buildApp never throws on it", async () => {
    // The parser asks the address library Fastify itself uses.
    expect(typeof fastifyCompile()).toBe("function");
    for (const value of ["1", "16", "10.0.0.0/8", "fd00::/8,127.0.0.1", "192.0.2.7/32", "2001:db8::/32", "ffff::1", "fe80::1"]) {
      const built = build(undefined, trustProxyFromEnv({ TRUST_PROXY: value }));
      await built.close();
    }
  });

  it("a direct caller cannot choose the address it is counted under by sending X-Forwarded-For", async () => {
    // What 0.0.0.0/1,128.0.0.0/1 did before it was refused: every sender was a "proxy".
    const limited = build({ perAddress: 2, total: 100, windowMs: 60_000 }, trustProxyFromEnv({ TRUST_PROXY: "10.0.0.0/8" }));
    try {
      const from = (forwardedFor: string) =>
        limited.inject({
          method: "GET",
          url: `${CALLBACK}?admin_consent=True&tenant=${randomUUID()}&state=m365_${"y".repeat(32)}`,
          remoteAddress: "203.0.113.9",
          headers: { "x-forwarded-for": forwardedFor },
        });
      expect((await from("6.6.6.1")).statusCode).toBe(400);
      expect((await from("6.6.6.2")).statusCode).toBe(400);
      expect((await from("6.6.6.3")).statusCode).toBe(429);
    } finally {
      await limited.close();
    }
  });

  it("warns when the callback is behind HTTPS and TRUST_PROXY is unset, and only then", () => {
    expect(trustProxyWarning(REDIRECT, undefined)).toMatch(/TRUST_PROXY is not set/);
    expect(trustProxyWarning(REDIRECT, 1)).toBeUndefined();
    expect(trustProxyWarning(REDIRECT, ["10.0.0.0/8"])).toBeUndefined();
    expect(trustProxyWarning("http://127.0.0.1:8080/v1/integrations/microsoft365/callback", undefined)).toBeUndefined();
    expect(trustProxyWarning(undefined, undefined)).toBeUndefined();
  });
});

describe("a tenant stays reserved for its clinic", () => {
  const reservations = (c: Clinic, token = t.tech) => call(token, "GET", `${base(c)}/tenant-reservations`);
  const release = (c: Clinic, tenant: string, token = t.tech) => call(token, "DELETE", `${base(c)}/tenant-reservations/${tenant}`);

  it("also after the clinic has moved to another tenant", async () => {
    const d = await newClinic();
    const other = await newClinic();
    await connect(d);
    const second = randomUUID();
    fake.addTenant(second, { displayName: "Second" });
    await connect(d, second);
    expect(await link(d)).toMatchObject({ status: "connected", tenant_id: second });
    // No link names the first tenant any more. It is still D's.
    expect(await q("select 1 from integrations where tenant_id = $1", [d.tenant])).toEqual([]);
    // The other clinic's claim is recorded (the callback never says whose a tenant is) and goes no further.
    expect((await consent(await start(other), d.tenant)).statusCode).toBe(200);
    const r = await signedIn(await startVerify(other));
    expect(r.statusCode).toBe(409);
    expect(codeOn(r.body)).toBeUndefined();
    expect((await lastAudit(other)).detail).toMatchObject({ reason: "tenant_linked_to_another_clinic", tenant_id: d.tenant });
    expect(await link(other)).toMatchObject({ status: "unverified", tenant_id: null });
    expect((await reservations(d)).json().reservations.map((x: { tenantId: string }) => x.tenantId)).toEqual([d.tenant, second]);
  });

  it("a technician of the provider can release it once the clinic is no longer connected to it; this is audited", async () => {
    const d = await newClinic();
    const other = await newClinic();
    await connect(d);

    expect((await release(d, d.tenant, "")).statusCode).toBe(401);
    expect((await release(d, d.tenant, d.mgr)).statusCode).toBe(403);
    expect((await release(d, d.tenant, t.ai)).statusCode).toBe(403);
    expect((await release(d, d.tenant, t.techOther)).statusCode).toBe(404);
    expect((await release(d, "not-a-tenant")).statusCode).toBe(404);
    expect((await release(d, randomUUID())).statusCode).toBe(404);
    // Not through another clinic's address.
    expect((await release(other, d.tenant)).statusCode).toBe(404);
    // Not while the clinic is connected to it.
    const live = await release(d, d.tenant);
    expect(live.statusCode).toBe(409);
    expect((await audit(d)).filter((a) => a.event === "integration.tenant_released")).toEqual([]);
    expect(await link(d)).toMatchObject({ status: "connected", tenant_id: d.tenant });

    expect((await call(d.mgr, "DELETE", base(d))).statusCode).toBe(200);
    expect((await consent(await start(other), d.tenant)).statusCode).toBe(200);
    expect((await signedIn(await startVerify(other))).statusCode).toBe(409);
    expect(await link(other)).toMatchObject({ status: "unverified", tenant_id: null });
    const r = await release(d, d.tenant.toUpperCase());
    expect(r.statusCode).toBe(200);
    expect(r.json()).toEqual({ status: "released", tenantId: d.tenant });
    expect(await lastAudit(d)).toEqual({
      actor: "technician:tech-1",
      event: "integration.tenant_released",
      detail: { kind: "microsoft365", tenant_id: d.tenant },
    });
    expect((await release(d, d.tenant)).statusCode).toBe(404);
    expect((await reservations(d, d.mgr)).json()).toEqual({ reservations: [] });
    expect((await reservations(d, t.ai)).statusCode).toBe(403);

    // The other clinic can now be linked to it, by all three steps.
    await connect(other, d.tenant);
    expect(await link(other)).toMatchObject({ status: "connected", tenant_id: d.tenant });
  });
});

describe("a connection attempt ends with the link, or with its starter", () => {
  it("a disconnect spends every open state: a consent approved afterwards does not reconnect the clinic", async () => {
    const c = await newClinic();
    await connect(c);
    const state = await start(c);
    expect((await call(c.mgr, "DELETE", base(c))).statusCode).toBe(200);
    // The administrator approves the old consent link afterwards.
    fake.calls.length = 0;
    const r = await consent(state, c.tenant);
    expect(r.statusCode).toBe(400);
    expect(r.body).toMatch(FAILED_PAGE);
    expect(await link(c)).toMatchObject({ status: "disconnected" });
    expect(fake.calls).toEqual([]);
    expect((await audit(c)).at(-1)!.event).toBe("integration.disconnected");
  });

  it("the same for a sign-in that was under way", async () => {
    const c = await newClinic();
    expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
    const url = await startVerify(c);
    expect((await call(c.mgr, "DELETE", base(c))).statusCode).toBe(200);
    fake.calls.length = 0;
    expect((await signedIn(url)).statusCode).toBe(400);
    expect(fake.calls).toEqual([]);
    expect(await link(c)).toMatchObject({ status: "disconnected", tenant_id: null });
    expect(await q("select 1 from integration_consent_states where clinic_id = $1 and (used_at is null or code_verifier is not null)", [c.id])).toEqual([]);
    // Another clinic's open attempt is untouched.
    const other = await newClinic();
    const otherState = await start(other);
    expect((await call(c.mgr, "DELETE", base(c))).statusCode).toBe(409);
    expect((await consent(otherState, other.tenant)).statusCode).toBe(200);
  });

  it("a manager whose token was revoked or has expired cannot complete what they started", async () => {
    const c = await newClinic();
    const state = await start(c);
    await q("update api_tokens set revoked_at = now() where user_id = $1", [c.mgrId]);
    expect((await consent(state, c.tenant)).statusCode).toBe(400);
    expect(await link(c)).toMatchObject({ status: "pending", tenant_id: null });
    expect(fake.calls).toEqual([]);

    const d = await newClinic();
    expect((await consent(await start(d), d.tenant)).statusCode).toBe(200);
    const url = await startVerify(d);
    await q("update api_tokens set expires_at = now() - interval '1 second' where user_id = $1", [d.mgrId]);
    fake.calls.length = 0;
    expect((await signedIn(url)).statusCode).toBe(400);
    expect(fake.calls).toEqual([]);
    expect(await link(d)).toMatchObject({ status: "unverified", tenant_id: null });
  });

  it("a technician whose token was revoked cannot either", async () => {
    const c = await newClinic();
    const client = await pool.connect();
    let token: string;
    try {
      token = await issueApiToken(client, { kind: "technician", principalId: "tech-leaving", providerId: prov });
    } finally {
      client.release();
    }
    const state = await start(c, token);
    await q("update api_tokens set revoked_at = now() where principal_id = 'tech-leaving'");
    expect((await consent(state, c.tenant)).statusCode).toBe(400);
    expect(await link(c)).toMatchObject({ status: "pending" });
  });
});

describe("the callback's rate limit", () => {
  const wellFormed = `m365_${"x".repeat(32)}`;

  it("requests that are turned away do not use up the total", async () => {
    const c = await newClinic();
    const state = await start(c);
    const limited = build({ perAddress: 3, total: 5, windowMs: 60_000 });
    try {
      const from = (remoteAddress: string, s = wellFormed) =>
        limited.inject({ method: "GET", url: `${CALLBACK}?admin_consent=True&tenant=${c.tenant}&state=${s}`, remoteAddress });
      // One address keeps asking long after it was turned away.
      for (let i = 0; i < 3; i++) expect((await from("203.0.113.5")).statusCode).toBe(400);
      for (let i = 0; i < 50; i++) expect((await from("203.0.113.5")).statusCode).toBe(429);
      // The administrator, coming from another address, is still let in.
      const r = await from("198.51.100.7", state);
      expect(r.statusCode).toBe(200);
      expect(r.body).toMatch(CONSENT_PAGE);
    } finally {
      await limited.close();
    }
  });

  it("a state of the wrong shape is refused before the limiter and uses up nothing", async () => {
    const c = await newClinic();
    const state = await start(c);
    const limited = build({ perAddress: 2, total: 2, windowMs: 60_000 });
    try {
      const from = (remoteAddress: string, s: string) =>
        limited.inject({ method: "GET", url: `${CALLBACK}?admin_consent=True&tenant=${c.tenant}&state=${encodeURIComponent(s)}`, remoteAddress });
      for (let i = 0; i < 40; i++) {
        const r = await from("203.0.113.5", ["", "m365_short", "x".repeat(37), `m365x_${"A".repeat(32)}`][i % 4]!);
        expect(r.statusCode).toBe(400);
        expect(r.body).toMatch(FAILED_PAGE);
      }
      expect((await limited.inject({ method: "GET", url: CALLBACK, remoteAddress: "203.0.113.5" })).statusCode).toBe(400);
      // Neither that address's allowance nor the total was touched.
      expect((await from("203.0.113.5", wellFormed)).statusCode).toBe(400);
      expect((await from("203.0.113.5", state)).statusCode).toBe(200);
      expect((await from("203.0.113.5", wellFormed)).statusCode).toBe(429);
    } finally {
      await limited.close();
    }
  });

  it("the limiter itself: per key, a total of admitted requests, a new window, and a bounded table", () => {
    const allowed = windowLimiter({ perAddress: 2, total: 3, windowMs: 1000 });
    expect([allowed("a", 0), allowed("a", 1), allowed("a", 2), allowed("a", 3)]).toEqual([true, true, false, false]);
    expect(allowed("b", 4)).toBe(true);
    // The total is reached by three admitted requests, not by the five made.
    expect(allowed("c", 5)).toBe(false);
    expect(allowed("c", 999)).toBe(false);
    expect(allowed("c", 1000)).toBe(true);
    expect(allowed("a", 1001)).toBe(true);
  });

  it("behind a reverse proxy the client's address is taken from X-Forwarded-For only when the proxy is trusted", async () => {
    const proxy = "10.1.2.3";
    const from = (target: FastifyInstance, forwardedFor: string) =>
      target.inject({
        method: "GET",
        url: `${CALLBACK}?admin_consent=True&tenant=${randomUUID()}&state=${wellFormed}`,
        remoteAddress: proxy,
        headers: { "x-forwarded-for": forwardedFor },
      });

    // Not configured: every caller is the proxy, and the header is ignored whatever it says.
    const plain = build({ perAddress: 2, total: 100, windowMs: 60_000 });
    try {
      expect((await from(plain, "198.51.100.1")).statusCode).toBe(400);
      expect((await from(plain, "198.51.100.2")).statusCode).toBe(400);
      expect((await from(plain, "198.51.100.3")).statusCode).toBe(429);
    } finally {
      await plain.close();
    }

    // The proxy is trusted: each client has its own allowance.
    for (const trust of [1, [proxy], ["10.0.0.0/8"]] as (number | string[])[]) {
      const trusted = build({ perAddress: 2, total: 100, windowMs: 60_000 }, trust);
      try {
        expect((await from(trusted, "198.51.100.1")).statusCode).toBe(400);
        expect((await from(trusted, "198.51.100.1")).statusCode).toBe(400);
        expect((await from(trusted, "198.51.100.1")).statusCode).toBe(429);
        expect((await from(trusted, "198.51.100.2")).statusCode).toBe(400);
        // A client cannot pick its own address: only the entry the proxy added counts.
        expect((await from(trusted, "203.0.113.99, 198.51.100.1")).statusCode).toBe(429);
      } finally {
        await trusted.close();
      }
    }

    // A sender that is not one of the named proxies is not believed.
    const elsewhere = build({ perAddress: 2, total: 100, windowMs: 60_000 }, ["192.0.2.1"]);
    try {
      expect((await from(elsewhere, "198.51.100.1")).statusCode).toBe(400);
      expect((await from(elsewhere, "198.51.100.2")).statusCode).toBe(400);
      expect((await from(elsewhere, "198.51.100.3")).statusCode).toBe(429);
    } finally {
      await elsewhere.close();
    }
  });

  it("TRUST_PROXY is a hop count or a list of proxy addresses, and never 'everyone'", () => {
    expect(trustProxyFromEnv({})).toBeUndefined();
    expect(trustProxyFromEnv({ TRUST_PROXY: "  " })).toBeUndefined();
    expect(trustProxyFromEnv({ TRUST_PROXY: "1" })).toBe(1);
    expect(trustProxyFromEnv({ TRUST_PROXY: "2" })).toBe(2);
    expect(trustProxyFromEnv({ TRUST_PROXY: "10.0.0.0/8, 127.0.0.1 ,fd00::/8" })).toEqual(["10.0.0.0/8", "127.0.0.1", "fd00::/8"]);
    for (const bad of ["true", "false", "0", "17", "-1", "loopback", "10.0.0.0/33", "10.0.0.1/", "10.0.0.1,", "example.test", "::1/129", "1.5"]) {
      expect(() => trustProxyFromEnv({ TRUST_PROXY: bad }), bad).toThrow(ProxyConfigError);
    }
  });
});

describe("status, lists and disconnect", () => {
  it("status follows the connection", async () => {
    const c = await newClinic();
    expect((await call(c.mgr, "GET", base(c))).json()).toEqual({ configured: true, integration: null });
    const state = await start(c);
    expect((await call(c.mgr, "GET", base(c))).json().integration).toMatchObject({ status: "pending", tenantId: null });
    await consent(state, c.tenant);
    // Consent alone: the tenant is named as waiting, and nothing of it is shown, not even its name.
    const waiting = (await call(c.mgr, "GET", base(c))).json().integration;
    expect(waiting).toMatchObject({ status: "unverified", tenantId: null, tenantName: null, verifiedAt: null, pendingTenantId: c.tenant });
    expect(JSON.stringify(waiting)).not.toContain(fake.tenants.get(c.tenant)!.displayName);
    expect(waiting.confirmation).toBeNull();
    const v = await signedIn(await startVerify(c));
    expect(v.statusCode).toBe(200);
    // Signed in, not confirmed: still nothing of the tenant, and a confirmation is said to be waiting (never its code).
    const signed = (await call(c.mgr, "GET", base(c))).json().integration;
    expect(signed).toMatchObject({ status: "unverified", tenantId: null, tenantName: null, verifiedAt: null, pendingTenantId: c.tenant });
    expect(signed.confirmation).toEqual({ expiresAt: expect.any(String), attemptsLeft: 5 });
    expect(JSON.stringify(signed)).not.toContain(codeOn(v.body)!.slice(0, 4));
    expect((await confirmCode(c, codeOn(v.body)!)).statusCode).toBe(200);
    const s = (await call(t.ai, "GET", base(c))).json().integration;
    expect(s).toMatchObject({ kind: "microsoft365", status: "connected", tenantId: c.tenant, pendingTenantId: null, lastSyncAt: null, lastError: null, confirmation: null });
    expect(s.verifiedAt).not.toBeNull();
    expect(Object.keys(s).sort()).toEqual([
      "confirmation", "consentedAt", "kind", "lastError", "lastSyncAt", "pendingTenantId", "status", "tenantId", "tenantName", "verifiedAt",
    ]);
  });

  it("lists the clinic's accounts and managed devices, and nobody else's", async () => {
    const a = await newClinic();
    const b = await newClinic();
    await connect(a);
    await connect(b);
    await sync(a, ["zoe@a.test", "Adam@a.test"], ["PC-A"]);
    await sync(b, ["bo@b.test"], ["PC-B"]);

    const accounts = (await call(a.mgr, "GET", `/v1/clinics/${a.id}/identity-accounts`)).json().accounts;
    expect(accounts.map((x: { userPrincipalName: string }) => x.userPrincipalName)).toEqual(["Adam@a.test", "zoe@a.test"]);
    expect(Object.keys(accounts[0]).sort()).toEqual([
      "displayName", "enabled", "externalId", "id", "isAdmin", "lastSignInAt", "mfaRegistered", "provider",
      "removedAt", "syncedAt", "userId", "userPrincipalName", "userType",
    ]);
    const devices = (await call(t.ai, "GET", `/v1/clinics/${a.id}/managed-devices`)).json().devices;
    expect(devices.map((x: { name: string }) => x.name)).toEqual(["PC-A"]);

    // Clinic B's manager: own data only, and no way into A's.
    expect((await call(b.mgr, "GET", `/v1/clinics/${b.id}/identity-accounts`)).json().accounts.length).toBe(1);
    for (const path of ["identity-accounts", "managed-devices", "integrations/microsoft365"]) {
      expect((await call(b.mgr, "GET", `/v1/clinics/${a.id}/${path}`)).statusCode, path).toBe(404);
      expect((await call(t.techOther, "GET", `/v1/clinics/${a.id}/${path}`)).statusCode, path).toBe(404);
      expect((await call("", "GET", `/v1/clinics/${a.id}/${path}`)).statusCode, path).toBe(401);
    }
    expect((await call(b.mgr, "DELETE", base(a))).statusCode).toBe(404);
    expect((await link(a))!.status).toBe("connected");
  });

  it("lists are read-only and leave removed rows out unless asked", async () => {
    const c = await newClinic();
    await connect(c);
    await sync(c, ["stays@c.test", "leaves@c.test"]);
    await sync(c, ["stays@c.test"]);
    const url = `/v1/clinics/${c.id}/identity-accounts`;
    expect((await call(c.mgr, "GET", url)).json().accounts.length).toBe(1);
    const all = (await call(c.mgr, "GET", `${url}?removed=include`)).json().accounts;
    expect(all.length).toBe(3);
    expect(all.filter((x: { removedAt: string | null }) => x.removedAt !== null).length).toBe(2);
    expect((await call(c.mgr, "GET", `${url}?removed=yes`)).statusCode).toBe(400);
    for (const method of ["POST", "PUT", "DELETE"] as const) {
      expect((await call(c.mgr, method, url, {})).statusCode).toBe(404);
    }
  });

  it("disconnect is for a manager or technician, marks synced data removed, and is audited", async () => {
    const c = await newClinic();
    await connect(c);
    await sync(c, ["a@c.test", "b@c.test"], ["PC-1"]);
    expect((await call(t.ai, "DELETE", base(c))).statusCode).toBe(403);
    expect((await link(c))!.status).toBe("connected");
    const r = await call(c.mgr, "DELETE", base(c));
    expect(r.statusCode).toBe(200);
    expect(r.json()).toEqual({ status: "disconnected", accountsRemoved: 2, devicesRemoved: 1 });
    expect((await link(c))!).toMatchObject({ status: "disconnected", tenant_id: c.tenant });
    expect((await call(c.mgr, "GET", `/v1/clinics/${c.id}/identity-accounts`)).json().accounts).toEqual([]);
    expect(await lastAudit(c)).toEqual({
      actor: `manager:${c.mgrId}`,
      event: "integration.disconnected",
      detail: { kind: "microsoft365", tenant_id: c.tenant, accounts_removed: 2, devices_removed: 1 },
    });
    expect((await call(t.tech, "DELETE", base(c))).statusCode).toBe(409);
    // The connector no longer sees the link.
    const listed = await q("select 1 from connector_integrations() where clinic_id = $1", [c.id]);
    expect(listed).toEqual([]);
    // Starting again reopens it as pending.
    await start(c);
    expect((await link(c))!.status).toBe("pending");
  });

  it("starting a new connection does not disturb a live one", async () => {
    const c = await newClinic();
    await connect(c);
    await start(c);
    expect((await link(c))!).toMatchObject({ status: "connected", tenant_id: c.tenant });
  });
});

describe("account commands", () => {
  it("are queued for the connector and never handed to a device", async () => {
    const c = await newClinic();
    const user = await id("insert into users (clinic_id, email, display_name, role) values ($1, 'sara@c.test', 'Sara', 'staff') returning id", [c.id]);
    const device = await id("insert into devices (clinic_id, hostname, platform) values ($1, 'pc', 'windows') returning id", [c.id]);
    const r = await call(t.tech, "POST", `/v1/clinics/${c.id}/actions`, { action: "account.lock", targetId: user.toUpperCase() });
    expect(r.statusCode).toBe(201);
    expect(r.json().status).toBe("dispatched");
    expect(await q("select target_kind, target_id, status from commands where action_request_id = $1", [r.json().id])).toEqual([
      { target_kind: "account", target_id: user, status: "queued" },
    ]);

    const as = async (role: string, sql: string, params: unknown[]) => {
      const client = await pool.connect();
      try {
        await client.query("begin");
        await client.query(`set local role ${role}`);
        const out = await client.query(sql, params);
        await client.query("commit");
        return out.rows;
      } finally {
        client.release();
      }
    };
    // A device checking in gets nothing.
    expect(await as("cyreva_gateway", "select id from gateway_checkin($1, $2, '{}'::jsonb, '{}'::uuid[], '[]'::jsonb)", [device, randomUUID()])).toEqual([]);
    // The connector gets it, and its result shows through the API.
    const claimed = await as("cyreva_connector", "select command_id, command_action, target_user from connector_claim_commands($1)", [c.id]);
    expect(claimed).toMatchObject([{ command_action: "account.lock", target_user: user }]);
    await as("cyreva_connector", "select connector_command_result($1, 'refused', 'Microsoft 365 is not connected for this clinic')", [claimed[0].command_id]);
    const shown = (await call(c.mgr, "GET", `/v1/clinics/${c.id}/actions`)).json().actions.find((x: { id: string }) => x.id === r.json().id);
    expect(shown).toMatchObject({ status: "failed", commandStatus: "delivered", resultStatus: "refused", resultDetail: "Microsoft 365 is not connected for this clinic" });
  });

  it("cannot target a user of another clinic, or a device ID", async () => {
    const a = await newClinic();
    const b = await newClinic();
    const device = await id("insert into devices (clinic_id, hostname, platform) values ($1, 'pc', 'windows') returning id", [a.id]);
    for (const targetId of [b.mgrId, device, "not-a-uuid"]) {
      const r = await call(t.tech, "POST", `/v1/clinics/${a.id}/actions`, { action: "account.lock", targetId });
      expect(r.statusCode, targetId).toBe(404);
    }
    expect(await q("select 1 from commands where clinic_id = $1", [a.id])).toEqual([]);
  });

  it("the clinic kill switch cancels a queued AI account command", async () => {
    const c = await newClinic();
    const user = await id("insert into users (clinic_id, email, display_name, role) values ($1, 'sara@c.test', 'Sara', 'staff') returning id", [c.id]);
    expect((await call(t.tech, "PUT", `/v1/clinics/${c.id}/autonomy/account.lock`, { granted: true })).statusCode).toBe(200);
    const r = await call(t.ai, "POST", `/v1/clinics/${c.id}/actions`, { action: "account.lock", targetId: user });
    expect(r.json().outcome).toBe("execute");
    const k = await call(c.mgr, "PUT", `/v1/clinics/${c.id}/ai-kill-switch`, { on: true });
    expect(k.json()).toEqual({ on: true, cancelledCommands: 1 });
    expect(await q("select status from commands where action_request_id = $1", [r.json().id])).toEqual([{ status: "cancelled" }]);
  });
});

describe("server configuration", { timeout: 30_000 }, () => {
  const SERVER = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "server.ts");
  /** Starts server.ts with a database address nothing listens on; it must stop before using it. */
  function run(env: Record<string, string>): Promise<{ code: number; out: string }> {
    const inherited = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("M365_")));
    const child = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", SERVER], {
      env: { ...inherited, DATABASE_URL: "postgres://nobody@127.0.0.1:1/none", PORT: "0", ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (d: Buffer) => (out += d.toString()));
    child.stderr.on("data", (d: Buffer) => (out += d.toString()));
    return new Promise((resolve) => child.on("exit", (code) => resolve({ code: code ?? -1, out })));
  }

  it.each([
    [{ M365_CLIENT_ID: CLIENT_ID }, /no credential/],
    [{ M365_CLIENT_SECRET: SECRET }, /M365_CLIENT_ID/],
    [{ M365_CLIENT_ID: CLIENT_ID, M365_CLIENT_SECRET: SECRET }, /M365_REDIRECT_URI/],
    [{ M365_CLIENT_ID: CLIENT_ID, M365_CLIENT_SECRET: SECRET, M365_REDIRECT_URI: "http://desk.example.test/v1/integrations/microsoft365/callback" }, /M365_REDIRECT_URI/],
    [{ M365_CLIENT_ID: CLIENT_ID, M365_CLIENT_SECRET: SECRET, M365_REDIRECT_URI: "https://desk.example.test/elsewhere" }, /M365_REDIRECT_URI/],
  ])("server.ts stops on a partial or wrong Microsoft 365 configuration (%#)", async (env, message) => {
    const r = await run(env as Record<string, string>);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(message);
    expect(r.out).not.toContain(SECRET);
  });

  it.each(["true", "0", "proxy.example.test", "10.0.0.0/40"])("server.ts stops on TRUST_PROXY=%s", async (value) => {
    const r = await run({ TRUST_PROXY: value });
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/TRUST_PROXY must be a number of proxy hops/);
  });

  it.each(["0.0.0.0/0", "::/0", "0.0.0.0/1,128.0.0.0/1", "::ffff:0:0/96"])(
    "server.ts stops on TRUST_PROXY=%s with a message, not with an uncaught error",
    async (value) => {
      const r = await run({ TRUST_PROXY: value });
      expect(r.code).toBe(1);
      expect(r.out).toMatch(/^TRUST_PROXY (names a range wider than \/8|must be a number of proxy hops)/);
      expect(r.out).not.toMatch(/TypeError|invalid range|\n\s+at /);
      expect(r.out.trim().split("\n").length).toBe(1);
    },
  );

  it("server.ts warns at start when the callback is behind HTTPS and TRUST_PROXY is unset, and not when it is set", async () => {
    const m365 = { M365_CLIENT_ID: CLIENT_ID, M365_CLIENT_SECRET: SECRET, M365_REDIRECT_URI: REDIRECT };
    const unset = await run(m365);
    expect(unset.out).toMatch(/"level":40.*WARNING: M365_REDIRECT_URI is an HTTPS address.*TRUST_PROXY is not set/);
    expect(unset.out).toMatch(/could not check the database login role/);
    expect(unset.out).not.toContain(SECRET);
    for (const env of [{ ...m365, TRUST_PROXY: "1" }, { ...m365, TRUST_PROXY: "10.0.0.0/8" }, {}]) {
      const r = await run(env as Record<string, string>);
      expect(r.out).not.toMatch(/TRUST_PROXY/);
      expect(r.out).toMatch(/could not check the database login role/);
    }
    // A local HTTP redirect address is development: no proxy is implied.
    const local = await run({ ...m365, M365_REDIRECT_URI: "http://127.0.0.1:8080/v1/integrations/microsoft365/callback" });
    expect(local.out).not.toMatch(/TRUST_PROXY/);
  });

  it("server.ts accepts a hop count and a list of proxies (and then stops at the database, which is not there)", async () => {
    for (const value of ["1", "10.0.0.0/8,127.0.0.1"]) {
      const r = await run({ TRUST_PROXY: value });
      expect(r.out).not.toMatch(/TRUST_PROXY/);
      expect(r.out).toMatch(/could not check the database login role/);
    }
  });
});

describe("audit chain", () => {
  it("verifies for every clinic after all of the above", async () => {
    const clinics = await q<{ id: string }>("select id from clinics");
    expect(clinics.length).toBeGreaterThan(20);
    for (const c of clinics) {
      expect((await q<{ v: string | null }>("select audit_log_verify($1) as v", [c.id]))[0]!.v, c.id).toBeNull();
    }
    const events = await q<{ event: string }>("select event from (select distinct event from audit_log where event like 'integration.%') e order by event collate \"C\"");
    expect(events.map((e) => e.event)).toEqual([
      "integration.confirm_refused",
      "integration.connect_refused",
      "integration.connect_started",
      "integration.connected",
      "integration.consent_received",
      "integration.disconnected",
      "integration.sign_in_verified",
      "integration.synced",
      "integration.tenant_released",
      "integration.verify_refused",
      "integration.verify_started",
    ]);
    // Nothing a sign-in carries was written down anywhere.
    const dump =
      JSON.stringify(await q("select * from audit_log")) +
      JSON.stringify(await q("select * from integrations")) +
      JSON.stringify(await q("select * from integration_consent_states")) +
      JSON.stringify(await q("select * from integration_confirmations"));
    for (const secret of ["fake-code-", "eyJ", SECRET, "fake-access-token"]) expect(dump, secret).not.toContain(secret);
  });
});
