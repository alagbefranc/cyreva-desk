/**
 * Microsoft 365 connection routes, against a real database and a fake
 * Microsoft Graph. Nothing here reaches the network.
 */
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { hashToken, issueApiToken, migrate } from "@cyreva/db";
import { GraphClient, secretCredential } from "@cyreva/m365";
import { FakeGraph, type FakeSignIn } from "@cyreva/m365/testing";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.ts";
import { pathOnly, requestLogOptions } from "../src/logging.ts";
import { FRAGMENT_SCRIPT, displayName, gate, newConfirmationCode, windowLimiter } from "../src/m365.ts";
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

/**
 * A browser requests the callback. Unless headers are given, it is the
 * browser that began the sign-in the state belongs to, and so holds its
 * cookie; pass {} for a browser that holds none.
 */
function callback(
  params: Record<string, string | string[]>,
  method: "GET" | "HEAD" | "POST" = "GET",
  target = app,
  headers?: Record<string, string>,
) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) for (const x of [v].flat()) qs.append(k, x);
  const state = typeof params.state === "string" ? params.state : "";
  return target.inject({ method, url: `${CALLBACK}?${qs.toString()}`, headers: headers ?? cookieHeader(browsers.get(state)) });
}
const consent = (state: string, tenant: string, extra: Record<string, string> = {}, target = app) =>
  callback({ admin_consent: "True", tenant, state, ...extra }, "GET", target);

const SIGN_IN = "/v1/integrations/microsoft365/sign-in";
const BROWSER_COOKIE = "__Secure-cyreva-m365-sign-in";
/** Step two: asks for the sign-in link, which is an address of this API and not Microsoft's. */
async function startLink(c: Clinic, token = c.mgr): Promise<string> {
  const r = await call(token, "POST", `${base(c)}/verify`);
  expect(r.statusCode, r.body).toBe(201);
  return r.json().signInUrl as string;
}
/** The path and query of a sign-in link, for inject. */
const pathOf = (linkUrl: string) => {
  const u = new URL(linkUrl);
  return u.pathname + u.search;
};
/** The value of the browser-binding cookie a response sets, or undefined. */
function cookieSet(headers: Record<string, unknown>): string | undefined {
  const all = [headers["set-cookie"]].flat().filter((h): h is string => typeof h === "string");
  const mine = all.find((h) => h.startsWith(`${BROWSER_COOKIE}=`));
  return mine?.slice(BROWSER_COOKIE.length + 1).split(";")[0];
}
/**
 * A browser opens a sign-in link and presses "continue". Returns Microsoft's
 * sign-in address it is sent to and the cookie it now holds.
 */
async function openLink(linkUrl: string, target = app): Promise<{ authorizeUrl: string; cookie: string; page: string }> {
  const shown = await target.inject({ method: "GET", url: pathOf(linkUrl) });
  expect(shown.statusCode, shown.body).toBe(200);
  const go = await target.inject({
    method: "POST",
    url: pathOf(linkUrl),
    headers: { "content-type": "application/x-www-form-urlencoded", "sec-fetch-site": "same-origin" },
    payload: "",
  });
  expect(go.statusCode, go.body).toBe(303);
  return { authorizeUrl: String(go.headers.location), cookie: cookieSet(go.headers)!, page: shown.body };
}
/** The cookie of the browser that began each sign-in in these tests, by the sign-in's state. */
const browsers = new Map<string, string>();
/**
 * Step two up to Microsoft's door: the link is made, the administrator's
 * browser opens it and presses "continue". Returns Microsoft's sign-in
 * address; signedIn() below comes back in that same browser.
 */
async function startVerify(c: Clinic, token = c.mgr): Promise<string> {
  const opened = await openLink(await startLink(c, token));
  browsers.set(new URL(opened.authorizeUrl).searchParams.get("state")!, opened.cookie);
  return opened.authorizeUrl;
}
const cookieHeader = (value: string | undefined): Record<string, string> =>
  value === undefined ? {} : { cookie: `${BROWSER_COOKIE}=${value}` };
/**
 * Someone signs in at the fake Microsoft, and their browser comes back to
 * the callback: by default the browser that began the sign-in, with its cookie.
 */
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
const START_PAGE = /<h1>Connect Microsoft 365 to Cyreva Desk\?<\/h1>/;
const NOT_TO_ANYONE = /Do not send the address of this page, or of the page before it, to anyone/;
// Every page but two: the sign-in page may post its form, and the page for an answer without a query runs one fixed script.
const CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
const fragmentCsp = () =>
  `default-src 'none'; script-src 'sha256-${createHash("sha256").update(FRAGMENT_SCRIPT).digest("base64")}'; connect-src 'self'; ` +
  "frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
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
    // The consent page, the failure page, and the failure page with its one
    // script for a request that has no state in its query (the last one).
    expect(bodies.size).toBe(3);
    for (const r of responses) {
      expect(r.body).not.toContain(marker);
      expect(r.body).not.toContain(c.tenant);
      expect(r.headers.location).toBeUndefined();
      expect(r.statusCode < 300 || r.statusCode >= 400).toBe(true);
      expect(r.headers["content-type"]).toBe("text/html; charset=utf-8");
      expect(r.headers["content-security-policy"]).toBe(r === responses[4] ? fragmentCsp() : CSP);
      expect(r.headers["x-content-type-options"]).toBe("nosniff");
      expect(r.headers["cache-control"]).toBe("no-store");
      expect(r.headers["referrer-policy"]).toBe("no-referrer");
    }
  });

  it("a HEAD does not reach it and spends nothing; a POST with the answer in the query is not read either", async () => {
    const c = await newClinic();
    const state = await start(c);
    const head = await callback({ admin_consent: "True", tenant: c.tenant, state }, "HEAD");
    expect([401, 404, 405]).toContain(head.statusCode);
    // A POST is answered (see "an answer that does not come in the query"), but its query is not looked at.
    const post = await callback({ admin_consent: "True", tenant: c.tenant, state }, "POST");
    expect(post.statusCode).toBe(400);
    expect(post.body).toMatch(FAILED_PAGE);
    expect(await link(c)).toMatchObject({ status: "pending" });
    expect((await consent(state, c.tenant)).statusCode).toBe(200);
  });

  it("is rate limited per client address and in total; a made-up state beyond the limit gets 429, a live one is still answered", async () => {
    const c = await newClinic();
    const state = await start(c);
    const limited = build({ perAddress: 3, total: 5, windowMs: 60_000 });
    try {
      const from = (remoteAddress: string, s = `m365_${"x".repeat(32)}`) =>
        limited.inject({ method: "GET", url: `${CALLBACK}?admin_consent=True&tenant=${c.tenant}&state=${s}`, remoteAddress });
      for (let i = 0; i < 3; i++) expect((await from("203.0.113.5")).statusCode).toBe(400);
      const blocked = await from("203.0.113.5");
      expect(blocked.statusCode).toBe(429);
      expect(blocked.headers["retry-after"]).toBe("60");
      expect(blocked.body).toMatch(NOT_TO_ANYONE);
      // Another address still gets through, until the total is used up. The
      // request that was turned away above does not count towards the total.
      expect((await from("203.0.113.6")).statusCode).toBe(400);
      expect((await from("203.0.113.7")).statusCode).toBe(400);
      expect((await from("203.0.113.8")).statusCode).toBe(429);
      // The limit is for requests that cannot be anybody's answer. A live
      // state is let through from an address that is over its allowance and
      // with the total used up, and is spent like any other.
      const real = await from("203.0.113.5", state);
      expect(real.statusCode).toBe(200);
      expect(real.body).toMatch(CONSENT_PAGE);
      expect((await from("203.0.113.5", state)).statusCode).toBe(429);
    } finally {
      await limited.close();
    }
    expect((await consent(state, c.tenant)).statusCode).toBe(400);
    expect(await link(c)).toMatchObject({ status: "unverified" });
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
    // What the manager gets is an address of this API. Microsoft's address is
    // made only when a browser presses "continue" on the page there.
    const linkUrl = new URL(r.json().signInUrl);
    expect(linkUrl.origin + linkUrl.pathname).toBe(new URL(REDIRECT).origin + SIGN_IN);
    expect(r.body).not.toContain("login.microsoftonline.com");
    expect(r.body).not.toContain("m365v_");
    const opened = await openLink(linkUrl.toString());
    browsers.set(new URL(opened.authorizeUrl).searchParams.get("state")!, opened.cookie);
    const u = new URL(opened.authorizeUrl);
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
    expect(dump).not.toContain(linkUrl.searchParams.get("t")!.slice(6));
    expect(dump).not.toContain(opened.cookie);
    expect((await audit(c)).slice(-2)).toMatchObject([
      { actor: `manager:${c.mgrId}`, event: "integration.verify_started", detail: { kind: "microsoft365", tenant_id: c.tenant } },
      { actor: `manager:${c.mgrId}`, event: "integration.sign_in_begun", detail: { kind: "microsoft365", tenant_id: c.tenant } },
    ]);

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
    await q(
      `update integration_consent_states
       set created_at = now() - interval '16 minutes', begun_at = now() - interval '6 minutes', expires_at = now() - interval '1 minute'
       where clinic_id = $1 and purpose = 'verify'`,
      [c.id],
    );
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
      expect(r.headers["content-security-policy"]).toBe(CSP);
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
    expect(first.headers["content-security-policy"]).toBe(CSP);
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
    // What it warns of is what is true now: no limit per caller, not answers turned away.
    expect(trustProxyWarning(REDIRECT, undefined)).toMatch(/A live link is still answered.*there is no limit per caller/);
    expect(trustProxyWarning(REDIRECT, undefined)).not.toMatch(/turn everyone else away/);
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
    expect(shown).toMatchObject({ status: "failed", commandStatus: "delivered", resultStatus: "refused", resultDetail: { untrusted: true, text: "Microsoft 365 is not connected for this clinic" } });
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

/** Another active manager of the clinic, with a session of their own. */
async function anotherManager(c: Clinic): Promise<string> {
  const userId = await id(
    "insert into users (clinic_id, email, display_name, role) values ($1, $2, $2, 'manager') returning id",
    [c.id, `second-${randomUUID().slice(0, 8)}@clinic.test`],
  );
  const client = await pool.connect();
  try {
    return await issueApiToken(client, { kind: "manager", userId, clinicId: c.id });
  } finally {
    client.release();
  }
}
const waitingClinic = async (provider = prov) => {
  const c = await newClinic(provider);
  expect((await consent(await start(c), c.tenant)).statusCode).toBe(200);
  return c;
};
const signInRow = async (c: Clinic) =>
  (
    await q<{ used: boolean; begun: boolean; verifier: string | null; browser_hash: Buffer | null; seconds: number }>(
      `select used_at is not null as used, begun_at is not null as begun, code_verifier as verifier, browser_hash,
              extract(epoch from expires_at - coalesce(begun_at, created_at))::float8 as seconds
       from integration_consent_states where clinic_id = $1 and purpose = 'verify' order by created_at desc limit 1`,
      [c.id],
    )
  )[0]!;

describe("the sign-in starts on a page of ours", () => {
  it("the link names the clinic and provider and says what continuing does; opening it changes nothing", async () => {
    const provider = await id("insert into providers (name) values ('North <MSP> & Co') returning id");
    const c = await waitingClinic(provider);
    await q("update clinics set name = 'Riverside Dental' where id = $1", [c.id]);
    const linkUrl = await startLink(c);
    fake.calls.length = 0;
    for (let i = 0; i < 3; i++) {
      const shown = await app.inject({ method: "GET", url: pathOf(linkUrl) });
      expect(shown.statusCode).toBe(200);
      expect(shown.body).toMatch(START_PAGE);
      expect(shown.body).toContain('<dd id="clinic">Riverside Dental</dd>');
      expect(shown.body).toContain('<dd id="provider">North &#60;MSP&#62; &#38; Co</dd>');
      expect(shown.body).toMatch(/sign in to Microsoft as a Global Administrator/);
      expect(shown.body).toMatch(/can read your organisation's accounts and managed devices, and can lock, unlock and sign out accounts/);
      expect(shown.body).toMatch(/If that is not your clinic and your IT provider, close this window/);
      expect(shown.body).toMatch(NOT_TO_ANYONE);
      // Nothing of Microsoft, of the tenant or of the request is on it, and nothing is set or sent.
      expect(shown.body).not.toContain("login.microsoftonline.com");
      expect(shown.body).not.toContain(c.tenant);
      expect(shown.body).not.toContain(new URL(linkUrl).searchParams.get("t")!);
      expect(shown.body).toContain('<form method="post"><button id="continue" type="submit">');
      expect(shown.body).not.toContain("<script");
      expect(shown.headers["set-cookie"]).toBeUndefined();
      expect(shown.headers.location).toBeUndefined();
      expect(shown.headers["content-security-policy"]).toBe(
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://login.microsoftonline.com",
      );
      expect(shown.headers["cache-control"]).toBe("no-store");
      expect(shown.headers["referrer-policy"]).toBe("no-referrer");
      expect(shown.headers["x-frame-options"]).toBe("DENY");
    }
    expect(fake.calls).toEqual([]);
    expect(await signInRow(c)).toMatchObject({ used: false, begun: false, verifier: null, browser_hash: null });
    // A link checker's HEAD gets nothing.
    expect([401, 404, 405]).toContain((await app.inject({ method: "HEAD", url: pathOf(linkUrl) })).statusCode);
    // The link still works afterwards.
    await signedInAndConfirmed(c, (await (async () => {
      const o = await openLink(linkUrl);
      browsers.set(new URL(o.authorizeUrl).searchParams.get("state")!, o.cookie);
      return o;
    })()).authorizeUrl);
    expect(await link(c)).toMatchObject({ status: "connected", tenant_id: c.tenant });
  });

  it("'continue' sets a cookie in that browser, stores only its hash, and only then sends the browser to Microsoft; once, and for five minutes", async () => {
    const c = await waitingClinic();
    const linkUrl = await startLink(c);
    const go = await app.inject({
      method: "POST",
      url: pathOf(linkUrl),
      headers: { "content-type": "application/x-www-form-urlencoded", "sec-fetch-site": "same-origin" },
      payload: "",
    });
    expect(go.statusCode).toBe(303);
    const to = new URL(String(go.headers.location));
    expect(to.origin + to.pathname).toBe(`https://login.microsoftonline.com/${c.tenant}/oauth2/v2.0/authorize`);
    expect(to.searchParams.getAll("response_mode")).toEqual(["query"]);
    expect(go.body).toBe("");
    const set = [go.headers["set-cookie"]].flat();
    expect(set.length).toBe(1);
    const value = cookieSet(go.headers)!;
    expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(set[0]).toBe(
      `__Secure-cyreva-m365-sign-in=${value}; Path=/v1/integrations/microsoft365; Max-Age=300; HttpOnly; SameSite=Lax; Secure`,
    );
    const row = await signInRow(c);
    expect(row).toMatchObject({ used: false, begun: true });
    expect(row.browser_hash!.equals(hashToken(value))).toBe(true);
    expect(row.seconds).toBeLessThanOrEqual(300);
    expect(row.seconds).toBeGreaterThan(290);
    expect(JSON.stringify(await q("select * from integration_consent_states where clinic_id = $1", [c.id]))).not.toContain(value);
    // The database refuses a longer life for a sign-in that has begun.
    await expect(
      q("update integration_consent_states set expires_at = begun_at + interval '5 minutes 1 second' where clinic_id = $1 and purpose = 'verify'", [c.id]),
    ).rejects.toThrow(/integration_consent_states_(begun_)?short_lived/);

    // The link is used up: neither the page nor a second 'continue' answers.
    const again = await app.inject({ method: "POST", url: pathOf(linkUrl), headers: { "sec-fetch-site": "same-origin" } });
    expect(again.statusCode).toBe(400);
    expect(again.body).toMatch(FAILED_PAGE);
    expect(again.headers["set-cookie"]).toBeUndefined();
    expect(again.headers.location).toBeUndefined();
    expect((await app.inject({ method: "GET", url: pathOf(linkUrl) })).statusCode).toBe(400);
    // And the start token is not a state: the callback does not know it.
    const t = new URL(linkUrl).searchParams.get("t")!;
    expect((await callback({ state: t, code: "x" }, "GET", app, cookieHeader(value))).statusCode).toBe(400);
    expect(await signInRow(c)).toMatchObject({ used: false, begun: true });

    // Five minutes after 'continue' the answer is too late, in the right browser too.
    await q(
      `update integration_consent_states set created_at = now() - interval '10 minutes', begun_at = now() - interval '5 minutes 1 second',
              expires_at = now() - interval '1 second' where clinic_id = $1 and purpose = 'verify'`,
      [c.id],
    );
    browsers.set(to.searchParams.get("state")!, value);
    const late = await signedIn(to.toString());
    expect(late.statusCode).toBe(400);
    expect(codeOn(late.body)).toBeUndefined();
  });

  it("a form on another site cannot press 'continue': the page with the names is shown and nothing begins", async () => {
    const c = await waitingClinic();
    const linkUrl = await startLink(c);
    for (const site of ["cross-site", "same-site", "none"]) {
      const r = await app.inject({
        method: "POST",
        url: pathOf(linkUrl),
        headers: { "content-type": "application/x-www-form-urlencoded", "sec-fetch-site": site, origin: "https://evil.test" },
        payload: "",
      });
      expect(r.statusCode, site).toBe(200);
      expect(r.body).toMatch(START_PAGE);
      expect(r.headers["set-cookie"]).toBeUndefined();
      expect(r.headers.location).toBeUndefined();
    }
    expect(await signInRow(c)).toMatchObject({ used: false, begun: false });
  });

  it("a link that is unknown, malformed or expired, whose starter's session has ended, or whose consent was replaced, shows the failure page and sets nothing", async () => {
    const c = await waitingClinic();
    const expired = await startLink(c);
    await q("update integration_consent_states set created_at = now() - interval '16 minutes', expires_at = now() - interval '1 minute' where clinic_id = $1 and purpose = 'verify'", [c.id]);
    const d = await waitingClinic();
    const revoked = await startLink(d);
    await q("update api_tokens set revoked_at = now() where user_id = $1", [d.mgrId]);
    const e = await waitingClinic();
    const replaced = await startLink(e);
    expect((await consent(await start(e), randomUUID())).statusCode).toBe(200);
    const origin = new URL(REDIRECT).origin;
    const links = [
      expired,
      revoked,
      replaced,
      `${origin}${SIGN_IN}?t=m365s_${"A".repeat(32)}`,
      `${origin}${SIGN_IN}?t=m365v_${"A".repeat(32)}`,
      `${origin}${SIGN_IN}?t=${encodeURIComponent("<script>x</script>")}`,
      `${origin}${SIGN_IN}`,
    ];
    fake.calls.length = 0;
    for (const l of links) {
      for (const method of ["GET", "POST"] as const) {
        const r = await app.inject({ method, url: pathOf(l), headers: { "sec-fetch-site": "same-origin" } });
        expect(r.statusCode, `${method} ${l}`).toBe(400);
        expect(r.body).toMatch(FAILED_PAGE);
        expect(r.body).toMatch(NOT_TO_ANYONE);
        expect(r.body).not.toContain("script>x");
        expect(r.headers["set-cookie"]).toBeUndefined();
        expect(r.headers.location).toBeUndefined();
      }
    }
    expect(fake.calls).toEqual([]);
    // The two that were refused for what they belong to are spent by the attempt.
    expect(await signInRow(d)).toMatchObject({ used: true, begun: false });
    expect(await signInRow(e)).toMatchObject({ used: true, begun: false });
  });

  it("over plain HTTP on this machine the cookie has no Secure attribute and no __Secure- name; the server refuses plain HTTP anywhere else", async () => {
    const localRedirect = "http://127.0.0.1:8080/v1/integrations/microsoft365/callback";
    const graph = new GraphClient({ clientId: CLIENT_ID, credential: secretCredential(SECRET), fetch: (u, i) => fake.fetch(u, i) });
    const local = buildApp(pool, {
      m365: {
        clientId: CLIENT_ID,
        redirectUri: localRedirect,
        verifyTenant: (tenant) => graph.getOrganization(tenant),
        verifySignIn: (tenant, proof) => graph.verifyAdministratorSignIn(tenant, { ...proof, redirectUri: localRedirect }),
      },
    });
    try {
      const c = await waitingClinic();
      const made = await local.inject({ method: "POST", url: `${base(c)}/verify`, headers: { authorization: `Bearer ${c.mgr}` } });
      expect(made.statusCode).toBe(201);
      const linkUrl = made.json().signInUrl as string;
      expect(linkUrl.startsWith("http://127.0.0.1:8080/v1/integrations/microsoft365/sign-in?t=m365s_")).toBe(true);
      const go = await local.inject({ method: "POST", url: pathOf(linkUrl), headers: { "sec-fetch-site": "same-origin" } });
      expect(go.statusCode).toBe(303);
      const set = String(go.headers["set-cookie"]);
      expect(set).toMatch(/^cyreva-m365-sign-in=[A-Za-z0-9_-]{43}; Path=\/v1\/integrations\/microsoft365; Max-Age=300; HttpOnly; SameSite=Lax$/);
      const back = new URL(fake.signIn(String(go.headers.location)));
      const page = await local.inject({
        method: "GET",
        url: `${CALLBACK}${back.search}`,
        headers: { cookie: set.split(";")[0]! },
      });
      expect(page.statusCode, page.body).toBe(200);
      expect(codeOn(page.body)).toBeDefined();
    } finally {
      await local.close();
    }
  });
});

describe("Microsoft's answer counts only in the browser that began the sign-in", () => {
  /** The attacker's clinic holds a claim on the victim's tenant and has a sign-in link for it. */
  async function attack() {
    const victimProvider = await id("insert into providers (name) values ('Victim MSP') returning id");
    const victim = await waitingClinic(victimProvider);
    const attacker = await newClinic();
    expect((await consent(await start(attacker), victim.tenant)).statusCode).toBe(200);
    return { victim, attacker, linkUrl: await startLink(attacker) };
  }
  const connectedTo = async (c: Clinic) => (await link(c))?.tenant_id ?? null;

  it("an address copied out of the administrator's browser is worth nothing: without the cookie the state is spent and no code is shown", async () => {
    const { victim, attacker, linkUrl } = await attack();
    // The attacker opens his own link, keeps the cookie, and sends the
    // administrator Microsoft's address instead of ours.
    const mine = await openLink(linkUrl);
    const answer = new URL(fake.signIn(mine.authorizeUrl));
    const params = { code: answer.searchParams.get("code")!, state: answer.searchParams.get("state")! };
    fake.calls.length = 0;
    // The administrator's browser arrives: it never saw our page and holds no cookie.
    for (const headers of [{}, cookieHeader(randomBytes(32).toString("base64url")), { cookie: `${BROWSER_COOKIE}=${mine.cookie}; ${BROWSER_COOKIE}=${mine.cookie}` }]) {
      const again = headers === undefined ? undefined : await (async () => {
        // A fresh sign-in for every way of not holding the cookie.
        if (Object.keys(headers).length === 0) return { params, cookie: mine.cookie };
        const o = await openLink(await startLink(attacker));
        const a = new URL(fake.signIn(o.authorizeUrl));
        return { params: { code: a.searchParams.get("code")!, state: a.searchParams.get("state")! }, cookie: o.cookie };
      })();
      const seen = await callback(again!.params, "GET", app, headers);
      expect(seen.statusCode).toBe(400);
      expect(seen.body).toMatch(FAILED_PAGE);
      expect(seen.body).toMatch(NOT_TO_ANYONE);
      expect(codeOn(seen.body)).toBeUndefined();
      expect(seen.body).not.toContain(attacker.id);
      expect((await lastAudit(attacker)).event).toBe("integration.verify_refused");
      expect((await lastAudit(attacker)).detail).toEqual({ kind: "microsoft365", tenant_id: victim.tenant, reason: "not_the_browser_that_started" });
      // "It failed, send me the address": the attacker presents it with his own cookie. Too late.
      const replay = await callback(again!.params, "GET", app, cookieHeader(again!.cookie));
      expect(replay.statusCode).toBe(400);
      expect(codeOn(replay.body)).toBeUndefined();
    }
    // The code was never redeemed, nothing was read from the tenant, nothing is waiting.
    expect(fake.calls).toEqual([]);
    expect(await q("select 1 from integration_confirmations where clinic_id = $1", [attacker.id])).toEqual([]);
    expect(await connectedTo(attacker)).toBeNull();
    expect(await link(attacker)).toMatchObject({ status: "unverified" });
  });

  it("an answer address with the state repeated is refused and the state is spent, so it cannot be replayed afterwards", async () => {
    const { attacker, linkUrl } = await attack();
    const mine = await openLink(linkUrl);
    const answer = new URL(fake.signIn(mine.authorizeUrl));
    const code = answer.searchParams.get("code")!;
    const state = answer.searchParams.get("state")!;
    fake.calls.length = 0;
    const twice = await app.inject({
      method: "GET",
      url: `/v1/integrations/microsoft365/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}&state=${encodeURIComponent(state)}`,
    });
    expect(twice.statusCode).toBe(400);
    expect(codeOn(twice.body)).toBeUndefined();
    expect((await lastAudit(attacker)).detail).toMatchObject({ reason: "answer_not_in_query", via: "repeated" });
    const replay = await callback({ code, state }, "GET", app, cookieHeader(mine.cookie));
    expect(replay.statusCode).toBe(400);
    expect(codeOn(replay.body)).toBeUndefined();
    expect(fake.calls).toEqual([]);
    expect(await link(attacker)).toMatchObject({ status: "unverified" });
  });

  // The reviewer's replay: the real state named after four made-up ones was
  // not spent (only the first four distinct states were), and the same code
  // and state presented once afterwards showed the confirmation code. Every
  // well-formed state a request names is spent now, wherever it stands.
  describe("a real state named among other states is spent wherever it stands", () => {
    const madeUp = (n: number) => Array.from({ length: n }, () => `m365v_${randomBytes(24).toString("base64url")}`);
    const answered = async () => {
      const { attacker, linkUrl } = await attack();
      const mine = await openLink(linkUrl);
      const answer = new URL(fake.signIn(mine.authorizeUrl));
      fake.calls.length = 0;
      return { attacker, mine, code: answer.searchParams.get("code")!, state: answer.searchParams.get("state")! };
    };
    const neverAgain = async (a: Awaited<ReturnType<typeof answered>>, via: string) => {
      expect(await signInRow(a.attacker)).toMatchObject({ used: true, verifier: null });
      expect((await lastAudit(a.attacker)).detail).toMatchObject({ reason: "answer_not_in_query", via });
      const replay = await callback({ code: a.code, state: a.state }, "GET", app, cookieHeader(a.mine.cookie));
      expect(replay.statusCode).toBe(400);
      expect(codeOn(replay.body)).toBeUndefined();
      expect(fake.calls).toEqual([]);
      expect(await link(a.attacker)).toMatchObject({ status: "unverified" });
    };
    const inQuery = (code: string, states: string[], before = "") =>
      app.inject({
        method: "GET",
        url: `/v1/integrations/microsoft365/callback?${before}code=${encodeURIComponent(code)}&${states.map((v) => `state=${v}`).join("&")}`,
      });

    it("fifth in the address, after four made-up states", async () => {
      const a = await answered();
      const got = await inQuery(a.code, [...madeUp(4), a.state]);
      expect(got.statusCode).toBe(400);
      expect(codeOn(got.body)).toBeUndefined();
      await neverAgain(a, "repeated");
    });

    it("last in an address as long as the server reads (300 made-up states), and first in one", async () => {
      const last = await answered();
      const got = await inQuery(last.code, [...madeUp(300), last.state]);
      expect(got.statusCode).toBe(400);
      await neverAgain(last, "repeated");
      const first = await answered();
      expect((await inQuery(first.code, [first.state, ...madeUp(300)])).statusCode).toBe(400);
      await neverAgain(first, "repeated");
    });

    it("two real states of two clinics in one address are both spent, and each clinic's refusal is audited", async () => {
      const one = await answered();
      const two = await answered();
      expect((await inQuery(one.code, [...madeUp(5), one.state, ...madeUp(5), two.state])).statusCode).toBe(400);
      await neverAgain(one, "repeated");
      await neverAgain(two, "repeated");
    });

    it("after a thousand other parameters", async () => {
      const junk = Array.from({ length: 1001 }, (_, i) => `p${i}=1`).join("&") + "&";
      const repeated = await answered();
      expect((await inQuery(repeated.code, [...madeUp(4), repeated.state], junk)).statusCode).toBe(400);
      await neverAgain(repeated, "repeated");
      // Named once after them, without the cookie: spent as any answer from another browser is.
      const alone = await answered();
      const got = await inQuery(alone.code, [alone.state], junk);
      expect(got.statusCode).toBe(400);
      expect(got.body).toMatch(FAILED_PAGE);
      expect(await signInRow(alone.attacker)).toMatchObject({ used: true, verifier: null });
    });

    it("fifth in a form post, and last of 1,400 in a form as large as the server reads", async () => {
      const post = (path: string, states: string[]) =>
        app.inject({
          method: "POST",
          url: `/v1/integrations/microsoft365/${path}`,
          headers: { "content-type": "application/x-www-form-urlencoded" },
          payload: states.map((v) => `state=${v}`).join("&"),
        });
      const fifth = await answered();
      expect((await post("callback", [...madeUp(4), fifth.state])).statusCode).toBe(400);
      await neverAgain(fifth, "form_post");
      const last = await answered();
      const began = Date.now();
      expect((await post("callback", [...madeUp(1400), last.state])).statusCode).toBe(400);
      expect(Date.now() - began).toBeLessThan(5000);
      await neverAgain(last, "form_post");
      const handedIn = await answered();
      expect((await post("callback/spend", [...madeUp(4), handedIn.state])).statusCode).toBe(204);
      await neverAgain(handedIn, "fragment");
    });

    it("from an address over its rate limit too, and the whole request counts once against the limit", async () => {
      const limited = build({ perAddress: 3, total: 300, windowMs: 60_000 });
      try {
        const a = await answered();
        // One request naming 300 states uses one of the three, not all of them.
        const many = (states: string[]) =>
          limited.inject({ method: "GET", url: `/v1/integrations/microsoft365/callback?code=x&${states.map((v) => `state=${v}`).join("&")}` });
        expect((await many(madeUp(300))).statusCode).toBe(400);
        expect((await callback({ code: "x", state: madeUp(1)[0]! }, "GET", limited, {})).statusCode).toBe(400);
        expect((await callback({ code: "x", state: madeUp(1)[0]! }, "GET", limited, {})).statusCode).toBe(400);
        expect((await callback({ code: "x", state: madeUp(1)[0]! }, "GET", limited, {})).statusCode).toBe(429);
        // Beyond the limit the real state, named fifth, is spent all the same.
        expect((await many([...madeUp(4), a.state])).statusCode).toBe(400);
        await neverAgain(a, "repeated");
      } finally {
        await limited.close();
      }
    });
  });

  it("response_mode=fragment: the server is asked for the callback with no query; the page's one script spends the state and never sends the code", async () => {
    const { victim, attacker, linkUrl } = await attack();
    const mine = await openLink(linkUrl);
    const forged = new URL(mine.authorizeUrl);
    forged.searchParams.set("response_mode", "fragment");
    // The administrator signs in; the browser holds callback#code=...&state=... and asks the server for the path alone.
    const held = new URL(fake.signIn(forged.toString()));
    expect(held.search).toBe("");
    const fragment = new URLSearchParams(held.hash.slice(1));
    const state = fragment.get("state")!;
    const code = fragment.get("code")!;
    const shown = await app.inject({ method: "GET", url: held.pathname });
    expect(shown.statusCode).toBe(400);
    expect(shown.body).toMatch(FAILED_PAGE);
    expect(shown.body).toMatch(NOT_TO_ANYONE);
    expect(shown.headers["content-security-policy"]).toBe(fragmentCsp());
    expect(shown.headers["set-cookie"]).toBeUndefined();
    // Exactly one script, the fixed one the policy allows by its hash.
    const scripts = [...shown.body.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
    expect(scripts).toEqual([FRAGMENT_SCRIPT]);
    expect(shown.body.match(/<script/g)!.length).toBe(1);

    // Run it the way the browser would, and see what it does with the fragment.
    const sent: { url: string; init: Record<string, unknown> }[] = [];
    const replaced: unknown[][] = [];
    vm.runInNewContext(scripts[0]!, {
      location: { hash: held.hash, pathname: held.pathname },
      history: { replaceState: (...a: unknown[]) => void replaced.push(a) },
      URLSearchParams,
      encodeURIComponent,
      fetch: (url: string, init: Record<string, unknown>) => {
        sent.push({ url, init });
        return Promise.resolve();
      },
    });
    // The fragment is taken out of the address bar and the history entry.
    expect(replaced).toEqual([[null, "", CALLBACK]]);
    expect(sent.length).toBe(1);
    expect(sent[0]!.url).toBe(`${CALLBACK}/spend`);
    expect(sent[0]!.init).toMatchObject({ method: "POST", body: `state=${state}`, credentials: "omit" });
    expect(JSON.stringify(sent)).not.toContain(code);
    expect(Object.keys(sent[0]!.init).sort()).toEqual(["body", "cache", "credentials", "headers", "keepalive", "method"]);

    // What the script sent, sent.
    fake.calls.length = 0;
    const spent = await app.inject({
      method: "POST",
      url: sent[0]!.url,
      headers: sent[0]!.init.headers as Record<string, string>,
      payload: sent[0]!.init.body as string,
    });
    expect(spent.statusCode).toBe(204);
    expect(spent.body).toBe("");
    expect(await signInRow(attacker)).toMatchObject({ used: true, verifier: null });
    expect(await lastAudit(attacker)).toMatchObject({
      event: "integration.verify_refused",
      detail: { kind: "microsoft365", tenant_id: victim.tenant, reason: "answer_not_in_query", via: "fragment" },
    });
    // "It failed, send me the address": the attacker moves '#' to '?' and presents it in the browser that holds the cookie.
    const replay = await callback({ code, state }, "GET", app, cookieHeader(mine.cookie));
    expect(replay.statusCode).toBe(400);
    expect(codeOn(replay.body)).toBeUndefined();
    expect(fake.calls).toEqual([]);
    expect(await q("select 1 from integration_confirmations where clinic_id = $1", [attacker.id])).toEqual([]);
    expect(await connectedTo(attacker)).toBeNull();
  });

  it("the script does nothing with a fragment that holds no state of ours, and the spend route says nothing and spends only states", async () => {
    for (const hash of ["", "#", "#code=abc", "#state=not-a-state&code=abc", `#state=m365s_${"A".repeat(32)}`]) {
      const sent: unknown[] = [];
      vm.runInNewContext(FRAGMENT_SCRIPT, {
        location: { hash, pathname: CALLBACK },
        history: { replaceState: () => {} },
        URLSearchParams,
        encodeURIComponent,
        fetch: (...a: unknown[]) => {
          sent.push(a);
          return Promise.resolve();
        },
      });
      expect(sent, hash).toEqual([]);
    }
    const c = await waitingClinic();
    const linkUrl = await startLink(c);
    const t = new URL(linkUrl).searchParams.get("t")!;
    const post = (payload: string, type = "application/x-www-form-urlencoded") =>
      app.inject({ method: "POST", url: `${CALLBACK}/spend`, headers: { "content-type": type }, payload });
    for (const body of ["", "state=", `state=m365v_${"A".repeat(32)}`, `state=${t}`, "state=a&state=b", `code=x&state=${encodeURIComponent("<script>")}`]) {
      const r = await post(body);
      expect(r.statusCode, body).toBe(204);
      expect(r.body).toBe("");
    }
    expect((await post(JSON.stringify({ state: t }), "application/json")).statusCode).toBe(204);
    // A start token is not spent by it: the link still opens.
    expect(await signInRow(c)).toMatchObject({ used: false, begun: false });
    expect((await app.inject({ method: "GET", url: pathOf(linkUrl) })).statusCode).toBe(200);
    // A consent state is.
    const consentState = await start(c);
    expect((await post(`state=${consentState}`)).statusCode).toBe(204);
    expect((await consent(consentState, c.tenant)).statusCode).toBe(400);
    expect(await lastAudit(c)).toMatchObject({
      event: "integration.connect_refused",
      detail: { kind: "microsoft365", reason: "answer_not_in_query", via: "fragment" },
    });
  });

  it("response_mode=form_post: the answer is not read, in the right browser either; the state is spent and only the failure page is shown", async () => {
    const { victim, attacker, linkUrl } = await attack();
    const mine = await openLink(linkUrl);
    const forged = new URL(mine.authorizeUrl);
    forged.searchParams.set("response_mode", "form_post");
    const a = fake.signInAnswer(forged.toString());
    expect(a.mode).toBe("form_post");
    fake.calls.length = 0;
    const posted = await app.inject({
      method: "POST",
      url: new URL(a.redirectUri).pathname,
      headers: { "content-type": "application/x-www-form-urlencoded", ...cookieHeader(mine.cookie) },
      payload: new URLSearchParams({ code: a.code, state: a.state }).toString(),
    });
    expect(posted.statusCode).toBe(400);
    expect(posted.body).toMatch(FAILED_PAGE);
    expect(posted.body).toMatch(NOT_TO_ANYONE);
    expect(codeOn(posted.body)).toBeUndefined();
    expect(posted.headers["content-security-policy"]).toBe(CSP);
    expect(await signInRow(attacker)).toMatchObject({ used: true, verifier: null });
    expect(await lastAudit(attacker)).toMatchObject({
      event: "integration.verify_refused",
      detail: { kind: "microsoft365", tenant_id: victim.tenant, reason: "answer_not_in_query", via: "form_post" },
    });
    const replay = await callback({ code: a.code, state: a.state }, "GET", app, cookieHeader(mine.cookie));
    expect(replay.statusCode).toBe(400);
    expect(codeOn(replay.body)).toBeUndefined();
    expect(fake.calls).toEqual([]);
    expect(await connectedTo(attacker)).toBeNull();
  });

  it("a flood of made-up states does not keep the administrator's answer unspent: it is let through, and spent", async () => {
    const c = await waitingClinic();
    const flooded = build({ perAddress: 20, total: 300, windowMs: 60_000 });
    try {
      const url = await startVerify(c);
      const back = new URL(fake.signIn(url));
      const params = { code: back.searchParams.get("code")!, state: back.searchParams.get("state")! };
      // Everybody behind one proxy shares one address (TRUST_PROXY unset).
      const junk = () => callback({ code: "x", state: `m365v_${randomBytes(24).toString("base64url")}` }, "GET", flooded, {});
      for (let i = 0; i < 20; i++) expect((await junk()).statusCode).toBe(400);
      const turned = await junk();
      expect(turned.statusCode).toBe(429);
      expect(turned.body).toMatch(NOT_TO_ANYONE);
      // The administrator's browser, from that same address, in the same minute.
      const page = await callback(params, "GET", flooded);
      expect(page.statusCode, page.body).toBe(200);
      expect(page.body).toMatch(CONFIRM_PAGE);
      expect(await signInRow(c)).toMatchObject({ used: true, verifier: null });
      // The same address, presented again by anyone, with the cookie or without: spent.
      expect((await callback(params, "GET", flooded)).statusCode).toBe(429);
      expect((await callback(params, "GET", app)).statusCode).toBe(400);

      // And a flooded answer that arrives without the cookie is spent too, not left for later.
      const d = await waitingClinic();
      const other = new URL(fake.signIn(await startVerify(d)));
      const otherParams = { code: other.searchParams.get("code")!, state: other.searchParams.get("state")! };
      expect((await callback(otherParams, "GET", flooded, {})).statusCode).toBe(400);
      expect(await signInRow(d)).toMatchObject({ used: true, verifier: null });
      expect((await callback(otherParams, "GET", app)).statusCode).toBe(400);
      // The sign-in page is under the same rule: a live link opens, a made-up one gets 429.
      const linkUrl = await startLink(d);
      expect((await flooded.inject({ method: "GET", url: pathOf(linkUrl) })).statusCode).toBe(200);
      const made = await flooded.inject({ method: "GET", url: `${SIGN_IN}?t=m365s_${"A".repeat(32)}` });
      expect(made.statusCode).toBe(429);
      expect(made.headers["retry-after"]).toBe("60");
    } finally {
      await flooded.close();
    }
  });

  it("the look-ups for requests beyond the limit run two at a time; only past 5000 waiting is one skipped", async () => {
    const lane = gate(2, 3);
    let running = 0;
    let most = 0;
    const release: (() => void)[] = [];
    const work = () =>
      lane(async () => {
        running++;
        most = Math.max(most, running);
        await new Promise<void>((r) => release.push(r));
        running--;
        return "done";
      });
    const first = [work(), work()];
    const queued = [work(), work(), work()];
    // Two run, three wait, and the sixth is told at once that it was not looked at.
    expect(await work()).toBeUndefined();
    expect(running).toBe(2);
    while (release.length > 0 || running > 0) {
      release.shift()?.();
      await new Promise((r) => setImmediate(r));
    }
    expect(await Promise.all([...first, ...queued])).toEqual(["done", "done", "done", "done", "done"]);
    expect(most).toBe(2);
    // A failure gives its place up like anything else.
    await expect(lane(() => Promise.reject(new Error("x")))).rejects.toThrow("x");
    expect(await lane(async () => "again")).toBe("again");
  });

  it("the cookie is taken back when the answer arrives, whatever the answer", async () => {
    const c = await waitingClinic();
    const cleared = "__Secure-cyreva-m365-sign-in=; Path=/v1/integrations/microsoft365; Max-Age=0; HttpOnly; SameSite=Lax; Secure";
    const good = await signedIn(await startVerify(c));
    expect(good.statusCode).toBe(200);
    expect(good.headers["set-cookie"]).toBe(cleared);
    const state = new URL(await startVerify(c)).searchParams.get("state")!;
    const denied = await callback({ state, error: "access_denied" });
    expect(denied.statusCode).toBe(400);
    expect(denied.headers["set-cookie"]).toBe(cleared);
    // An error answer spends the state without the cookie too.
    const state2 = new URL(await startVerify(c)).searchParams.get("state")!;
    expect((await callback({ state: state2, error: "access_denied" }, "GET", app, {})).statusCode).toBe(400);
    expect(await signInRow(c)).toMatchObject({ used: true, verifier: null });
  });

  it("neither the start token, the cookie nor a form body reaches the request log", async () => {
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
      const c = await waitingClinic();
      const linkUrl = await startLink(c);
      const t = new URL(linkUrl).searchParams.get("t")!;
      const o = await openLink(linkUrl, logged);
      const back = new URL(fake.signIn(o.authorizeUrl));
      const state = back.searchParams.get("state")!;
      const code = back.searchParams.get("code")!;
      await logged.inject({ method: "POST", url: `${CALLBACK}/spend`, headers: { "content-type": "application/x-www-form-urlencoded" }, payload: `state=m365v_${"Q".repeat(32)}` });
      await logged.inject({ method: "POST", url: CALLBACK, headers: { "content-type": "application/x-www-form-urlencoded" }, payload: `code=form-code-789&state=m365v_${"R".repeat(32)}` });
      const page = await callback({ code, state }, "GET", logged, cookieHeader(o.cookie));
      expect(page.statusCode).toBe(200);
      const log = lines.join("");
      const urls = lines.map((l) => (JSON.parse(l) as { req?: { url?: string } }).req?.url).filter((u) => u !== undefined);
      expect(urls.filter((u) => u === SIGN_IN).length).toBe(2);
      expect(urls).toContain(`${CALLBACK}/spend`);
      for (const secret of [t, t.slice(6), o.cookie, state, state.slice(6), code, "Q".repeat(32), "R".repeat(32), "form-code-789", codeOn(page.body)!, "cyreva-m365-sign-in"]) {
        expect(log, secret).not.toContain(secret);
      }
      expect(log).not.toMatch(/[?&](t|code|state)=/);
    } finally {
      await logged.close();
    }
  });
});

describe("a pending confirmation ends with the session that started the sign-in", () => {
  async function pending(starter?: (c: Clinic) => Promise<string>) {
    const c = await waitingClinic();
    const token = starter ? await starter(c) : c.mgr;
    const page = await signedIn(await startVerify(c, token));
    expect(page.statusCode, page.body).toBe(200);
    return { c, code: codeOn(page.body)!, token };
  }
  const status = async (c: Clinic, token: string) => (await call(token, "GET", base(c))).json().integration;
  const refusedBecauseEnded = async (c: Clinic, code: string, other: string) => {
    expect((await status(c, other)).confirmation).toBeNull();
    const r = await confirmCode(c, code, other);
    expect(r.statusCode, r.body).toBe(409);
    expect(r.json().error).toMatch(/session this sign-in was started in has ended/);
    expect(await link(c)).toMatchObject({ status: "unverified", tenant_id: null });
    expect((await lastAudit(c)).event).toBe("integration.confirm_refused");
    expect((await lastAudit(c)).detail).toMatchObject({ kind: "microsoft365", reason: "starter_session_ended" });
    // Discarded: the right code is worth nothing afterwards either.
    expect(await q("select 1 from integration_confirmations where clinic_id = $1", [c.id])).toEqual([]);
    expect((await confirmCode(c, code, other)).statusCode).toBe(409);
  };

  it("the starting manager's token is revoked: another manager of the clinic cannot confirm with the right code", async () => {
    const { c, code } = await pending();
    const other = await anotherManager(c);
    expect((await status(c, other)).confirmation).toMatchObject({ attemptsLeft: 5 });
    await q("update api_tokens set revoked_at = now() where user_id = $1", [c.mgrId]);
    await refusedBecauseEnded(c, code, other);
  });

  it("the same when the starter's token has expired, when the starting manager is no longer active, and when a technician started it", async () => {
    const expired = await pending();
    const other1 = await anotherManager(expired.c);
    await q("update api_tokens set expires_at = now() - interval '1 second' where user_id = $1", [expired.c.mgrId]);
    await refusedBecauseEnded(expired.c, expired.code, other1);

    const inactive = await pending();
    const other2 = await anotherManager(inactive.c);
    await q("update users set status = 'disabled' where id = $1", [inactive.c.mgrId]);
    await refusedBecauseEnded(inactive.c, inactive.code, other2);

    const name = `tech-${randomUUID().slice(0, 8)}`;
    const byTech = await pending(async () => {
      const client = await pool.connect();
      try {
        return await issueApiToken(client, { kind: "technician", principalId: name, providerId: prov });
      } finally {
        client.release();
      }
    });
    // While the technician's session lives, the clinic's manager can confirm what the technician started ...
    expect((await status(byTech.c, byTech.c.mgr)).confirmation).toMatchObject({ attemptsLeft: 5 });
    await q("update api_tokens set revoked_at = now() where principal_id = $1", [name]);
    // ... and not after it has ended.
    await refusedBecauseEnded(byTech.c, byTech.code, byTech.c.mgr);
  });

  it("a live starter's sign-in is still confirmed by another manager of the clinic", async () => {
    const { c, code } = await pending();
    const other = await anotherManager(c);
    expect((await confirmCode(c, code, other)).statusCode).toBe(200);
    expect(await link(c)).toMatchObject({ status: "connected", tenant_id: c.tenant });
  });
});

describe("what counts as an attempt at the confirmation code", () => {
  it("a body that is not {code: a string of 1 to 64 characters} is refused with 400 and not counted; any such string is counted", async () => {
    const c = await waitingClinic();
    const page = await signedIn(await startVerify(c));
    const code = codeOn(page.body)!;
    const left = async () => (await call(c.mgr, "GET", base(c))).json().integration.confirmation.attemptsLeft as number;
    const send = (payload: string) =>
      app.inject({ method: "POST", url: `${base(c)}/confirm`, headers: { authorization: `Bearer ${c.mgr}`, "content-type": "application/json" }, payload });
    for (const body of ["{}", '{"code":7}', '{"code":["A"]}', '{"code":""}', `{"code":"${"A".repeat(65)}"}`, `{"code":"${code}","x":1}`, '{"code":', "[]"]) {
      expect((await send(body)).statusCode, body).toBe(400);
    }
    expect(await left()).toBe(5);
    expect((await send('{"code":" - - "}')).statusCode).toBe(403);
    expect(await left()).toBe(4);
    expect((await send(`{"code":"${"A".repeat(64)}"}`)).statusCode).toBe(403);
    expect(await left()).toBe(3);
    expect((await send(JSON.stringify({ code }))).statusCode).toBe(200);
  });
});

describe("the names an administrator is shown", () => {
  it("displayName: one line of at most 80 characters, without control, direction or other invisible characters", () => {
    expect(displayName("Victim Dental\u202E\u2066 (your own clinic)\n\r\t")).toBe("Victim Dental (your own clinic)");
    expect(displayName("a\u200Bb\u200Fc\u061Cd\uFEFFe\u00ADf\u2028g\u2029h\u0000i\u0085j")).toBe("abcdef g h i j");
    expect(displayName("  many   spaces \t here  ")).toBe("many spaces here");
    expect(displayName("x".repeat(5000))).toBe("x".repeat(80));
    // Counted in characters, not UTF-16 units; a cut never leaves half of one.
    expect(Array.from(displayName("😀".repeat(200))).length).toBe(80);
    expect(displayName("😀".repeat(200)).isWellFormed()).toBe(true);
    expect(displayName("lone\uD800surrogate")).toBe("lonesurrogate");
    expect(displayName("\uE000private\u{F0000}use\u{E0041}tag")).toBe("privateusetag");
    expect(displayName(`${"y".repeat(79)} z`)).toBe("y".repeat(79));
    expect(displayName("\u202E\u200B \n")).toBe("(no name)");
    expect(displayName("")).toBe("(no name)");
    // Ordinary names are left alone.
    for (const name of ["Clinique dentaire Sainte-Thérèse", "Zahnarztpraxis Müller & Söhne", "مركز طب الأسنان", "東京デンタルクリニック", "O'Brien <Dental>"]) {
      expect(displayName(name)).toBe(name);
    }
  });

  it("the database refuses a clinic or provider name that is long, empty, padded, or holds control or direction characters", async () => {
    const c = await newClinic();
    const bad = ["", " ", " x", "x ", "a  b", "x".repeat(81), "a\nb", "a\tb", "a\u202Eb", "a\u2066b", "a\u200Bb", "a\u200Fb", "a\uFEFFb", "a\u0085b", "a\u2028b"];
    for (const name of bad) {
      await expect(q("update clinics set name = $2 where id = $1", [c.id, name]), JSON.stringify(name)).rejects.toThrow(/clinics_name_displayable/);
      await expect(q("insert into providers (name) values ($1)", [name]), JSON.stringify(name)).rejects.toThrow(/providers_name_displayable/);
    }
    for (const name of ["x".repeat(80), "é".repeat(80), "Clinique dentaire Sainte-Thérèse", "مركز طب الأسنان", "O'Brien <Dental> & Co"]) {
      await q("update clinics set name = $2 where id = $1", [c.id, name]);
      await q("insert into providers (name) values ($1)", [name]);
    }
  });

  it("both pages show the names through displayName, at their full permitted length and escaped", async () => {
    const long = `${"W".repeat(70)} <b>&amp;`;
    const provider = await id("insert into providers (name) values ($1) returning id", [long]);
    const c = await waitingClinic(provider);
    await q("update clinics set name = $2 where id = $1", [c.id, "Ünïcödé Dental שלום"]);
    const o = await openLink(await startLink(c));
    browsers.set(new URL(o.authorizeUrl).searchParams.get("state")!, o.cookie);
    const page = await signedIn(o.authorizeUrl);
    for (const body of [o.page, page.body]) {
      expect(body).toContain('<dd id="clinic">Ünïcödé Dental שלום</dd>');
      expect(body).toContain(`<dd id="provider">${"W".repeat(70)} &#60;b&#62;&#38;amp;</dd>`);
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
      "integration.sign_in_begun",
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
