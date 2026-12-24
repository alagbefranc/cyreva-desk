import { X509Certificate, createHash, createVerify, generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import {
  ConfigError,
  GLOBAL_ADMINISTRATOR_ROLE,
  GraphClient,
  GraphError,
  PRIVILEGED_ROLE_TEMPLATES,
  SignInError,
  adminConsentUrl,
  certificateCredential,
  executeAccountAction,
  hasM365Config,
  loadM365Config,
  newPkce,
  secretCredential,
  signInUrl,
  type GraphClientOptions,
} from "../src/index.ts";
import { FakeGraph, type FakeCall, type FakeSignIn } from "../src/testing.ts";
import { selfSigned } from "./selfsigned.ts";

const CLIENT_ID = randomUUID();
const TENANT = randomUUID();
const OTHER_TENANT = randomUUID();
// Made up for each run; no real credential appears in this file.
const SECRET = `test-${randomBytes(18).toString("base64url")}`;
const identity = selfSigned();

let fake: FakeGraph;
let clock: number;
let sleeps: number[];

const users = (n: number) =>
  Array.from({ length: n }, (_, i) => ({ id: randomUUID(), userPrincipalName: `user${i}@clinic.test` }));

function client(over: Partial<GraphClientOptions> = {}): GraphClient {
  return new GraphClient({
    clientId: CLIENT_ID,
    credential: secretCredential(SECRET),
    fetch: fake.fetch,
    now: () => clock,
    sleep: async (ms) => {
      sleeps.push(ms);
      clock += ms;
    },
    ...over,
  });
}

const graphCalls = () => fake.calls.filter((c) => c.host === "graph.microsoft.com");
const form = (c: FakeCall) => new URLSearchParams(c.body ?? "");

async function failure(p: Promise<unknown>): Promise<GraphError> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(GraphError);
  return err as GraphError;
}

beforeEach(() => {
  fake = new FakeGraph();
  clock = Date.parse("2026-12-24T12:00:00Z");
  sleeps = [];
  fake.now = () => clock;
  fake.addTenant(TENANT, { displayName: "Clinic One", users: users(5) });
  fake.addTenant(OTHER_TENANT, { displayName: "Clinic Two", users: users(1) });
});

describe("token request", () => {
  it("with a client secret: client-credentials grant for the tenant, Graph default scope", async () => {
    await client().getOrganization(TENANT);
    const [req] = fake.tokenRequests();
    expect(fake.tokenRequests().length).toBe(1);
    expect(req!.method).toBe("POST");
    expect(req!.url).toBe(`https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`);
    expect(req!.headers["content-type"]).toBe("application/x-www-form-urlencoded");
    expect(Object.fromEntries(form(req!))).toEqual({
      client_id: CLIENT_ID,
      scope: "https://graph.microsoft.com/.default",
      grant_type: "client_credentials",
      client_secret: SECRET,
    });
  });

  it("with a certificate: a signed assertion instead of a secret", async () => {
    const c = client({ credential: certificateCredential(identity.certificatePem, identity.privateKeyPem) });
    await c.getOrganization(TENANT);
    const f = form(fake.tokenRequests()[0]!);
    expect(f.get("client_secret")).toBeNull();
    expect(f.get("client_assertion_type")).toBe("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    const [h, p, sig] = f.get("client_assertion")!.split(".");
    const header = JSON.parse(Buffer.from(h!, "base64url").toString());
    const claims = JSON.parse(Buffer.from(p!, "base64url").toString());
    const der = new X509Certificate(identity.certificatePem).raw;
    expect(header).toEqual({
      alg: "RS256",
      typ: "JWT",
      "x5t#S256": createHash("sha256").update(der).digest("base64url"),
    });
    // The signature is checked with the public key only.
    expect(createVerify("RSA-SHA256").update(`${h}.${p}`).verify(identity.publicKey, sig!, "base64url")).toBe(true);
    expect(createVerify("RSA-SHA256").update(`${h}.${p}x`).verify(identity.publicKey, sig!, "base64url")).toBe(false);
    const nowS = Math.floor(clock / 1000);
    expect(claims).toEqual({
      aud: `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`,
      iss: CLIENT_ID,
      sub: CLIENT_ID,
      jti: expect.stringMatching(/^[0-9a-f-]{36}$/),
      iat: nowS,
      nbf: nowS,
      exp: nowS + 300,
    });
  });

  it("can carry the SHA-1 thumbprint header instead, and every assertion has a new jti", async () => {
    const c = client({
      credential: certificateCredential(identity.certificatePem, identity.privateKeyPem),
      thumbprintHeader: "x5t",
    });
    await c.getOrganization(TENANT);
    await c.getOrganization(OTHER_TENANT);
    const parts = fake.tokenRequests().map((r) => form(r).get("client_assertion")!.split("."));
    const header = JSON.parse(Buffer.from(parts[0]![0]!, "base64url").toString());
    const der = new X509Certificate(identity.certificatePem).raw;
    expect(header).toEqual({ alg: "RS256", typ: "JWT", x5t: createHash("sha1").update(der).digest("base64url") });
    const jti = parts.map((x) => JSON.parse(Buffer.from(x[1]!, "base64url").toString()).jti);
    expect(new Set(jti).size).toBe(2);
  });

  it("refuses a certificate whose key does not match, and a non-RSA key", () => {
    const other = selfSigned();
    expect(() => certificateCredential(identity.certificatePem, other.privateKeyPem)).toThrow(/does not match/);
    expect(() => certificateCredential("not a pem", identity.privateKeyPem)).toThrow(ConfigError);
  });

  it("a tenant that has not consented gives an error with the code and nothing from the body", async () => {
    fake.tenants.get(TENANT)!.consented = false;
    const err = await failure(client().getOrganization(TENANT));
    expect(err.status).toBe(400);
    expect(err.code).toBe("unauthorized_client");
    expect(err.message).toBe("token request failed: HTTP 400 (unauthorized_client)");
    expect(inspect(err, { depth: 5 })).not.toMatch(/FAKE-BODY-TEXT|test-/);
    expect(graphCalls().length).toBe(0);
  });

  it("rejects a tenant ID that is not a GUID before any request", async () => {
    for (const bad of ["", "common", "organizations", `${TENANT}/x`, "../../evil"]) {
      const err = await failure(client().getOrganization(bad));
      expect(err.kind).toBe("input");
    }
    expect(fake.calls.length).toBe(0);
  });
});

describe("token cache", () => {
  it("one token per tenant, reused until shortly before it expires", async () => {
    const c = client();
    await c.getOrganization(TENANT);
    await c.listUsers(TENANT);
    expect(fake.tokenRequests().length).toBe(1);
    await c.getOrganization(OTHER_TENANT);
    expect(fake.tokenRequests().length).toBe(2);
    // Each tenant's calls carried that tenant's token.
    expect(new Set(graphCalls().map((x) => x.tenant))).toEqual(new Set([TENANT, OTHER_TENANT]));

    clock += (3600 - 301) * 1000;
    await c.getOrganization(TENANT);
    expect(fake.tokenRequests().length).toBe(2);
    clock += 2000; // five minutes before expiry: still valid, no longer used
    await c.getOrganization(TENANT);
    expect(fake.tokenRequests().length).toBe(3);
  });

  it("a short-lived token is used for half its life", async () => {
    fake.tokenLifetimeSeconds = 120;
    const c = client();
    await c.getOrganization(TENANT);
    clock += 59_000;
    await c.getOrganization(TENANT);
    expect(fake.tokenRequests().length).toBe(1);
    clock += 2_000;
    await c.getOrganization(TENANT);
    expect(fake.tokenRequests().length).toBe(2);
  });

  it("concurrent calls for one tenant share one token request", async () => {
    const c = client();
    await Promise.all([c.getOrganization(TENANT), c.listUsers(TENANT), c.listManagedDevices(TENANT)]);
    expect(fake.tokenRequests().length).toBe(1);
  });

  it("a 401 from Graph drops the token and tries once more, not for ever", async () => {
    const c = client();
    await c.getOrganization(TENANT);
    let rejected = 0;
    fake.intercept = (call) => {
      if (call.host !== "graph.microsoft.com" || rejected++ > 0) return undefined;
      return { status: 401, body: { error: { code: "InvalidAuthenticationToken" } } };
    };
    await c.getOrganization(TENANT);
    expect(fake.tokenRequests().length).toBe(2);

    fake.intercept = (call) => (call.host === "graph.microsoft.com" ? { status: 401 } : undefined);
    const before = fake.calls.length;
    const err = await failure(c.getOrganization(TENANT));
    expect(err.status).toBe(401);
    expect(fake.calls.length - before).toBe(3); // call, new token, call
  });
});

describe("paging", () => {
  it("follows @odata.nextLink to the end", async () => {
    const got = await client().listUsers(TENANT);
    expect(got.map((u) => u.userPrincipalName).sort()).toEqual([0, 1, 2, 3, 4].map((i) => `user${i}@clinic.test`));
    const pages = graphCalls().filter((c) => c.path === "/v1.0/users");
    expect(pages.length).toBe(3);
    expect(pages[0]!.query.get("$select")).toBe("id,userPrincipalName,displayName,accountEnabled,userType,mail");
  });

  it.each([
    ["another host", "https://graph.microsoft.com.evil.test/v1.0/users?$skiptoken=2"],
    ["plain http", "http://graph.microsoft.com/v1.0/users?$skiptoken=2"],
    ["credentials in the link", "https://user:pw@graph.microsoft.com/v1.0/users?$skiptoken=2"],
    ["not a URL", "/v1.0/users?$skiptoken=2"],
  ])("does not follow a next link with %s", async (_n, link) => {
    fake.intercept = (call) =>
      call.path === "/v1.0/users" && call.host === "graph.microsoft.com"
        ? { status: 200, body: { value: [], "@odata.nextLink": link } }
        : undefined;
    const err = await failure(client().listUsers(TENANT));
    expect(err.kind).toBe("protocol");
    // The bearer token went to the Graph host and nowhere else.
    expect(fake.calls.filter((c) => c.headers.authorization).every((c) => c.url.startsWith("https://graph.microsoft.com/"))).toBe(true);
    expect(graphCalls().length).toBe(1);
  });

  it("stops after the page limit", async () => {
    fake.pageSize = 1;
    const err = await failure(client({ maxPages: 3 }).listUsers(TENANT));
    expect(err.message).toMatch(/too many pages/);
    expect(graphCalls().length).toBe(3);
  });
});

describe("throttling", () => {
  function throttle(times: number, status: number, retryAfter?: string) {
    let left = times;
    fake.intercept = (call) => {
      if (call.host !== "graph.microsoft.com" || left <= 0) return undefined;
      left--;
      return { status, ...(retryAfter === undefined ? {} : { headers: { "Retry-After": retryAfter } }) };
    };
  }

  it.each([429, 503])("waits as long as Retry-After says after a %i, then succeeds", async (status) => {
    throttle(2, status, "7");
    await client().getOrganization(TENANT);
    expect(sleeps).toEqual([7000, 7000]);
    expect(graphCalls().length).toBe(3);
  });

  it("caps the wait, accepts a date, and backs off without a header", async () => {
    throttle(1, 429, "86400");
    await client({ maxRetryAfterMs: 5000 }).getOrganization(TENANT);
    expect(sleeps).toEqual([5000]);

    sleeps = [];
    throttle(1, 429, new Date(clock + 3000).toUTCString());
    await client().getOrganization(TENANT);
    expect(sleeps).toEqual([3000]);

    sleeps = [];
    throttle(2, 429);
    await client().getOrganization(TENANT);
    expect(sleeps).toEqual([1000, 2000]);
  });

  it("gives up after the retry limit", async () => {
    throttle(100, 429, "1");
    const err = await failure(client({ maxRetries: 2 }).getOrganization(TENANT));
    expect(err.status).toBe(429);
    expect(graphCalls().length).toBe(3);
    expect(sleeps).toEqual([1000, 1000]);
  });

  it("a request that gets no answer times out", async () => {
    fetchHangs();
    const err = await failure(client({ timeoutMs: 30 }).listUsers(TENANT));
    expect(err.kind).toBe("timeout");
  });
});

/** Replaces the fake's transport with one that only ends when the caller aborts. */
function fetchHangs(): void {
  const real = fake.fetch;
  (fake as { fetch: typeof real }).fetch = (url, init) => {
    if (!url.startsWith("https://graph.microsoft.com/")) return real(url, init);
    fake.calls.push({ method: init.method, url, host: "graph.microsoft.com", path: "", query: new URLSearchParams(), headers: init.headers, body: init.body, tenant: "" });
    return new Promise((_res, rej) => init.signal.addEventListener("abort", () => rej(init.signal.reason)));
  };
}

describe("reads", () => {
  it("organisation: must be the tenant asked for", async () => {
    expect(await client().getOrganization(TENANT)).toEqual({ id: TENANT, displayName: "Clinic One" });
    fake.intercept = (call) =>
      call.path === "/v1.0/organization" ? { status: 200, body: { value: [{ id: OTHER_TENANT, displayName: "x" }] } } : undefined;
    expect((await failure(client().getOrganization(TENANT))).kind).toBe("protocol");
  });

  it("users: normalises type, drops rows without a GUID id, strips control characters", async () => {
    const id = randomUUID();
    fake.tenants.get(TENANT)!.users = [
      { id: id.toUpperCase(), userPrincipalName: "Sara@Clinic.test", displayName: "Sara\u0000\nLee", userType: "Guest", accountEnabled: false, mail: "sara@clinic.test" },
      { id: "not-a-guid", userPrincipalName: "x@clinic.test" },
    ];
    expect(await client().listUsers(TENANT)).toEqual([
      { id, userPrincipalName: "Sara@Clinic.test", displayName: "Sara  Lee", accountEnabled: false, userType: "guest", mail: "sara@clinic.test" },
    ]);
  });

  it("privileged role members: Global Administrator plus the roles the tenant has activated", async () => {
    const [ga, ua] = [randomUUID(), randomUUID()];
    fake.tenants.get(TENANT)!.roles = new Map([
      [GLOBAL_ADMINISTRATOR_ROLE, [ga]],
      [PRIVILEGED_ROLE_TEMPLATES[3]!, [ua]],
    ]);
    expect(await client().listPrivilegedRoleMembers(TENANT)).toEqual(new Set([ga, ua]));
    // The other roles answered 404 and were taken as empty.
    expect(graphCalls().filter((c) => c.path.includes("directoryRoles")).length).toBe(PRIVILEGED_ROLE_TEMPLATES.length);
  });

  it("privileged role members: fails if Global Administrator cannot be read", async () => {
    fake.tenants.get(TENANT)!.roles = new Map();
    expect((await failure(client().listPrivilegedRoleMembers(TENANT))).status).toBe(404);
  });

  it("a 403 on the MFA report or on Intune means unknown, not failure", async () => {
    const t = fake.tenants.get(TENANT)!;
    t.mfa = "forbidden";
    t.devices = "forbidden";
    expect(await client().listMfaRegistration(TENANT)).toBeNull();
    expect(await client().listManagedDevices(TENANT)).toBeNull();
  });

  it("a 403 on users, or a 500 on an optional list, is a failure", async () => {
    fake.intercept = (call) =>
      call.path === "/v1.0/users" ? { status: 403, body: { error: { code: "Authorization_RequestDenied", message: "FAKE-BODY-TEXT" } } } : undefined;
    const err = await failure(client().listUsers(TENANT));
    expect(err.message).toBe("Graph request failed: HTTP 403 (Authorization_RequestDenied)");
    expect(inspect(err, { depth: 5 })).not.toContain("FAKE-BODY-TEXT");
    fake.intercept = (call) => (call.path.endsWith("/managedDevices") ? { status: 500 } : undefined);
    expect((await failure(client().listManagedDevices(TENANT))).status).toBe(500);
  });

  it("an error code that is not a plain identifier is dropped", async () => {
    fake.intercept = (call) =>
      call.path === "/v1.0/users" ? { status: 400, body: { error: { code: "bad code\nwith <text>" } } } : undefined;
    const err = await failure(client().listUsers(TENANT));
    expect(err.message).toBe("Graph request failed: HTTP 400");
  });

  it("MFA and devices: values are read, a year-1 sync time is unknown", async () => {
    const t = fake.tenants.get(TENANT)!;
    const [u1, u2, d1] = [randomUUID(), randomUUID(), randomUUID()];
    t.mfa = new Map([[u1, true], [u2, false]]);
    t.devices = [
      { id: d1, deviceName: "FRONT-DESK-1", serialNumber: "SN1", operatingSystem: "Windows", osVersion: "10.0.22631", complianceState: "compliant", isEncrypted: true, lastSyncDateTime: "0001-01-01T00:00:00Z" },
    ];
    expect(await client().listMfaRegistration(TENANT)).toEqual(new Map([[u1, true], [u2, false]]));
    expect(await client().listManagedDevices(TENANT)).toEqual([
      { id: d1, deviceName: "FRONT-DESK-1", serialNumber: "SN1", operatingSystem: "Windows", osVersion: "10.0.22631", complianceState: "compliant", isEncrypted: true, lastSyncDateTime: null },
    ]);
  });
});

describe("account actions", () => {
  let target: string;
  beforeEach(() => {
    target = fake.tenants.get(TENANT)!.users[0]!.id;
  });
  const shape = () => fake.writes().map((c) => `${c.method} ${c.path} ${c.body ?? ""}`.trim());

  it("account.revoke_sessions posts revokeSignInSessions", async () => {
    expect(await executeAccountAction(client(), TENANT, "account.revoke_sessions", target)).toEqual({
      status: "succeeded",
      detail: "sign-in sessions revoked",
    });
    expect(shape()).toEqual([`POST /v1.0/users/${target}/revokeSignInSessions`]);
  });

  it("account.lock disables the account, then revokes its sessions", async () => {
    expect((await executeAccountAction(client(), TENANT, "account.lock", target)).status).toBe("succeeded");
    expect(shape()).toEqual([
      `PATCH /v1.0/users/${target} {"accountEnabled":false}`,
      `POST /v1.0/users/${target}/revokeSignInSessions`,
    ]);
    expect(fake.tenants.get(TENANT)!.users[0]!.accountEnabled).toBe(false);
  });

  it("account.unlock enables the account", async () => {
    expect((await executeAccountAction(client(), TENANT, "account.unlock", target)).status).toBe("succeeded");
    expect(shape()).toEqual([`PATCH /v1.0/users/${target} {"accountEnabled":true}`]);
  });

  it.each(["account.reset_password", "account.delete", "account.disable_extended", "account.offboard_permanent", "device.wipe", ""])(
    "%s is refused without a request",
    async (action) => {
      expect(await executeAccountAction(client(), TENANT, action, target)).toEqual({
        status: "refused",
        detail: "not supported by this connector version",
      });
      expect(fake.calls.length).toBe(0);
    },
  );

  it("a failed disable stops there; a failed revoke after a disable says the account is disabled", async () => {
    fake.intercept = (call) =>
      call.method === "PATCH" ? { status: 403, body: { error: { code: "Authorization_RequestDenied", message: "FAKE-BODY-TEXT" } } } : undefined;
    expect(await executeAccountAction(client(), TENANT, "account.lock", target)).toEqual({
      status: "failed",
      detail: "could not disable the account (HTTP 403 Authorization_RequestDenied)",
    });
    expect(fake.writes().length).toBe(1);

    fake.calls.length = 0;
    fake.intercept = (call) => (call.method === "POST" && call.host === "graph.microsoft.com" ? { status: 500, body: "FAKE-BODY-TEXT" } : undefined);
    expect(await executeAccountAction(client(), TENANT, "account.lock", target)).toEqual({
      status: "failed",
      detail: "account disabled, but its sessions could not be revoked (HTTP 500)",
      // The half that did happen is reported, so the stored account can follow the tenant.
      accountDisabled: true,
    });
  });

  it("a write that times out is not sent again", async () => {
    fetchHangs();
    const out = await executeAccountAction(client({ timeoutMs: 30 }), TENANT, "account.revoke_sessions", target);
    expect(out).toEqual({
      status: "failed",
      detail: "could not revoke sessions (timed out; whether it took effect is unknown)",
    });
    expect(fake.writes().length).toBe(1);
  });

  it("a throttled write is sent again, a 502 is not", async () => {
    let n = 0;
    fake.intercept = (call) => (call.method === "POST" && call.host === "graph.microsoft.com" && n++ === 0 ? { status: 429, headers: { "retry-after": "1" } } : undefined);
    expect((await executeAccountAction(client(), TENANT, "account.revoke_sessions", target)).status).toBe("succeeded");
    expect(fake.writes().length).toBe(2);

    fake.calls.length = 0;
    fake.intercept = (call) => (call.method === "POST" && call.host === "graph.microsoft.com" ? { status: 502 } : undefined);
    expect((await executeAccountAction(client(), TENANT, "account.revoke_sessions", target)).status).toBe("failed");
    expect(fake.writes().length).toBe(1);
  });

  it("an account ID that is not a GUID never becomes part of a path", async () => {
    for (const bad of ["", "me", `${target}/../${target}`, `${target}?x=1`]) {
      const out = await executeAccountAction(client(), TENANT, "account.lock", bad);
      expect(out.status).toBe("failed");
    }
    expect(fake.calls.length).toBe(0);
  });
});

describe("configuration", () => {
  const dir = mkdtempSync(join(tmpdir(), "cyreva-m365-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const file = (name: string, content: string) => {
    const p = join(dir, name);
    writeFileSync(p, content, { mode: 0o600 });
    return p;
  };

  it("reads a secret from the environment or from a file", () => {
    const a = loadM365Config({ M365_CLIENT_ID: CLIENT_ID.toUpperCase(), M365_CLIENT_SECRET: SECRET });
    expect(a.clientId).toBe(CLIENT_ID);
    expect(a.credential.kind === "secret" && a.credential.secret).toBe(SECRET);
    const b = loadM365Config({ M365_CLIENT_ID: CLIENT_ID, M365_CLIENT_SECRET_FILE: file("secret", `${SECRET}\n`) });
    expect(b.credential.kind === "secret" && b.credential.secret).toBe(SECRET);
  });

  it("reads a certificate and key from files", () => {
    const c = loadM365Config({
      M365_CLIENT_ID: CLIENT_ID,
      M365_CLIENT_CERTIFICATE_FILE: file("cert.pem", identity.certificatePem),
      M365_CLIENT_CERTIFICATE_KEY_FILE: file("key.pem", identity.privateKeyPem),
    });
    expect(c.credential.kind).toBe("certificate");
  });

  it.each([
    [{}, /M365_CLIENT_ID/],
    [{ M365_CLIENT_ID: "nope", M365_CLIENT_SECRET: SECRET }, /M365_CLIENT_ID/],
    [{ M365_CLIENT_ID: CLIENT_ID }, /no credential/],
    [{ M365_CLIENT_ID: CLIENT_ID, M365_CLIENT_SECRET: SECRET, M365_CLIENT_SECRET_FILE: "/x" }, /not both/],
    [{ M365_CLIENT_ID: CLIENT_ID, M365_CLIENT_SECRET: SECRET, M365_CLIENT_CERTIFICATE: identity.certificatePem }, /not both/],
    [{ M365_CLIENT_ID: CLIENT_ID, M365_CLIENT_CERTIFICATE: identity.certificatePem }, /set together/],
    [{ M365_CLIENT_ID: CLIENT_ID, M365_CLIENT_SECRET_FILE: "/nonexistent/secret" }, /could not be read/],
  ])("rejects an incomplete or contradictory configuration (%#)", (env, message) => {
    let err: unknown;
    try {
      loadM365Config(env as Record<string, string>);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).toMatch(message);
    expect((err as Error).message).not.toContain(SECRET);
  });

  it("knows whether anything was configured at all", () => {
    expect(hasM365Config({ PATH: "/bin" })).toBe(false);
    expect(hasM365Config({ M365_CLIENT_ID: CLIENT_ID })).toBe(true);
  });

  it("a credential does not show its secret or key when printed or serialised", () => {
    const s = secretCredential(SECRET);
    const c = certificateCredential(identity.certificatePem, identity.privateKeyPem);
    const g = client({ credential: s });
    for (const v of [s, c, { nested: s }, g]) {
      expect(JSON.stringify(v) + inspect(v, { depth: 6 }) + String(v)).not.toContain(SECRET);
    }
    expect(JSON.stringify(c)).not.toMatch(/PRIVATE|privateKey/);
    expect(Object.keys({ ...s })).toEqual(["kind"]);
  });

  it("builds the admin-consent address", () => {
    const u = new URL(adminConsentUrl(CLIENT_ID, "https://desk.example/v1/integrations/microsoft365/callback", "st4te"));
    expect(u.origin + u.pathname).toBe("https://login.microsoftonline.com/organizations/v2.0/adminconsent");
    expect(Object.fromEntries(u.searchParams)).toEqual({
      client_id: CLIENT_ID,
      scope: "https://graph.microsoft.com/.default",
      redirect_uri: "https://desk.example/v1/integrations/microsoft365/callback",
      state: "st4te",
    });
  });
});

describe("a deadline for one command", () => {
  let target: string;
  beforeEach(() => {
    target = fake.tenants.get(TENANT)!.users[0]!.id;
  });
  /** Every write is throttled with Retry-After: 30, except the first `pass` of them. */
  function throttleWrites(skip = 0, only?: string) {
    let seen = 0;
    fake.intercept = (c) => {
      if (c.host !== "graph.microsoft.com" || c.method === "GET") return undefined;
      if (only !== undefined && c.method !== only) return undefined;
      return seen++ < skip ? undefined : { status: 429, headers: { "Retry-After": "30" } };
    };
  }

  it("a lock that is throttled at every attempt gives up inside its deadline, not after 180 seconds of waiting", async () => {
    throttleWrites();
    const began = clock;
    const out = await executeAccountAction(client(), TENANT, "account.lock", target, { deadline: clock + 60_000 });
    expect(out).toEqual({ status: "failed", detail: "could not disable the account (HTTP 429)" });
    expect(clock - began).toBeLessThanOrEqual(60_000);
    expect(sleeps.reduce((a, b) => a + b, 0)).toBeLessThanOrEqual(60_000);
    // Nothing was changed: every attempt was answered 429.
    expect(fake.tenants.get(TENANT)!.users[0]!.accountEnabled ?? true).toBe(true);
  });

  it("the deadline is for the whole action: time the disable used is not given again to the revoke", async () => {
    throttleWrites(0, "POST");
    let patches = 0;
    const base = fake.intercept!;
    fake.intercept = (c) => {
      if (c.host === "graph.microsoft.com" && c.method === "PATCH" && patches++ === 0) {
        return { status: 429, headers: { "Retry-After": "30" } };
      }
      return base(c);
    };
    const began = clock;
    const out = await executeAccountAction(client(), TENANT, "account.lock", target, { deadline: clock + 60_000 });
    expect(out).toEqual({
      status: "failed",
      detail: "account disabled, but its sessions could not be revoked (HTTP 429)",
      accountDisabled: true,
    });
    expect(clock - began).toBeLessThanOrEqual(60_000);
  });

  it("sends nothing once the deadline has passed, and says that nothing was changed", async () => {
    const c = client();
    await c.getOrganization(TENANT); // a token is cached
    fake.calls.length = 0;
    const out = await executeAccountAction(c, TENANT, "account.unlock", target, { deadline: clock - 1 });
    expect(out).toEqual({
      status: "failed",
      detail: "could not enable the account (ran out of time before the request was sent; this call changed nothing)",
    });
    expect(fake.calls).toEqual([]);
    const err = await failure(c.revokeSignInSessions(TENANT, target, { deadline: clock }));
    expect(err.kind).toBe("deadline");
  });

  it("a request is not given longer than the time left", async () => {
    fetchHangs();
    const started = Date.now();
    const err = await failure(client({ timeoutMs: 60_000 }).listUsers(TENANT, { deadline: clock + 40 }));
    expect(err.kind).toBe("timeout");
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it("without a deadline the retry rules are unchanged", async () => {
    throttleWrites();
    const out = await executeAccountAction(client(), TENANT, "account.unlock", target);
    expect(out.status).toBe("failed");
    expect(sleeps).toEqual([30_000, 30_000, 30_000]);
  });
});

describe("administrator sign-in (OpenID Connect)", () => {
  const REDIRECT = "https://desk.example.test/v1/integrations/microsoft365/callback";
  const sha256 = (s: string) => createHash("sha256").update(s).digest();

  function begin(tenant = TENANT) {
    const pkce = newPkce();
    const nonce = randomBytes(24).toString("base64url");
    const state = `m365v_${randomBytes(24).toString("base64url")}`;
    const url = signInUrl({
      clientId: CLIENT_ID,
      tenantId: tenant,
      redirectUri: REDIRECT,
      state,
      nonce,
      codeChallenge: pkce.challenge,
    });
    return { pkce, nonce, state, url };
  }
  type Begun = ReturnType<typeof begin>;
  const codeOf = (redirect: string) => new URL(redirect).searchParams.get("code")!;
  const proofOf = (b: Begun, code: string) => ({
    code,
    redirectUri: REDIRECT,
    codeVerifier: b.pkce.verifier,
    nonceSha256: sha256(b.nonce),
  });
  /** Signs in at the fake as `who` and has the client verify the result for `tenant`. */
  async function verify(who: FakeSignIn = {}, tenant = TENANT, c = client()) {
    const b = begin(tenant);
    return c.verifyAdministratorSignIn(tenant, proofOf(b, codeOf(fake.signIn(b.url, who))));
  }
  async function refusal(p: Promise<unknown>): Promise<SignInError> {
    const err = await p.then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(SignInError);
    return err as SignInError;
  }

  it("the sign-in address is for the tenant's own authority, with PKCE, a state and a nonce", () => {
    const b = begin();
    const u = new URL(b.url);
    expect(u.origin + u.pathname).toBe(`https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/authorize`);
    expect(Object.fromEntries(u.searchParams)).toEqual({
      client_id: CLIENT_ID,
      response_type: "code",
      response_mode: "query",
      redirect_uri: REDIRECT,
      scope: "openid",
      state: b.state,
      nonce: b.nonce,
      code_challenge: createHash("sha256").update(b.pkce.verifier).digest("base64url"),
      code_challenge_method: "S256",
      prompt: "select_account",
    });
    expect(b.pkce.verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(newPkce().verifier).not.toBe(b.pkce.verifier);
    // Never the shared authorities, where any tenant's administrator could answer.
    for (const tenant of ["common", "organizations", "consumers", `${TENANT}/x`, ""]) {
      expect(() =>
        signInUrl({ clientId: CLIENT_ID, tenantId: tenant, redirectUri: REDIRECT, state: "s", nonce: "n", codeChallenge: "c" }),
      ).toThrow(GraphError);
    }
  });

  it("accepts a Global Administrator of that tenant: code redeemed with the verifier, token checked against the tenant's keys", async () => {
    const oid = randomUUID();
    expect(await verify({ oid })).toEqual({ objectId: oid });
    const login = fake.calls.filter((c) => c.host === "login.microsoftonline.com");
    expect(login.map((c) => `${c.method} ${c.path}`)).toEqual([
      `POST /${TENANT}/oauth2/v2.0/token`,
      `GET /${TENANT}/discovery/v2.0/keys`,
    ]);
    const f = form(login[0]!);
    expect(f.get("grant_type")).toBe("authorization_code");
    expect(f.get("client_id")).toBe(CLIENT_ID);
    expect(f.get("redirect_uri")).toBe(REDIRECT);
    expect(f.get("code_verifier")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(f.get("client_secret")).toBe(SECRET);
    // Nothing was asked of Graph, and no access token was needed.
    expect(graphCalls()).toEqual([]);
  });

  it("with a certificate the code is redeemed with a signed assertion, not a secret", async () => {
    const c = client({ credential: certificateCredential(identity.certificatePem, identity.privateKeyPem) });
    await verify({}, TENANT, c);
    const f = form(fake.tokenRequests()[0]!);
    expect(f.get("client_secret")).toBeNull();
    expect(f.get("client_assertion")!.split(".").length).toBe(3);
  });

  const stranger = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
  const past = () => Math.floor(clock / 1000) - 10;
  it.each<[string, () => FakeSignIn, string]>([
    ["signed with a key that is not the tenant's", () => ({ sign: stranger }), "bad_signature"],
    ["changed after it was signed", () => ({ wids: [], alterPayloadAfterSigning: (c) => ({ ...c, wids: [GLOBAL_ADMINISTRATOR_ROLE] }) }), "bad_signature"],
    ["unsigned (alg none)", () => ({ sign: "none" }), "wrong_algorithm"],
    ["signed HS256 with the public key as the secret", () => ({ sign: "hs256-public" }), "wrong_algorithm"],
    ["labelled PS256", () => ({ header: { alg: "PS256" } }), "wrong_algorithm"],
    ["signed under a key ID the tenant does not publish", () => ({ header: { kid: "someone-else" } }), "unknown_key"],
    ["without a key ID", () => ({ header: { kid: undefined } }), "unknown_key"],
    ["issued by the common authority", () => ({ claims: { iss: "https://login.microsoftonline.com/common/v2.0" } }), "wrong_issuer"],
    ["issued by another tenant", () => ({ claims: { iss: `https://login.microsoftonline.com/${OTHER_TENANT}/v2.0` } }), "wrong_issuer"],
    ["issued by a look-alike host", () => ({ claims: { iss: `https://login.microsoftonline.com.evil.test/${TENANT}/v2.0` } }), "wrong_issuer"],
    ["for another application", () => ({ claims: { aud: randomUUID() } }), "wrong_audience"],
    ["for several audiences", () => ({ claims: { aud: [CLIENT_ID, randomUUID()] } }), "wrong_audience"],
    ["expired", () => ({ claims: { exp: past() } }), "expired"],
    ["without an expiry", () => ({ claims: { exp: undefined } }), "expired"],
    ["not valid yet", () => ({ claims: { nbf: Math.floor(clock / 1000) + 3600 } }), "expired"],
    ["with another nonce", () => ({ claims: { nonce: "another-nonce" } }), "wrong_nonce"],
    ["without a nonce", () => ({ claims: { nonce: undefined } }), "wrong_nonce"],
    ["with another tenant in tid", () => ({ claims: { tid: OTHER_TENANT } }), "wrong_tenant"],
    ["without tid", () => ({ claims: { tid: undefined } }), "wrong_tenant"],
    ["of a person with no directory role", () => ({ wids: [] }), "not_global_administrator"],
    ["of a User Administrator", () => ({ wids: ["fe930be7-5e62-47db-91af-98c3a49a38b1"] }), "not_global_administrator"],
    ["without the wids claim", () => ({ claims: { wids: undefined } }), "not_global_administrator"],
    ["with wids as one string", () => ({ claims: { wids: GLOBAL_ADMINISTRATOR_ROLE } }), "not_global_administrator"],
  ])("refuses an ID token %s", async (_n, who, reason) => {
    const err = await refusal(verify(who()));
    expect(err.reason).toBe(reason);
    expect(err.message).not.toMatch(/eyJ|FAKE-ADMIN-NAME|fake-code/);
  });

  it("a Global Administrator of another tenant cannot stand in: the code is only good at its own tenant", async () => {
    const b = begin(OTHER_TENANT);
    const code = codeOf(fake.signIn(b.url));
    // Redeemed at the tenant we want to link, not the one that issued it.
    const err = await refusal(client().verifyAdministratorSignIn(TENANT, proofOf(b, code)));
    expect(err.reason).toBe("token_exchange_failed");
  });

  it("a code works once, and only with the verifier it was started with", async () => {
    const b = begin();
    const code = codeOf(fake.signIn(b.url));
    await client().verifyAdministratorSignIn(TENANT, proofOf(b, code));
    expect((await refusal(client().verifyAdministratorSignIn(TENANT, proofOf(b, code)))).reason).toBe("token_exchange_failed");

    const b2 = begin();
    const stolen = codeOf(fake.signIn(b2.url));
    const wrong = { ...proofOf(b2, stolen), codeVerifier: newPkce().verifier };
    const err = await refusal(client().verifyAdministratorSignIn(TENANT, wrong));
    expect(err.reason).toBe("token_exchange_failed");
    expect(err.message).not.toContain("FAKE-BODY-TEXT");
    expect(err.message).not.toContain(stolen);
  });

  it.each<[string, unknown]>([
    ["no keys", { keys: [] }],
    ["not a key set", { value: [] }],
    ["an elliptic-curve key under that ID", "ec"],
    ["a 1024-bit RSA key under that ID", "small"],
    ["a key marked for encryption", "enc"],
  ])("refuses when the tenant's key set has %s", async (_n, body) => {
    const kid = fake.signingKey().kid;
    const small = generateKeyPairSync("rsa", { modulusLength: 1024 });
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const keys =
      body === "ec"
        ? { keys: [{ ...ec.publicKey.export({ format: "jwk" }), use: "sig", kid }] }
        : body === "small"
          ? { keys: [{ ...small.publicKey.export({ format: "jwk" }), use: "sig", kid }] }
          : body === "enc"
            ? { keys: [{ ...fake.signingKey().publicKey.export({ format: "jwk" }), use: "enc", kid }] }
            : body;
    fake.intercept = (c) => (c.path.endsWith("/discovery/v2.0/keys") ? { status: 200, body: keys } : undefined);
    const who: FakeSignIn = body === "small" ? { sign: small.privateKey } : {};
    expect((await refusal(verify(who))).reason).toBe("unknown_key");
  });

  it("refuses when the keys cannot be fetched or no ID token comes back", async () => {
    fake.intercept = (c) => (c.path.endsWith("/discovery/v2.0/keys") ? { status: 500, body: "FAKE-BODY-TEXT" } : undefined);
    expect((await refusal(verify())).reason).toBe("keys_unavailable");
    fake.intercept = (c) =>
      c.path.endsWith("/oauth2/v2.0/token") ? { status: 200, body: { token_type: "Bearer", access_token: "x" } } : undefined;
    expect((await refusal(verify())).reason).toBe("token_exchange_failed");
    fake.intercept = (c) =>
      c.path.endsWith("/oauth2/v2.0/token") ? { status: 200, body: { id_token: "not.a-token" } } : undefined;
    expect((await refusal(verify())).reason).toBe("malformed_token");
  });

  it("fetches the keys only from the tenant's own address, through the injected fetch", async () => {
    await verify();
    const keyCalls = fake.calls.filter((c) => c.path.includes("/discovery/"));
    expect(keyCalls.map((c) => c.url)).toEqual([`https://login.microsoftonline.com/${TENANT}/discovery/v2.0/keys`]);
    // The key request carries no credential.
    expect(keyCalls[0]!.headers.authorization).toBeUndefined();
    expect(keyCalls[0]!.body).toBeUndefined();
  });

  it("rejects a tenant ID that is not a GUID before any request", async () => {
    const b = begin();
    const err = await client()
      .verifyAdministratorSignIn("common", proofOf(b, "x"))
      .then(() => undefined, (e: unknown) => e);
    expect(err).toBeInstanceOf(GraphError);
    expect(fake.calls).toEqual([]);
  });
});
