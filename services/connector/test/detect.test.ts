/**
 * Account takeover detection, end to end on the connector's side: a fake
 * Microsoft Graph, the real database through PgStore (as cyreva_connector),
 * and the poll in between. Nothing here reaches the network.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { migrate } from "@cyreva/db";
import { GLOBAL_ADMINISTRATOR_ROLE, GraphClient, RULE_LIST_MAX, secretCredential, type FetchLike } from "@cyreva/m365";
import { FAKE_PERMISSIONS, FakeGraph, type FakeSignInEvent, type FakeTenant } from "@cyreva/m365/testing";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { pollAccounts, type DetectDeps, type DetectLimits } from "../src/detect.ts";
import { PgStore, batchJson, storable, withoutFreeText, type SignalBatch } from "../src/store.ts";
import { syncIntegration } from "../src/worker.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_detect_${process.pid}_${Date.now()}`;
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

function graph(fetch: FetchLike = fake.fetch, over: Record<string, unknown> = {}): GraphClient {
  return new GraphClient({
    clientId: "11111111-2222-3333-4444-555555555555",
    credential: secretCredential(SECRET),
    fetch,
    sleep: async () => {},
    ...over,
  });
}
function deps(limits: Partial<DetectLimits> = {}, over: Partial<DetectDeps> = {}): DetectDeps {
  return {
    store,
    graph: graph(),
    log: (level, message, fields = {}) => logs.push({ level, message, fields }),
    limits,
    apps: new Map(),
    ...over,
  };
}

interface Fixture {
  clinic: string;
  tenant: string;
  integration: string;
  t: FakeTenant;
  /** Directory ids. */
  sara: string;
  omar: string;
  boss: string;
  /** Directory id by name, for every account of the clinic. */
  dir: Record<string, string>;
  /** identity_accounts row id by name. */
  account: Record<string, string>;
}

/**
 * A clinic linked to its own fake tenant, synced once, monitored for 30 days
 * (so the tests' sign-ins of the last hours are inside what is read), with
 * every reading due now. `boss` is a Global Administrator; the others are staff.
 */
async function linkedClinic(extra: string[] = []): Promise<Fixture> {
  const n = randomUUID().slice(0, 8);
  const clinic = await id("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [prov, n]);
  const tenant = randomUUID();
  const names = ["sara", "omar", "boss", ...extra];
  const dir = Object.fromEntries(names.map((name) => [name, randomUUID()]));
  const f: Fixture = { clinic, tenant, integration: "", t: undefined as unknown as FakeTenant, sara: dir.sara!, omar: dir.omar!, boss: dir.boss!, dir, account: {} };
  for (const name of names) {
    await q("insert into users (clinic_id, email, display_name, role) values ($1, $2, $2, $3)", [clinic, `${name}@${n}.test`, name === "boss" ? "manager" : "staff"]);
  }
  f.integration = await id(
    `insert into integrations (clinic_id, kind, tenant_id, status, consented_at, verified_at)
     values ($1, 'microsoft365', $2, 'connected', now(), now()) returning id`,
    [clinic, tenant],
  );
  f.t = fake.addTenant(tenant, {
    users: names.map((name) => ({ id: dir[name]!, userPrincipalName: `${name}@${n}.test` })),
    roles: new Map([[GLOBAL_ADMINISTRATOR_ROLE, [f.boss]]]),
    domains: [{ id: `${n}.test`, isVerified: true }],
  });
  const link = (await store.integrations()).find((i) => i.integrationId === f.integration)!;
  expect(await syncIntegration({ store, graph: graph(), enforce: false, log: () => {}, sleep: async () => {} }, link)).toBe(true);
  for (const name of names) {
    f.account[name] = await id("select id from identity_accounts where clinic_id = $1 and external_id = $2", [clinic, dir[name]]);
  }
  // Create the cursor, then put every clinic of earlier tests out of the way.
  await store.accountPollsDue(100, 25);
  await q("update account_signal_cursors set claimed_until = null, next_poll_at = now() + interval '1 day' where integration_id <> $1", [f.integration]);
  // Monitoring began a month ago and the cursor stands an hour back: nothing from before monitoring is ever asked for.
  await q("update account_signal_cursors set signins_start = now() - interval '30 days', signins_after = now() - interval '1 hour' where integration_id = $1", [f.integration]);
  await makeDue(f);
  fake.calls.length = 0;
  logs = [];
  return f;
}
/** Makes the clinic, and each of its four readings, due now. */
const makeDue = (f: Fixture) =>
  q(
    `update account_signal_cursors set claimed_until = null, next_poll_at = now(), signins_next_at = now(), risk_next_at = now(),
            rules_next_at = now(), grants_next_at = now() where integration_id = $1`,
    [f.integration],
  );
/** Makes the clinic due as the schedule would after one interval: only the readings whose own time has come are named. */
const intervalPassed = (f: Fixture) =>
  q(
    `update account_signal_cursors
     set claimed_until = null, next_poll_at = now(),
         signins_next_at = signins_next_at - interval '300 seconds', risk_next_at = risk_next_at - interval '300 seconds',
         rules_next_at = rules_next_at - interval '300 seconds', grants_next_at = grants_next_at - interval '300 seconds'
     where integration_id = $1`,
    [f.integration],
  );
interface Cursor {
  signins: string;
  risk: string;
  rules: string;
  grants: string;
  after: Date;
  caught: boolean;
  failures: number;
  sf: number;
  kf: number;
  rf: number;
  gf: number;
  wait: number;
  sw: number;
  rw: number;
  gw: number;
  partial: number;
  gap: boolean;
  last_error: string | null;
  signins_error: string | null;
  grants_error: string | null;
  polled: boolean;
}
const cursor = async (f: Fixture) =>
  (
    await q<Cursor>(
      `select signins_state as signins, risk_state as risk, rules_state as rules, grants_state as grants, signins_after as after,
              signins_caught_up as caught, failures, signins_failures as sf, risk_failures as kf, rules_failures as rf, grants_failures as gf,
              round(extract(epoch from next_poll_at - now()))::int as wait,
              round(extract(epoch from signins_next_at - now()))::int as sw,
              round(extract(epoch from rules_next_at - now()))::int as rw,
              round(extract(epoch from grants_next_at - now()))::int as gw,
              rules_partial as partial, signins_gap_at is not null as gap, last_error, signins_error, grants_error,
              last_poll_at is not null as polled
       from account_signal_cursors where integration_id = $1`,
      [f.integration],
    )
  )[0]!;
interface AlertRow {
  kind: string;
  severity: string;
  account_id: string;
  detail: Record<string, string>;
  report_count: number;
  action: string | null;
}
/** The clinic's alerts, with what the fixed rule would ask for each (null: recorded only). */
const alerts = (f: Fixture) =>
  q<AlertRow>(
    `select kind, severity, account_id, detail, report_count, alert_response_action(kind, severity) as action
     from alerts where clinic_id = $1 order by kind collate "C", severity collate "C", id`,
    [f.clinic],
  );
const of = async (f: Fixture, name: string) => (await alerts(f)).filter((a) => a.account_id === f.account[name]);
const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
let n = 0;
const event = (userId: string, m: number, over: Partial<FakeSignInEvent> = {}): FakeSignInEvent => ({
  id: `e-${++n}-${randomUUID().slice(0, 8)}`,
  userId,
  createdDateTime: minutesAgo(m),
  countryOrRegion: "CA",
  city: "Winnipeg",
  ...over,
});
const HIGH = { riskLevelDuringSignIn: "high", riskState: "atRisk" } as const;
const signInCalls = () => fake.calls.filter((c) => c.path.endsWith("/auditLogs/signIns"));
const ruleCalls = () => fake.calls.filter((c) => c.path.includes("/messageRules"));
const userOf = (path: string) => /users\/([0-9a-f-]{36})/.exec(path)![1]!;
/** Gives an account a month of sign-ins from one country: its history is established. */
const history = (f: Fixture, name: string, country = "CA") =>
  q(
    `insert into account_signin_countries (account_id, clinic_id, country, first_seen_at, last_seen_at)
     values ($1, $2, $3, now() - interval '30 days', now() - interval '1 day')`,
    [f.account[name], f.clinic, country],
  );
const audits = (f: Fixture, event: string) => q<{ detail: Record<string, unknown> }>("select detail from audit_log where clinic_id = $1 and event = $2 order by seq", [f.clinic, event]);
/** One poll of this clinic with everything due. */
async function poll(f: Fixture, limits: Partial<DetectLimits> = {}, over: Partial<DetectDeps> = {}) {
  await makeDue(f);
  fake.calls.length = 0;
  logs = [];
  const out = await pollAccounts(deps(limits, over));
  return out.find((r) => r.clinicId === f.clinic)!;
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
  await setup.end();
  pool = new pg.Pool({ connectionString: url.toString(), max: 6 });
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

describe("one clinic, read end to end", () => {
  it("raises each kind of alert from what the tenant holds, at the severity the policy gives it, and none for the ordinary things beside them", async () => {
    const f = await linkedClinic(["lena", "noor", "ines"]);
    const spBad = randomUUID();
    const spGood = randomUUID();
    const spOwn = randomUUID();
    f.t.servicePrincipals = [
      { id: spBad, appId: randomUUID(), appDisplayName: "PRIVATE-APP-NAME" },
      { id: spGood, appId: randomUUID(), appDisplayName: "Dictation Pro", verifiedPublisherId: "1234567" },
      { id: spOwn, appId: randomUUID(), appDisplayName: "Clinic scan-to-OneDrive", appOwnerOrganizationId: f.tenant },
    ];
    // What was there before detection started: read once, reported at medium at most.
    f.t.inboxRules.set(f.omar, [{ id: "old", displayName: "To my accountant", actions: { forwardTo: ["books@accountant.example"] } }]);
    f.t.permissionGrants = [{ id: "g-old", clientId: spGood, consentType: "Principal", principalId: f.omar, scope: "Mail.Read" }];
    await history(f, "ines");
    expect((await pollAccounts(deps())).map((r) => r.outcome)).toEqual(["stored"]);
    expect((await alerts(f)).map((a) => [a.kind, a.severity, a.detail.baseline])).toEqual([["account.inbox_rule", "medium", "true"]]);
    expect(await cursor(f)).toMatchObject({ signins: "ok", risk: "ok", rules: "ok", grants: "ok", failures: 0, sf: 0, kf: 0, rf: 0, gf: 0, last_error: null });

    // Now one signal per account, each alone.
    f.t.signIns = [
      event(f.sara, 8),
      event(f.sara, 7, { errorCode: 50126, countryOrRegion: "RU", ...HIGH }),
      // Sara: Microsoft itself rates the sign-in high.
      event(f.sara, 5, { countryOrRegion: "RU", city: "PRIVATE-CITY", ...HIGH }),
      event(f.boss, 6),
      event(f.boss, 4, { riskLevelDuringSignIn: "low", riskState: "atRisk" }),
      // Ines: at home, and from another country 20 minutes later.
      event(f.dir.ines!, 30),
      event(f.dir.ines!, 10, { countryOrRegion: "BR" }),
    ];
    // Omar: a rule that hides the warnings. Beside it, ordinary filing.
    f.t.inboxRules.set(f.omar, [
      { id: "old", displayName: "To my accountant", actions: { forwardTo: ["books@accountant.example"] } },
      { id: "r2", displayName: ".", conditions: { subjectContains: ["Security alert", "PRIVATE-CONDITION"] }, actions: { delete: true } },
      { id: "r3", displayName: "Newsletters", conditions: { senderContains: ["news@"] }, actions: { moveToFolder: "AAMkfolder" } },
      { id: "r4", displayName: "To reception", actions: { forwardTo: [`boss@${f.t.domains[0]!.id}`] } },
    ]);
    // Lena: a new redirect to an outside address.
    f.t.inboxRules.set(f.dir.lena!, [{ id: "r1", displayName: "PRIVATE-RULE-NAME", actions: { redirectTo: ["drop@evil.example"] } }]);
    // Noor: consents to an unverified application for her mail; and, beside it, to a verified one and to the clinic's own.
    f.t.permissionGrants.push(
      { id: "g-new", clientId: spBad, consentType: "Principal", principalId: f.dir.noor!, scope: "Mail.ReadWrite offline_access" },
      { id: "g-verified", clientId: spGood, consentType: "Principal", principalId: f.dir.noor!, scope: "Files.Read.All" },
      { id: "g-own", clientId: spOwn, consentType: "Principal", principalId: f.dir.noor!, scope: "Files.ReadWrite User.Read" },
      { id: "g-profile", clientId: spBad, consentType: "Principal", principalId: f.omar, scope: "User.Read" },
      { id: "g-tenant", clientId: spBad, consentType: "AllPrincipals", scope: "Mail.Read" },
    );
    expect(await poll(f)).toEqual({ clinicId: f.clinic, outcome: "stored", code: "" });
    const line = [...logs];

    // Acts alone: Microsoft's verdict, and the hiding rule.
    expect((await of(f, "sara")).map((a) => [a.kind, a.severity, a.action])).toEqual([["account.risky_signin", "high", "account.revoke_sessions"]]);
    expect((await of(f, "sara"))[0]!.detail).toMatchObject({ country: "RU", city: "PRIVATE-CITY", risk_level: "high", risk_state: "atRisk" });
    expect((await of(f, "omar")).map((a) => [a.kind, a.severity, a.action, a.detail])).toEqual([
      ["account.inbox_rule", "high", "account.revoke_sessions", { rule_name: ".", actions: "delete", matched_words: "security alert", baseline: "false" }],
      ["account.inbox_rule", "medium", null, { rule_name: "To my accountant", actions: "forward", forward_domains: "accountant.example", baseline: "true" }],
    ]);
    // Recorded at medium, nothing asked for: a forward outside, a consent, impossible travel.
    expect((await of(f, "lena")).map((a) => [a.kind, a.severity, a.action, a.detail])).toEqual([
      ["account.inbox_rule", "medium", null, { rule_name: "PRIVATE-RULE-NAME", actions: "redirect", forward_domains: "evil.example", baseline: "false" }],
    ]);
    const noor = await of(f, "noor");
    expect(noor.map((a) => [a.kind, a.severity, a.action])).toEqual([["account.app_consent", "medium", null]]);
    expect(noor[0]!.detail).toMatchObject({ app_name: "PRIVATE-APP-NAME", scopes: "Mail.ReadWrite offline_access", consent_type: "Principal", baseline: "false" });
    const ines = await of(f, "ines");
    expect(ines.map((a) => [a.kind, a.severity, a.action])).toEqual([["account.impossible_travel", "medium", null]]);
    expect(ines[0]!.detail).toMatchObject({ country: "BR", other_country: "CA" });
    // The administrator's low-risk sign-in: nothing.
    expect(await of(f, "boss")).toEqual([]);

    // Reading only: no request that could change anything, and no message was asked for.
    expect(fake.writes()).toEqual([]);
    expect(fake.calls.filter((c) => c.host === "graph.microsoft.com").every((c) => c.method === "GET")).toBe(true);
    expect(fake.calls.some((c) => /\/messages|\/attachments|\$value|\/drive/.test(c.path))).toBe(false);
    // Logs: the clinic, counts and states. Nothing the tenant wrote; no account.
    const text = JSON.stringify(line);
    expect(text).not.toMatch(/PRIVATE|evil\.example|accountant|203\.0\.113|@/);
    for (const who of [...Object.values(f.dir), ...Object.values(f.account)]) expect(text).not.toContain(who);
    expect(text).not.toContain(SECRET);
    expect(line).toHaveLength(1);
    expect(line[0]).toMatchObject({
      level: "info",
      message: "account signals stored",
      fields: { clinic: f.clinic, alerts_new: 5, failed: 0, gap: false, signins_state: "ok", risk_state: "ok", rules_state: "ok", grants_state: "ok" },
    });
    // The audit log has the alerts by id and kind, not their detail.
    const audit = JSON.stringify(await q("select detail from audit_log where clinic_id = $1", [f.clinic]));
    expect(audit).not.toMatch(/PRIVATE|evil\.example|accountant/);

    // Read again with nothing new: nothing more.
    await poll(f);
    expect(await alerts(f)).toHaveLength(6);
  });

  it("the ordinary life of a clinic does NOT act: travel, a VPN that Microsoft rates medium, filing rules, verification codes marked as read, a forward to a partner clinic, the clinic's own app, a verified app", async () => {
    const f = await linkedClinic(["lena", "noor", "ines", "vera"]);
    const spOwn = randomUUID();
    const spCommon = randomUUID();
    f.t.servicePrincipals = [
      { id: spOwn, appId: randomUUID(), appDisplayName: "Clinic scan-to-OneDrive", appOwnerOrganizationId: f.tenant },
      { id: spCommon, appId: randomUUID(), appDisplayName: "Video Meetings", verifiedPublisherId: "7654321" },
    ];
    for (const name of ["sara", "omar", "vera"]) await history(f, name);
    expect(await poll(f)).toMatchObject({ outcome: "stored", code: "" });
    expect(await alerts(f)).toEqual([]);

    f.t.signIns = [
      // Sara travels: home this morning, France five hours later, more from there, and a day of work.
      event(f.sara, 170),
      event(f.sara, 20, { countryOrRegion: "FR", city: "Lyon" }),
      event(f.sara, 10, { countryOrRegion: "FR", city: "Lyon" }),
      // Omar's VPN: on and off within the hour, exit in the Netherlands. Microsoft rates the first sign-in
      // from there medium (an unfamiliar location): ONE sign-in that two rules notice. Reviewer scenarios N1 and X1.
      event(f.omar, 50),
      event(f.omar, 40, { countryOrRegion: "NL", riskLevelDuringSignIn: "medium", riskState: "atRisk" }),
      event(f.omar, 30),
      event(f.omar, 25, { countryOrRegion: "NL" }),
      // Vera's VPN, reviewer scenario A1a: two apps sign in from the exit country, two records of one session,
      // and Microsoft rates the SECOND of them medium, not the first. (Early in the day, so that the reading
      // by the cursor reaches both records in the first poll, in their order.)
      event(f.dir.vera!, 120),
      event(f.dir.vera!, 100, { countryOrRegion: "NL" }),
      event(f.dir.vera!, 98, { countryOrRegion: "NL", riskLevelDuringSignIn: "medium", riskState: "atRisk" }),
      // Lena started last week: her phone's carrier address maps to the US. No history yet, so only learned.
      event(f.dir.lena!, 45),
      event(f.dir.lena!, 15, { countryOrRegion: "US", appDisplayName: "Outlook Mobile" }),
      // Sign-ins Microsoft looked at and cleared, or rates low.
      event(f.dir.noor!, 12, { riskLevelDuringSignIn: "high", riskState: "remediated" }),
      event(f.dir.noor!, 11, { riskLevelDuringSignIn: "low", riskState: "atRisk" }),
      event(f.dir.noor!, 9, { riskLevelDuringSignIn: "high", riskState: "confirmedSafe" }),
    ];
    f.t.inboxRules.set(f.sara, [
      { id: "n1", displayName: "Newsletters", conditions: { senderContains: ["news@", "digest"] }, actions: { moveToFolder: "AAMkNews" } },
      // Reviewer scenarios A1 and A2.
      { id: "n2", displayName: "Covid", conditions: { subjectContains: ["Coronavirus update"] }, actions: { moveToFolder: "AAMkCovid" } },
      { id: "n3", displayName: "IT", conditions: { senderContains: ["helpdesk@it-provider.example"] }, actions: { moveToFolder: "AAMkIT" } },
      { id: "n4", displayName: "Junk", conditions: { subjectContains: ["antivirus renewal", "social security"] }, actions: { delete: true } },
      { id: "n5", displayName: "Read", conditions: { subjectContains: ["password"] }, actions: { markAsRead: true } },
      { id: "n6", displayName: "Front desk", actions: { forwardTo: [`boss@${f.t.domains[0]!.id}`] } },
      // Reviewer scenario N9: one-time codes filed into a folder and marked as read, as Outlook offers.
      { id: "n7", displayName: "Codes", conditions: { subjectContains: ["Your verification code"] }, actions: { moveToFolder: "AAMkCodes", markAsRead: true } },
    ]);
    // Reviewer scenario B1: "from this sender: delete", for a museum's newsletter and a vendor whose name holds a word of our list.
    f.t.inboxRules.set(f.dir.noor!, [
      { id: "m1", displayName: "Museum newsletter", conditions: { fromAddresses: [{ name: "Museum of Fine Arts", address: "newsletter@mfa.org" }] }, actions: { delete: true } },
      { id: "m2", displayName: "Vendor", conditions: { fromAddresses: [{ name: "Acme 2FA app offers", address: "offers@acme.example" }] }, actions: { delete: true } },
    ]);
    // Reviewer scenario B: Ines forwards invoices to the partner clinic's accountant...
    f.t.inboxRules.set(f.dir.ines!, [{ id: "p1", displayName: "Invoices", conditions: { subjectContains: ["invoice"] }, actions: { forwardTo: ["books@partner-clinic.example"] } }]);
    f.t.permissionGrants = [
      // Reviewer scenario D: the clinic's own application, and a common verified one.
      { id: "g-own", clientId: spOwn, consentType: "Principal", principalId: f.dir.ines!, scope: "Files.ReadWrite User.Read" },
      { id: "g-common", clientId: spCommon, consentType: "Principal", principalId: f.dir.ines!, scope: "Mail.Read Files.Read.All" },
    ];
    expect(await poll(f)).toMatchObject({ outcome: "stored", code: "" });
    // ...and later renames the rule and adds a colleague: the same rule, nothing more.
    f.t.inboxRules.set(f.dir.ines!, [
      { id: "p1", displayName: "Invoices and statements", conditions: { subjectContains: ["invoice", "statement"] }, actions: { forwardTo: ["books@partner-clinic.example", `sara@${f.t.domains[0]!.id}`] } },
    ]);
    expect(await poll(f)).toMatchObject({ outcome: "stored", code: "" });
    expect(await of(f, "ines")).toHaveLength(1);
    // Then a second person at the same partner.
    f.t.inboxRules.set(f.dir.ines!, [
      {
        id: "p1",
        displayName: "Invoices and statements",
        conditions: { subjectContains: ["invoice", "statement"] },
        actions: { forwardTo: ["books@partner-clinic.example", "payroll@partner-clinic.example", `sara@${f.t.domains[0]!.id}`] },
      },
    ]);
    expect(await poll(f)).toMatchObject({ outcome: "stored", code: "" });

    const got = await alerts(f);
    // Not one of them leads to an action.
    expect(got.filter((a) => a.action !== null)).toEqual([]);
    // Nothing at all for the traveller, the new starter, the cleared sign-ins, the filing rules or either application.
    for (const name of ["lena", "noor", "boss"]) expect(await of(f, name), name).toEqual([]);
    // The rule that marks verification codes as read is on record at medium; the traveller's sign-ins and her other rules are nothing.
    expect((await of(f, "sara")).map((a) => [a.kind, a.severity, a.detail.actions, a.detail.matched_words])).toEqual([["account.inbox_rule", "medium", "mark_read,move", "verification code"]]);
    // The VPN sign-in is on record twice, at medium, and the two records of one sign-in do not make each other high.
    expect((await of(f, "omar")).map((a) => [a.kind, a.severity, a.report_count, a.detail.country, a.detail.correlated_with])).toEqual([
      ["account.impossible_travel", "medium", 1, "NL", undefined],
      ["account.risky_signin", "medium", 1, "NL", undefined],
    ]);
    // The same when the verdict is on another record of the session than the one the travel alert came from.
    expect((await of(f, "vera")).map((a) => [a.kind, a.severity, a.report_count, a.detail.country, a.detail.correlated_with])).toEqual([
      ["account.impossible_travel", "medium", 1, "NL", undefined],
      ["account.risky_signin", "medium", 1, "NL", undefined],
    ]);
    // The partner forward is on record at medium, and again when a second person at the partner is added
    // (another place for the mail to go); the rename and the colleague are nothing.
    expect((await of(f, "ines")).map((a) => [a.kind, a.severity, a.report_count, a.detail.forward_domains])).toEqual([
      ["account.inbox_rule", "medium", 1, "partner-clinic.example"],
      ["account.inbox_rule", "medium", 1, "partner-clinic.example"],
    ]);
  });

  it("two different kinds for one account within a day act: impossible travel and then a new forward outside", async () => {
    const f = await linkedClinic();
    await history(f, "sara");
    await poll(f);
    f.t.signIns = [event(f.sara, 40), event(f.sara, 10, { countryOrRegion: "RU" })];
    await poll(f);
    expect((await of(f, "sara")).map((a) => [a.kind, a.severity, a.action])).toEqual([["account.impossible_travel", "medium", null]]);
    f.t.inboxRules.set(f.sara, [{ id: "r", displayName: "x", actions: { forwardTo: ["drop@evil.example"] } }]);
    await poll(f);
    const got = await of(f, "sara");
    expect(got.map((a) => [a.kind, a.severity, a.action])).toEqual([
      ["account.impossible_travel", "medium", null],
      ["account.inbox_rule", "high", "account.revoke_sessions"],
    ]);
    expect(got[1]!.detail).toMatchObject({ correlated_with: "account.impossible_travel", forward_domains: "evil.example" });
    // The other account of the clinic is untouched by it.
    expect(await of(f, "omar")).toEqual([]);
  });

  it("the tenant's administrators are read at every poll and marked before anything is judged", async () => {
    const f = await linkedClinic();
    await pollAccounts(deps());
    // Sara is made a Global Administrator in the tenant; the directory sync has not run since.
    f.t.roles = new Map([[GLOBAL_ADMINISTRATOR_ROLE, [f.boss, f.sara]]]);
    f.t.signIns = [event(f.sara, 3, HIGH)];
    await poll(f);
    expect((await q<{ is_admin: boolean }>("select is_admin from identity_accounts where id = $1", [f.account.sara]))[0]!.is_admin).toBe(true);
    expect((await alerts(f)).map((a) => a.kind)).toEqual(["account.risky_signin"]);
  });

  it("when the administrators cannot be read, nothing is read or stored, and the poll backs off", async () => {
    const f = await linkedClinic();
    f.t.signIns = [event(f.sara, 3, HIGH)];
    fake.intercept = (call) => (call.path.includes("/directoryRoles") ? { status: 500 } : undefined);
    const out = await pollAccounts(deps({}, { graph: graph(fake.fetch, { maxRetries: 0 }) }));
    expect(out).toEqual([{ clinicId: f.clinic, outcome: "failed", code: "http_500" }]);
    expect(signInCalls()).toEqual([]);
    expect(await alerts(f)).toEqual([]);
    const k = await cursor(f);
    expect(k.failures).toBe(1);
    expect(k.wait).toBeGreaterThan(250);
    expect(k.last_error).toMatch(/administrators could not be read/);
  });
});

describe("hostile or broken text", () => {
  it("a rule or application name ending in half an emoji does not stop detection: it is cleaned, and every signal of the poll is stored", async () => {
    // Reviewer finding 1 (harness s1): first poll stored, then the intruder renames a rule.
    const f = await linkedClinic(["lena"]);
    const sp = randomUUID();
    f.t.servicePrincipals = [{ id: sp, appId: randomUUID(), appDisplayName: "b".repeat(255) + "\u{1F600}" }];
    expect(await poll(f)).toMatchObject({ outcome: "stored" });
    f.t.inboxRules.set(f.sara, [
      { id: "split", displayName: "a".repeat(255) + "\u{1F600}", actions: { forwardTo: ["x@evil.example"] } },
      { id: "lone", displayName: "Invoices \ud83d", actions: { redirectTo: ["y@evil.example"] } },
    ]);
    f.t.permissionGrants = [{ id: "g", clientId: sp, consentType: "Principal", principalId: f.dir.lena!, scope: "Mail.Read" }];
    f.t.signIns = [
      event(f.omar, 4, { riskState: "confirmedCompromised", city: "Win\ud83d", appDisplayName: "\udc00" }),
      // A value from a closed list that is not one of ours and is broken as well.
      event(f.sara, 3, { riskLevelDuringSignIn: "hi\ud83d", riskState: "at\udc00" }),
    ];
    for (let i = 0; i < 3; i++) {
      expect(await poll(f), String(i)).toEqual({ clinicId: f.clinic, outcome: "stored", code: "" });
      expect(await cursor(f)).toMatchObject({ failures: 0, last_error: null, signins: "ok", rules: "ok", grants: "ok", sf: 0, rf: 0, gf: 0 });
    }
    // Omar's critical sign-in was reported, with the broken half replaced.
    const omar = await of(f, "omar");
    expect(omar.map((a) => [a.kind, a.severity, a.action])).toEqual([["account.risky_signin", "critical", "account.revoke_sessions"]]);
    expect(omar[0]!.detail).toMatchObject({ city: "Win?", app: "?" });
    // So were the intruder's own rules, under names cut on a whole character, and the consent.
    expect((await of(f, "sara")).map((a) => a.detail.rule_name).sort()).toEqual(["Invoices ?", "a".repeat(255)]);
    expect((await of(f, "lena")).map((a) => [a.kind, a.detail.app_name])).toEqual([["account.app_consent", "b".repeat(255)]]);
    expect(await audits(f, "account_signals.rejected")).toEqual([]);
  });

  it("the store never sends text Postgres cannot take, and stores the facts alone if a value is refused all the same", async () => {
    expect(storable("a\ud83d")).toBe("a?");
    expect(storable("\u0000x\udc00\u{1F600}y\ud83d\ud83dz")).toBe("?x?\u{1F600}y??z");
    const f = await linkedClinic();
    await poll(f);
    const fp = "ab".repeat(32);
    const batch = (name: string): SignalBatch => ({
      admins: [],
      rules: {
        state: "ok",
        attempted: [f.sara],
        read: [f.sara],
        partial: [],
        rows: [{ account: f.sara, fingerprint: fp, name, actions: "forward", forward_domains: "evil.example", matched_words: null, oversize: null, all_mail: null }],
      },
      signins: { state: "ok", complete: true, from: new Date().toISOString(), rows: [{ id: "s-1", account: f.omar, at: minutesAgo(2), country: "CA", city: "\ud83d", ip: "", app: "x\u0000", risk_level: "hi\udc00", risk_state: "confirmedCompromised" }] },
    });
    // Every string of the document is made storable, whichever member it is.
    const text = batchJson(batch("N \ud83d"));
    expect(text).not.toMatch(/\\ud83d|\\udc00|\\u0000/i);
    expect(JSON.parse(text).rules.rows[0].name).toBe("N ?");
    expect(JSON.parse(text).signins.rows[0]).toMatchObject({ city: "?", app: "x?", risk_level: "hi?" });
    expect(withoutFreeText(batch("N")).rules!.rows[0]).toMatchObject({ name: "", actions: "forward", forward_domains: "evil.example" });
    expect(withoutFreeText(batch("N")).signins!.rows[0]).toMatchObject({ city: "", app: "", risk_state: "confirmedCompromised" });

    // A database that refuses the document the way Postgres refuses bad text (class 22), once.
    const sent: string[] = [];
    const refusing = {
      connect: async () => {
        const client = await pool.connect();
        return new Proxy(client, {
          get(target, key) {
            if (key === "query") {
              return (sql: string, params?: unknown[]) => {
                if (typeof sql === "string" && sql.includes("connector_account_signals")) {
                  sent.push(String(params![2]));
                  if (sent.length === 1) return Promise.reject(Object.assign(new Error("invalid input syntax for type json"), { code: "22P02" }));
                }
                return target.query(sql, params);
              };
            }
            const value = Reflect.get(target, key, target) as unknown;
            return typeof value === "function" ? (value as (...a: unknown[]) => unknown).bind(target) : value;
          },
        });
      },
    } as unknown as pg.Pool;
    await makeDue(f);
    const due = (await store.accountPollsDue(100, 25)).find((p) => p.integrationId === f.integration)!;
    const counts = await new PgStore(refusing).accountSignals(due, batch("TENANT-TEXT"));
    expect(counts).toMatchObject({ alerts_new: 2 });
    expect(sent).toHaveLength(2);
    expect(sent[0]).toContain("TENANT-TEXT");
    expect(sent[1]).not.toContain("TENANT-TEXT");
    // The facts are there; only the name is missing.
    expect((await of(f, "sara")).map((a) => a.detail)).toEqual([{ actions: "forward", forward_domains: "evil.example", baseline: "false" }]);
    expect((await of(f, "omar")).map((a) => a.severity)).toEqual(["critical"]);
    // Any other refusal is not swallowed.
    const failing = { connect: async () => Promise.reject(Object.assign(new Error("down"), { code: "57P01" })) } as unknown as pg.Pool;
    await expect(new PgStore(failing).accountSignals(due, batch("x"))).rejects.toMatchObject({ code: "57P01" });
  });
});

describe("sign-ins: what is read, and read again", () => {
  it("a verdict Microsoft writes after the sign-in was first read is still judged", async () => {
    // Reviewer scenario F: read at no risk, then rated on the same record.
    const f = await linkedClinic();
    const e = event(f.sara, 3);
    f.t.signIns = [e];
    await poll(f);
    expect(await alerts(f)).toEqual([]);
    e.riskLevelDuringSignIn = "high";
    e.riskState = "confirmedCompromised";
    await poll(f);
    expect((await of(f, "sara")).map((a) => [a.kind, a.severity, a.report_count])).toEqual([["account.risky_signin", "critical", 1]]);
    // Read a third time: judged already.
    await poll(f);
    expect((await of(f, "sara")).map((a) => a.report_count)).toEqual([1]);

    // A sign-in that is well behind the cursor's own overlap when its verdict arrives: the reading of risky sign-ins finds it.
    const g = await linkedClinic();
    const old = event(g.omar, 170);
    g.t.signIns = [old, event(g.sara, 1)];
    await poll(g);
    expect(await alerts(g)).toEqual([]);
    Object.assign(old, HIGH);
    await poll(g);
    const asked = signInCalls().map((c) => c.query.get("$filter")!);
    const cursorReading = asked.find((x) => !x.includes("riskState"))!;
    // The cursor's reading starts two hours behind the newest sign-in read: after the old one.
    expect(Date.parse(/ge (\S+)/.exec(cursorReading)![1]!)).toBeGreaterThan(Date.parse(old.createdDateTime));
    const riskReading = asked.find((x) => x.includes("riskState eq 'atRisk' or riskState eq 'confirmedCompromised'"))!;
    expect(Math.abs(Date.now() - Date.parse(/ge (\S+)/.exec(riskReading)![1]!) - 48 * 3600_000)).toBeLessThan(120_000);
    expect((await of(g, "omar")).map((a) => [a.kind, a.severity])).toEqual([["account.risky_signin", "high"]]);
  });

  it("a sign-in written to the log late is read: each reading reaches two hours back, and nothing is judged twice", async () => {
    // Reviewer scenario G.
    const f = await linkedClinic();
    await history(f, "sara");
    f.t.signIns = [event(f.omar, 1), event(f.sara, 40)];
    await poll(f);
    const stood = (await cursor(f)).after;
    // A sign-in from 15 minutes ago, from another country, appears in the log only now.
    const late = event(f.sara, 15, { countryOrRegion: "RU" });
    f.t.signIns.push(late);
    await poll(f);
    const from = Date.parse(/ge (\S+)/.exec(signInCalls().map((c) => c.query.get("$filter")!).find((x) => !x.includes("riskState"))!)![1]!);
    expect(stood.getTime() - from).toBe(2 * 3600_000);
    expect((await of(f, "sara")).map((a) => [a.kind, a.detail.country])).toEqual([["account.impossible_travel", "RU"]]);
    expect((await q("select 1 from account_signins_seen where integration_id = $1", [f.integration]))).toHaveLength(3);
    await poll(f);
    expect((await of(f, "sara")).map((a) => a.report_count)).toEqual([1]);
  });

  it("after an outage the whole stretch is read, a few pages a poll; beyond seven days the gap is recorded, never silent", async () => {
    // Reviewer scenario H: three days of failed polls. The cursor did not move.
    const f = await linkedClinic();
    await q("update account_signal_cursors set signins_after = now() - interval '3 days' where integration_id = $1", [f.integration]);
    // 60 hours old: outside the reading of risky sign-ins (48 hours), so only the cursor's reading can find it.
    f.t.signIns = [event(f.sara, 60 * 60, { countryOrRegion: "RU", riskState: "confirmedCompromised" }), event(f.omar, 50 * 60), event(f.omar, 30 * 60), event(f.sara, 5)];
    // One page (two rows) a poll: the reading is bounded, is not at its end, and comes back within half a minute.
    expect(await poll(f, { signInPages: 1 })).toMatchObject({ outcome: "stored", code: "" });
    const first = Date.parse(/ge (\S+)/.exec(signInCalls().map((c) => c.query.get("$filter")!).find((x) => !x.includes("riskState"))!)![1]!);
    expect(Math.abs(Date.now() - first - (72 + 2) * 3600_000)).toBeLessThan(120_000);
    expect((await of(f, "sara")).map((a) => [a.kind, a.severity])).toEqual([["account.risky_signin", "critical"]]);
    let k = await cursor(f);
    expect(k).toMatchObject({ caught: false, gap: false, signins: "ok" });
    expect(k.sw).toBeLessThanOrEqual(30);
    for (let i = 0; i < 3 && !(await cursor(f)).caught; i++) await poll(f, { signInPages: 1 });
    k = await cursor(f);
    expect(k).toMatchObject({ caught: true, gap: false });
    expect(k.after.toISOString()).toBe(f.t.signIns[3]!.createdDateTime);
    expect(await audits(f, "account_signals.gap")).toEqual([]);

    // Ten days behind: more than is read back. The reading starts seven days ago and the rest is on record as not read.
    const stood = (await q<{ t: Date }>("update account_signal_cursors set signins_after = now() - interval '10 days' where integration_id = $1 returning signins_after as t", [f.integration]))[0]!.t;
    expect(await poll(f)).toMatchObject({ outcome: "stored" });
    const second = Date.parse(/ge (\S+)/.exec(signInCalls().map((c) => c.query.get("$filter")!).find((x) => !x.includes("riskState"))!)![1]!);
    expect(Math.abs(Date.now() - second - 7 * 86400_000)).toBeLessThan(120_000);
    const gap = (await q<{ from: Date; to: Date; at: Date | null }>("select signins_gap_from as from, signins_gap_to as to, signins_gap_at as at from account_signal_cursors where integration_id = $1", [f.integration]))[0]!;
    expect(gap.from.getTime()).toBe(stood.getTime());
    expect(gap.to.getTime()).toBe(second);
    expect(gap.at).not.toBeNull();
    const entries = await audits(f, "account_signals.gap");
    expect(entries).toHaveLength(1);
    expect(entries[0]!.detail).toMatchObject({ integration_id: f.integration, signal: "signins" });
    expect(Number(entries[0]!.detail.seconds)).toBeGreaterThan(2.9 * 86400);
    expect(logs.at(-1)!.fields).toMatchObject({ gap: true });
    // Recorded once: the next reading has no gap.
    await poll(f);
    expect(await audits(f, "account_signals.gap")).toHaveLength(1);
  });
});

describe("inbox rules: read to the end, or said not to be", () => {
  it("rules beyond the first page are read; a mailbox whose list was cut is judged, not baselined, and reported as such", async () => {
    // Reviewer scenario I / s2-3. FakeGraph serves two rules a page.
    const f = await linkedClinic();
    const filing = (i: number) => ({ id: `f${i}`, displayName: `Filing ${i}`, conditions: { senderContains: [`list${i}@`] }, actions: { moveToFolder: "AAMkfolder" } });
    f.t.inboxRules.set(f.sara, [filing(0), filing(1)]);
    await poll(f);
    expect(await alerts(f)).toEqual([]);
    // An intruder keeps harmless rules ahead of the one that matters: it is on the third page.
    f.t.inboxRules.set(f.sara, [filing(0), filing(1), filing(2), filing(3), { id: "hide", displayName: ".", conditions: { bodyContains: ["phishing"] }, actions: { permanentDelete: true } }]);
    await poll(f);
    expect(ruleCalls().filter((c) => userOf(c.path) === f.sara).map((c) => c.query.get("$skiptoken"))).toEqual([null, "2", "4"]);
    expect((await of(f, "sara")).map((a) => [a.kind, a.severity, a.detail.actions, a.detail.baseline])).toEqual([["account.inbox_rule", "high", "permanent_delete", "false"]]);

    // A reading that stops at its page limit does not call the mailbox read.
    const g = await linkedClinic();
    g.t.inboxRules.set(g.omar, [filing(0), filing(1), { id: "fwd", displayName: "x", actions: { redirectTo: ["drop@evil.example"] } }]);
    expect(await poll(g, { rulePages: 1 })).toMatchObject({ outcome: "stored", code: "" });
    const state = async () =>
      (await q<{ baselined: boolean; partial: boolean; checked: boolean }>(
        "select rules_baselined_at is not null as baselined, rules_partial_at is not null as partial, rules_checked_at is not null as checked from account_signal_state where account_id = $1",
        [g.account.omar],
      ))[0];
    expect(await state()).toEqual({ baselined: false, partial: true, checked: true });
    expect(await cursor(g)).toMatchObject({ rules: "ok", partial: 1 });
    expect((await of(g, "omar")).map((a) => [a.kind, a.severity, a.action, a.detail])).toEqual([["account.inbox_rule", "medium", null, { oversize: "rules", baseline: "true" }]]);
    // The others were read to the end and are baselined.
    expect((await q("select 1 from account_signal_state where clinic_id = $1 and rules_baselined_at is not null", [g.clinic]))).toHaveLength(2);
    // Reported once, however often the mailbox is cut.
    await poll(g, { rulePages: 1 });
    expect(await of(g, "omar")).toHaveLength(1);
    expect(await state()).toEqual({ baselined: false, partial: true, checked: true });
    // Read to the end at last: baselined from now, and no longer counted as partial.
    await poll(g);
    expect(await state()).toEqual({ baselined: true, partial: false, checked: true });
    expect(await cursor(g)).toMatchObject({ partial: 0 });
    expect((await of(g, "omar")).map((a) => a.detail.actions ?? a.detail.oversize).sort()).toEqual(["redirect", "rules"]);
  });

  it("a rule with more recipients than are read is reported as too large to read fully; one in 65th place is simply found", async () => {
    const f = await linkedClinic();
    await poll(f);
    const own = f.t.domains[0]!.id;
    f.t.inboxRules.set(f.sara, [{ id: "wide", displayName: "wide", actions: { forwardTo: [...Array.from({ length: 64 }, (_, i) => `c${i}@${own}`), "drop@evil.example"] } }]);
    f.t.inboxRules.set(f.omar, [{ id: "huge", displayName: "huge", actions: { forwardTo: Array.from({ length: RULE_LIST_MAX + 1 }, (_, i) => `c${i}@${own}`) } }]);
    await poll(f);
    expect((await of(f, "sara")).map((a) => [a.severity, a.detail])).toEqual([["medium", { rule_name: "wide", actions: "forward", forward_domains: "evil.example", baseline: "false" }]]);
    // It keeps the action it is known to have: a recipient beyond the cut may be outside.
    expect((await of(f, "omar")).map((a) => [a.severity, a.action, a.detail])).toEqual([["medium", null, { rule_name: "huge", actions: "forward", oversize: "recipients", baseline: "false" }]]);
  });

  it("a hiding rule behind 50 other reportable rules is still judged: what can act alone is handed over first", async () => {
    // Reviewer scenario X2: 50 forwards to different outside domains, then the rule that deletes the warnings.
    const f = await linkedClinic();
    fake.pageSize = 100;
    await poll(f);
    f.t.inboxRules.set(f.sara, [
      ...Array.from({ length: 50 }, (_, i) => ({ id: `fwd${i}`, displayName: `f${i}`, actions: { forwardTo: [`drop@evil${i}.example`] } })),
      { id: "hide", displayName: ".", conditions: { subjectContains: ["phishing", "password reset"] }, actions: { delete: true } },
    ]);
    expect(await poll(f)).toMatchObject({ outcome: "stored", code: "" });
    const got = await of(f, "sara");
    expect(got.filter((a) => a.severity === "high").map((a) => [a.kind, a.action, a.detail.actions, a.detail.matched_words])).toEqual([
      ["account.inbox_rule", "account.revoke_sessions", "delete", "phishing,password reset"],
    ]);
    // More rules than are handed over: the mailbox is said not to be read to its end.
    expect(await cursor(f)).toMatchObject({ rules: "ok", partial: 1 });
  });

  it("an edit of an existing forward that adds or swaps a recipient at the same domain, or widens it to all mail, is a new alert", async () => {
    // Reviewer scenario N3: a shared mail provider's domain says nothing about who gets the mail.
    const f = await linkedClinic();
    await poll(f);
    f.t.inboxRules.set(f.omar, [{ id: "inv", displayName: "Invoices", conditions: { subjectContains: ["invoice"] }, actions: { forwardTo: ["omar.personal@gmail.example"] } }]);
    await poll(f);
    expect(await of(f, "omar")).toHaveLength(1);
    // The intruder removes the condition (every message now matches)...
    f.t.inboxRules.set(f.omar, [{ id: "inv", displayName: "Invoices", actions: { forwardTo: ["omar.personal@gmail.example"] } }]);
    await poll(f);
    expect(await of(f, "omar")).toHaveLength(2);
    // ...adds a collector's address at the same domain...
    f.t.inboxRules.set(f.omar, [{ id: "inv", displayName: "Invoices", actions: { forwardTo: ["omar.personal@gmail.example", "collector.8841@gmail.example"] } }]);
    await poll(f);
    expect(await of(f, "omar")).toHaveLength(3);
    // ...and takes the owner's address out.
    f.t.inboxRules.set(f.omar, [{ id: "inv", displayName: "Invoices", actions: { forwardTo: ["collector.8841@gmail.example"] } }]);
    await poll(f);
    const got = await of(f, "omar");
    expect(got.map((a) => [a.kind, a.severity, a.report_count, a.detail])).toEqual(
      Array.from({ length: 4 }, () => ["account.inbox_rule", "medium", 1, { rule_name: "Invoices", actions: "forward", forward_domains: "gmail.example", baseline: "false" }]),
    );
    // Read again unchanged: nothing more. And no address is stored anywhere, only its hash inside the fingerprint.
    await poll(f);
    expect(await of(f, "omar")).toHaveLength(4);
    const stored = JSON.stringify([
      await q("select * from alerts where clinic_id = $1", [f.clinic]),
      await q("select * from account_seen_objects where clinic_id = $1", [f.clinic]),
      await q("select detail from audit_log where clinic_id = $1", [f.clinic]),
    ]);
    expect(stored).not.toMatch(/collector|omar\.personal/);
  });

  it("hiding rules on other conditions are judged, one with no condition at all is recorded, and a padded one keeps its actions", async () => {
    // Reviewer scenario N4.
    const f = await linkedClinic(["lena", "noor", "ines"]);
    await poll(f);
    f.t.inboxRules.set(f.sara, [{ id: "all", displayName: "a", actions: { delete: true } }]);
    f.t.inboxRules.set(f.omar, [{ id: "from", displayName: "b", conditions: { fromAddresses: [{ name: "Security alert", address: "security-alert@it-provider.example" }] }, actions: { permanentDelete: true } }]);
    f.t.inboxRules.set(f.dir.lena!, [{ id: "header", displayName: "c", conditions: { headerContains: ["security alert"], recipientContains: ["phishing"] }, actions: { delete: true } }]);
    f.t.inboxRules.set(f.dir.noor!, [
      { id: "padded", displayName: "d", conditions: { subjectContains: [...Array.from({ length: RULE_LIST_MAX }, (_, i) => `filler${i}`), "security alert"] }, actions: { delete: true } },
    ]);
    // Beside them: deleting by a condition that is not text is an ordinary rule.
    f.t.inboxRules.set(f.dir.ines!, [{ id: "att", displayName: "e", conditions: { hasAttachments: true }, actions: { delete: true } }]);
    expect(await poll(f)).toMatchObject({ outcome: "stored", code: "" });
    expect((await of(f, "sara")).map((a) => [a.severity, a.action, a.detail])).toEqual([["medium", null, { rule_name: "a", actions: "delete", all_mail: "true", baseline: "false" }]]);
    expect((await of(f, "omar")).map((a) => [a.severity, a.action, a.detail])).toEqual([
      ["high", "account.revoke_sessions", { rule_name: "b", actions: "permanent_delete", matched_words: "security alert", baseline: "false" }],
    ]);
    expect((await of(f, "lena")).map((a) => [a.severity, a.detail.actions, a.detail.matched_words])).toEqual([["high", "delete", "phishing,security alert"]]);
    expect((await of(f, "noor")).map((a) => [a.severity, a.action, a.detail])).toEqual([["medium", null, { rule_name: "d", actions: "delete", oversize: "conditions", baseline: "false" }]]);
    expect(await of(f, "ines")).toEqual([]);
    // The padded rule and the delete-everything rule each count beside another kind of signal for the same account.
    f.t.signIns = [event(f.dir.noor!, 3, { riskLevelDuringSignIn: "medium", riskState: "atRisk" }), event(f.sara, 3, { riskLevelDuringSignIn: "medium", riskState: "atRisk" })];
    await poll(f);
    for (const name of ["noor", "sara"]) {
      expect((await of(f, name)).map((a) => [a.kind, a.severity, a.detail.correlated_with]), name).toEqual([
        ["account.inbox_rule", "medium", undefined],
        ["account.risky_signin", "high", "account.inbox_rule"],
      ]);
    }
  });

  it("mailboxes are read a few at a time, round robin", async () => {
    const f = await linkedClinic();
    f.t.inboxRules.set(f.sara, Array.from({ length: 5 }, (_, i) => ({ id: `r${i}`, displayName: `r${i}`, actions: { forwardTo: [`a@evil${i}.example`] } })));
    const order: string[] = [];
    for (let i = 0; i < 4; i++) {
      await poll(f, { ruleAccounts: 1 });
      const users = [...new Set(ruleCalls().map((c) => userOf(c.path)))];
      expect(users).toHaveLength(1);
      order.push(users[0]!);
    }
    expect([...new Set(order.slice(0, 3))].sort()).toEqual([f.sara, f.omar, f.boss].sort());
    expect(order[3]).toBe(order[0]);
    // All five of the mailbox's rules were read (three pages), each reported once.
    expect((await alerts(f)).filter((a) => a.kind === "account.inbox_rule")).toHaveLength(5);
  });
});

describe("each reading on its own", () => {
  it("an error in one reading does not stop the others, and only that reading backs off", async () => {
    // Reviewer scenario K: /auditLogs/signIns answers 500. A hiding rule is added meanwhile.
    const f = await linkedClinic();
    await poll(f);
    fake.intercept = (call) => (call.path.endsWith("/auditLogs/signIns") ? { status: 500, body: { error: { code: "InternalServerError", message: "SECRET-BODY" } } } : undefined);
    f.t.inboxRules.set(f.sara, [{ id: "hide", displayName: ".", conditions: { subjectContains: ["phishing"] }, actions: { delete: true } }]);
    const quick = { graph: graph(fake.fetch, { maxRetries: 0 }) };
    expect(await poll(f, {}, quick)).toEqual({ clinicId: f.clinic, outcome: "stored", code: "http_500" });
    expect(ruleCalls().length).toBeGreaterThanOrEqual(3);
    expect(fake.calls.some((c) => c.path.endsWith("/oauth2PermissionGrants"))).toBe(true);
    expect((await of(f, "sara")).map((a) => [a.kind, a.severity])).toEqual([["account.inbox_rule", "high"]]);
    let k = await cursor(f);
    expect(k).toMatchObject({ signins: "error", sf: 1, risk: "error", kf: 1, rules: "ok", rf: 0, grants: "ok", gf: 0, failures: 0, last_error: null });
    expect(k.signins_error).toMatch(/500/);
    expect(k.signins_error).not.toContain("SECRET-BODY");
    // The clinic is due again after one interval, for the readings that work.
    expect(k.wait).toBeGreaterThan(280);
    expect(k.wait).toBeLessThanOrEqual(300);
    expect([k.rw, k.gw].every((w) => w > 280 && w <= 300)).toBe(true);
    // One interval later: rules and consents are read, and sign-ins are tried again (first failure: one interval).
    await intervalPassed(f);
    fake.calls.length = 0;
    await pollAccounts(deps({}, quick));
    expect(ruleCalls().length).toBeGreaterThanOrEqual(3);
    expect(signInCalls().length).toBeGreaterThanOrEqual(1);
    k = await cursor(f);
    expect(k).toMatchObject({ signins: "error", sf: 2, rules: "ok", rf: 0, grants: "ok", gf: 0 });
    // Second failure in a row: sign-ins wait two intervals. The others still one.
    expect(k.sw).toBeGreaterThan(580);
    expect(k.rw).toBeLessThanOrEqual(300);
    expect(k.wait).toBeLessThanOrEqual(300);
    await intervalPassed(f);
    fake.calls.length = 0;
    await pollAccounts(deps({}, quick));
    // Not due: sign-ins are not asked for. Rules and consents are.
    expect(signInCalls()).toEqual([]);
    expect(ruleCalls().length).toBeGreaterThanOrEqual(3);
    expect(await cursor(f)).toMatchObject({ signins: "error", sf: 2, rules: "ok", grants: "ok" });
    // The failure is in the audit log once per reading, by name.
    expect((await audits(f, "account_signals.poll_failed")).map((a) => a.detail.signal)).toEqual(["signins", "risk"]);
    // It recovers on its own.
    fake.intercept = undefined;
    await poll(f);
    expect(await cursor(f)).toMatchObject({ signins: "ok", sf: 0, risk: "ok", kf: 0 });
  });

  it("a slow tenant: each reading has its own share of the time, so consents are read although the mailboxes are not finished", async () => {
    // Reviewer scenario J: every Graph call takes 900 ms. The clock is the client's and the poll's own.
    const f = await linkedClinic(Array.from({ length: 13 }, (_, i) => `staff${i}`));
    const sp = randomUUID();
    f.t.servicePrincipals = [{ id: sp, appId: randomUUID(), appDisplayName: "Mail Helper" }];
    await poll(f);
    f.t.permissionGrants = [{ id: "g", clientId: sp, consentType: "Principal", principalId: f.sara, scope: "Mail.Read" }];
    let clock = Date.now();
    const started = clock;
    const slow: FetchLike = async (url, init) => {
      if (url.includes("graph.microsoft.com")) clock += 900;
      return fake.fetch(url, init);
    };
    const now = () => clock;
    const before = new Date();
    const out = await poll(f, {}, { graph: graph(slow, { now }), now });
    // Ran out of time in the mailboxes after reading some: stored, and not a failure.
    expect(out).toEqual({ clinicId: f.clinic, outcome: "stored", code: "deadline" });
    expect(clock - started).toBeLessThanOrEqual(30_000);
    const reached = new Set(ruleCalls().map((c) => userOf(c.path)));
    expect(reached.size).toBeGreaterThanOrEqual(5);
    expect(reached.size).toBeLessThan(16);
    // The consents were still asked for, and the new one is reported.
    expect(fake.calls.some((c) => c.path.endsWith("/oauth2PermissionGrants"))).toBe(true);
    expect((await of(f, "sara")).map((a) => [a.kind, a.severity])).toEqual([["account.app_consent", "medium"]]);
    const k = await cursor(f);
    expect(k).toMatchObject({ signins: "ok", risk: "ok", rules: "ok", grants: "ok", failures: 0, sf: 0, rf: 0, gf: 0, last_error: null });
    expect(k.wait).toBeLessThanOrEqual(300);
    // The mailboxes it did not get to come first at the next reading.
    const read = (await q<{ external_id: string }>(
      `select a.external_id from account_signal_state s join identity_accounts a on a.id = s.account_id
       where s.clinic_id = $1 and s.rules_checked_at >= $2`,
      [f.clinic, before],
    )).map((r) => r.external_id);
    expect(read.length).toBeGreaterThanOrEqual(5);
    expect(read.length).toBeLessThan(16);
    await poll(f, { ruleAccounts: 16 - read.length });
    const next = new Set(ruleCalls().map((c) => userOf(c.path)));
    expect([...next].filter((u) => read.includes(u))).toEqual([]);
    expect(next.size).toBe(16 - read.length);
  });

  it("a mailbox that answers 403 is skipped on its own; the others are read at every poll", async () => {
    // Reviewer scenario L: the refusing mailbox has the lowest directory id, so it is first in the queue.
    const f = await linkedClinic(["lena"]);
    const ids = Object.values(f.dir).sort();
    const refusing = ids[0]!;
    const other = Object.keys(f.dir).find((name) => f.dir[name] !== refusing && name !== "boss")!;
    fake.intercept = (call) => (call.path.includes(`/users/${refusing}/mailFolders`) ? { status: 403, body: { error: { code: "ErrorAccessDenied" } } } : undefined);
    f.t.inboxRules.set(f.dir[other]!, [{ id: "r", displayName: "x", actions: { redirectTo: ["drop@evil.example"] } }]);
    for (let i = 0; i < 4; i++) {
      expect(await poll(f), String(i)).toEqual({ clinicId: f.clinic, outcome: "stored", code: "" });
      expect(new Set(ruleCalls().map((c) => userOf(c.path))).size, String(i)).toBe(4);
      expect(await cursor(f), String(i)).toMatchObject({ rules: "ok", rf: 0 });
      // Seen at the first poll, not the second.
      expect((await of(f, other)).map((a) => a.kind), String(i)).toEqual(["account.inbox_rule"]);
    }
    // The refused mailbox took its turn and is not called read.
    const refused = (await q<{ baselined: boolean; checked: boolean }>(
      `select s.rules_baselined_at is not null as baselined, s.rules_checked_at is not null as checked
       from account_signal_state s join identity_accounts a on a.id = s.account_id where a.clinic_id = $1 and a.external_id = $2`,
      [f.clinic, refusing],
    ))[0];
    expect(refused).toEqual({ baselined: false, checked: true });
  });
});

describe("one mailbox that fails does not stop the others", () => {
  /** A clinic of four mailboxes, all read once. `failing` is first in the queue; `other` is a member of staff's mailbox behind it. */
  async function four() {
    const f = await linkedClinic(["lena"]);
    await poll(f);
    const failing = Object.values(f.dir).sort()[0]!;
    const other = Object.keys(f.dir).find((name) => f.dir[name] !== failing && name !== "boss")!;
    f.t.inboxRules.set(f.dir[other]!, [{ id: "hide", displayName: ".", conditions: { subjectContains: ["security alert"] }, actions: { delete: true } }]);
    return { f, failing, other };
  }
  const checkedAt = async (f: Fixture, ext: string) =>
    (await q<{ at: Date; partial: boolean }>(
      `select s.rules_checked_at as at, s.rules_partial_at is not null as partial
       from account_signal_state s join identity_accounts a on a.id = s.account_id where a.clinic_id = $1 and a.external_id = $2`,
      [f.clinic, ext],
    ))[0]!;

  it("a mailbox that answers 503 goes to the back of the queue; the others are read at every poll and the reading does not back off", async () => {
    // Reviewer scenario N2a.
    const { f, failing, other } = await four();
    fake.intercept = (call) => (call.path.includes(`/users/${failing}/mailFolders`) ? { status: 503, body: { error: { code: "ServiceUnavailable" } } } : undefined);
    for (let i = 0; i < 4; i++) {
      const before = new Date();
      expect(await poll(f), String(i)).toEqual({ clinicId: f.clinic, outcome: "stored", code: "http_503" });
      // Every mailbox was asked, the failing one included.
      expect(new Set(ruleCalls().map((c) => userOf(c.path))).size, String(i)).toBe(4);
      const k = await cursor(f);
      expect(k, String(i)).toMatchObject({ rules: "ok", rf: 0, failures: 0 });
      expect(k.rw, String(i)).toBeLessThanOrEqual(300);
      // The hiding rule in the healthy mailbox is seen at the first poll, and answered.
      expect((await of(f, other)).map((a) => [a.kind, a.severity, a.action]), String(i)).toEqual([["account.inbox_rule", "high", "account.revoke_sessions"]]);
      // The failing mailbox took its turn.
      expect((await checkedAt(f, failing)).at.getTime(), String(i)).toBeGreaterThanOrEqual(before.getTime() - 1000);
    }
    expect(await audits(f, "account_signals.poll_failed")).toEqual([]);
  });

  it("a mailbox that never answers costs its own share of the time and no more, and comes last at the next poll", async () => {
    // Reviewer scenario a2: the request hangs until the client gives up on it.
    const { f, failing, other } = await four();
    const asked: string[] = [];
    const hanging: FetchLike = (url, init) => {
      if (url.includes("/messageRules")) asked.push(userOf(url));
      if (url.includes(`/users/${failing}/mailFolders`)) {
        return new Promise((_resolve, reject) => {
          const signal = (init as { signal?: AbortSignal }).signal;
          signal?.addEventListener("abort", () => reject(signal.reason));
        });
      }
      return fake.fetch(url, init);
    };
    const limits = { rulesMs: 2000, ruleMailboxMs: 300 };
    const started = Date.now();
    expect(await poll(f, limits, { graph: graph(hanging) })).toEqual({ clinicId: f.clinic, outcome: "stored", code: "timeout" });
    expect(Date.now() - started).toBeLessThan(1900);
    // Asked first, given up on, and then the other three were read.
    expect(asked[0]).toBe(failing);
    expect(new Set(asked).size).toBe(4);
    expect((await of(f, other)).map((a) => [a.kind, a.severity])).toEqual([["account.inbox_rule", "high"]]);
    expect(await cursor(f)).toMatchObject({ rules: "ok", rf: 0 });
    // Next poll: the mailbox that hung is asked last, not first.
    asked.length = 0;
    await poll(f, limits, { graph: graph(hanging) });
    expect(asked.at(-1)).toBe(failing);
    expect(asked.indexOf(failing)).toBe(3);
    expect(await cursor(f)).toMatchObject({ rules: "ok", rf: 0 });
  });

  it("a mailbox with a long list on a slow tenant is cut at its share and recorded as partial; the mailboxes behind it are read", async () => {
    // Reviewer scenario N2b: no error at all. Every Graph call takes a second; the head mailbox has ten pages of filing rules.
    const { f, failing, other } = await four();
    f.t.inboxRules.set(failing, Array.from({ length: 20 }, (_, i) => ({ id: `f${i}`, displayName: `Filing ${i}`, conditions: { senderContains: [`list${i}@`] }, actions: { moveToFolder: "AAMkfolder" } })));
    let clock = Date.now();
    const slow: FetchLike = async (url, init) => {
      if (url.includes("graph.microsoft.com")) clock += 1000;
      return fake.fetch(url, init);
    };
    const now = () => clock;
    expect(await poll(f, {}, { graph: graph(slow, { now }), now })).toMatchObject({ outcome: "stored" });
    // Three pages of the long list, then one request for each of the other three mailboxes.
    const users = ruleCalls().map((c) => userOf(c.path));
    expect(users.filter((u) => u === failing)).toHaveLength(3);
    expect(new Set(users).size).toBe(4);
    expect((await of(f, other)).map((a) => [a.kind, a.severity])).toEqual([["account.inbox_rule", "high"]]);
    expect(await cursor(f)).toMatchObject({ rules: "ok", rf: 0, partial: 1 });
    expect((await checkedAt(f, failing)).partial).toBe(true);
  });

  it("a Retry-After on one mailbox is that mailbox's own: the others and the consents are read in the same poll, no schedule waits for it, and it is not asked again before the time", async () => {
    // Reviewer scenario A2: one mailbox answers 429 with a long Retry-After while another user consents to an unverified mail application.
    const { f, failing, other } = await four();
    const third = Object.keys(f.dir).find((name) => f.dir[name] !== failing && name !== other && name !== "boss")!;
    const sp = randomUUID();
    f.t.servicePrincipals = [{ id: sp, appId: randomUUID(), appDisplayName: "Mail helper" }];
    f.t.permissionGrants = [{ id: "g-new", clientId: sp, consentType: "Principal", principalId: f.dir[third]!, scope: "Mail.ReadWrite Mail.Send" }];
    fake.intercept = (call) => (call.path.includes(`/users/${failing}/mailFolders`) ? { status: 429, headers: { "Retry-After": "86400" } } : undefined);
    const grantCalls = () => fake.calls.filter((c) => c.path.includes("/oauth2PermissionGrants"));

    expect(await poll(f)).toEqual({ clinicId: f.clinic, outcome: "stored", code: "http_429" });
    // The throttled mailbox was asked first; the other three were read after it, and so were the consents.
    expect(userOf(ruleCalls()[0]!.path)).toBe(failing);
    expect(new Set(ruleCalls().map((c) => userOf(c.path))).size).toBe(4);
    expect(grantCalls().length).toBeGreaterThan(0);
    expect((await of(f, third)).map((a) => [a.kind, a.severity])).toEqual([["account.app_consent", "medium"]]);
    expect((await of(f, other)).map((a) => [a.kind, a.severity, a.action])).toEqual([["account.inbox_rule", "high", "account.revoke_sessions"]]);
    // No schedule waits for it: each of the four readings comes round at its ordinary interval, and nothing counts as a failure.
    const k = await cursor(f);
    expect(k).toMatchObject({ signins: "ok", risk: "ok", rules: "ok", grants: "ok", sf: 0, kf: 0, rf: 0, gf: 0, failures: 0 });
    for (const w of [k.wait, k.sw, k.rw, k.gw]) expect(w).toBeLessThanOrEqual(300);
    // The mailbox itself is not asked before the time Microsoft named, an hour at most (it asked for a day).
    const ahead = (await checkedAt(f, failing)).at.getTime() - Date.now();
    expect(ahead).toBeGreaterThan(3500_000);
    expect(ahead).toBeLessThanOrEqual(3600_000);
    await poll(f);
    expect([...new Set(ruleCalls().map((c) => userOf(c.path)))].sort()).toEqual(Object.values(f.dir).filter((d) => d !== failing).sort());
    expect(grantCalls().length).toBeGreaterThan(0);
    expect(await cursor(f)).toMatchObject({ rules: "ok", rf: 0 });
    // When that time has passed it takes its turn again.
    await q("update account_signal_state set rules_checked_at = rules_checked_at - interval '1 hour' where account_id = (select id from identity_accounts where clinic_id = $1 and external_id = $2)", [f.clinic, failing]);
    fake.intercept = undefined;
    await poll(f);
    expect(new Set(ruleCalls().map((c) => userOf(c.path))).size).toBe(4);
    expect(await audits(f, "account_signals.poll_failed")).toEqual([]);
  });

  it("when no mailbox at all could be read the reading is an error and backs off", async () => {
    const { f } = await four();
    fake.intercept = (call) => (call.path.includes("/messageRules") ? { status: 500 } : undefined);
    expect(await poll(f, {}, { graph: graph(fake.fetch, { maxRetries: 0 }) })).toMatchObject({ outcome: "stored", code: "http_500" });
    expect(new Set(ruleCalls().map((c) => userOf(c.path))).size).toBe(4);
    expect(await cursor(f)).toMatchObject({ rules: "error", rf: 1, signins: "ok", grants: "ok" });
  });
});

describe("what a tenant lacks", () => {
  it("a signal the tenant has no licence or permission for is marked unavailable; the others are still read", async () => {
    const f = await linkedClinic();
    f.t.granted = new Set([FAKE_PERMISSIONS.inboxRules, FAKE_PERMISSIONS.domains]);
    f.t.inboxRules.set(f.sara, [{ id: "r", displayName: "x", actions: { forwardTo: ["a@evil.example"] } }]);
    expect((await pollAccounts(deps()))[0]).toMatchObject({ outcome: "stored", code: "" });
    expect(await cursor(f)).toMatchObject({ signins: "unavailable", risk: "unavailable", rules: "ok", grants: "unavailable", failures: 0 });
    expect((await alerts(f)).map((a) => a.kind)).toEqual(["account.inbox_rule"]);
    // Every mailbox asked refuses: after the first few, rules are called unavailable and the rest are not asked.
    const g = await linkedClinic(["lena", "noor", "ines"]);
    g.t.granted = new Set([FAKE_PERMISSIONS.domains]);
    await poll(g);
    expect(await cursor(g)).toMatchObject({ rules: "unavailable", rf: 0 });
    expect(ruleCalls()).toHaveLength(3);
    // Without the verified domains no rule is judged: every address would look outside.
    f.t.granted = new Set([FAKE_PERMISSIONS.inboxRules]);
    f.t.inboxRules.set(f.omar, [{ id: "r", displayName: "x", actions: { forwardTo: [`sara@${f.t.domains[0]!.id}`] } }]);
    await poll(f);
    expect(await cursor(f)).toMatchObject({ rules: "unavailable" });
    expect(ruleCalls()).toEqual([]);
    expect(await alerts(f)).toHaveLength(1);
  });

  it("an account without a mailbox is passed over and takes its turn in the queue", async () => {
    const f = await linkedClinic();
    f.t.inboxRules.set(f.sara, "none");
    f.t.inboxRules.set(f.omar, [{ id: "r", displayName: "x", actions: { forwardTo: ["a@evil.example"] } }]);
    expect((await pollAccounts(deps()))[0]).toMatchObject({ outcome: "stored", code: "" });
    expect(await cursor(f)).toMatchObject({ rules: "ok" });
    expect((await alerts(f)).map((a) => a.account_id)).toEqual([f.account.omar]);
    expect((await q("select 1 from account_signal_state where clinic_id = $1 and rules_checked_at is not null", [f.clinic]))).toHaveLength(3);
  });
});

describe("bounds", () => {
  it("reads at most its pages of sign-ins per poll, and carries on from the last row read", async () => {
    const f = await linkedClinic();
    f.t.signIns = Array.from({ length: 7 }, (_, i) => event(f.sara, 9 - i));
    const judged = async () => (await q("select 1 from account_signins_seen where integration_id = $1", [f.integration])).length;
    const seen: number[] = [];
    for (let i = 0; i < 4; i++) {
      await poll(f, { signInPages: 1 });
      // FakeGraph serves two rows a page; the other request is the reading of risky sign-ins.
      expect(signInCalls().filter((c) => !c.query.get("$filter")!.includes("riskState"))).toHaveLength(1);
      seen.push(await judged());
      // Not at the end yet: the next reading starts at the cursor, with no overlap.
      expect((await cursor(f)).caught).toBe(false);
    }
    // The first page, then one new row per poll: the row at the cursor is read again and judged once.
    expect(seen).toEqual([2, 3, 4, 5]);
    for (let i = 0; i < 2; i++) await poll(f, { signInPages: 1 });
    expect(await judged()).toBe(7);
    expect((await cursor(f)).caught).toBe(true);
    expect((await cursor(f)).after.toISOString()).toBe(f.t.signIns[6]!.createdDateTime);
  });

  it("a tenant that throttles is left alone for as long as it asked, keeps what was read, and does not hold up another clinic", async () => {
    const slow = await linkedClinic();
    const fine = await linkedClinic();
    await makeDue(slow);
    for (const f of [slow, fine]) f.t.signIns = [event(f.sara, 3, HIGH)];
    fake.intercept = (call) =>
      call.tenant === slow.tenant && call.path.includes("/oauth2PermissionGrants") ? { status: 429, headers: { "Retry-After": "1800" } } : undefined;
    const out = await pollAccounts(deps());
    expect(out.find((r) => r.clinicId === fine.clinic)).toEqual({ clinicId: fine.clinic, outcome: "stored", code: "" });
    expect(out.find((r) => r.clinicId === slow.clinic)).toEqual({ clinicId: slow.clinic, outcome: "stored", code: "http_429" });
    // The sign-ins read before the throttling are kept, and the cursor moved.
    expect((await alerts(slow)).map((a) => a.kind)).toEqual(["account.risky_signin"]);
    const k = await cursor(slow);
    expect(k).toMatchObject({ signins: "ok", rules: "ok", grants: "error", gf: 1, sf: 0, failures: 0 });
    // None of the four readings is made again before the time Microsoft asked for.
    for (const w of [k.wait, k.sw, k.rw, k.gw]) {
      expect(w).toBeGreaterThan(1700);
      expect(w).toBeLessThanOrEqual(1800);
    }
    expect(k.grants_error).toMatch(/429/);
    expect((await cursor(fine)).wait).toBeLessThanOrEqual(300);
    // Not asked again before then.
    fake.calls.length = 0;
    expect(await pollAccounts(deps())).toEqual([]);
    expect(fake.calls).toEqual([]);
  });

  it("a tenant that never answers costs one deadline, and the others are read meanwhile", async () => {
    const stuck = await linkedClinic();
    const others = [await linkedClinic(), await linkedClinic(), await linkedClinic()];
    await makeDue(stuck);
    for (const f of others) await makeDue(f);
    for (const f of others) f.t.signIns = [event(f.sara, 3, HIGH)];
    const done: Record<string, number> = {};
    const started = Date.now();
    // Requests for the stuck tenant's token hang until the client gives up on them.
    const hanging: FetchLike = (url, init) => {
      if (url.includes(stuck.tenant)) {
        return new Promise((_resolve, reject) => {
          const signal = (init as { signal?: AbortSignal }).signal;
          signal?.addEventListener("abort", () => reject(signal.reason));
        });
      }
      return fake.fetch(url, init);
    };
    const d = deps({ deadlineMs: 600, concurrency: 2 }, { graph: graph(hanging) });
    const log = d.log;
    d.log = (level, message, fields = {}) => {
      if (typeof fields.clinic === "string") done[fields.clinic] = Date.now() - started;
      log(level, message, fields);
    };
    const out = await pollAccounts(d);
    const took = Date.now() - started;
    expect(out.find((r) => r.clinicId === stuck.clinic)).toMatchObject({ outcome: "failed", code: "timeout" });
    for (const f of others) {
      expect(out.find((r) => r.clinicId === f.clinic)).toMatchObject({ outcome: "stored" });
      expect(await alerts(f)).toHaveLength(1);
      // Each finished while the stuck one was still waiting.
      expect(done[f.clinic]!).toBeLessThan(done[stuck.clinic]!);
    }
    expect(took).toBeGreaterThanOrEqual(550);
    expect(took).toBeLessThan(5000);
    expect((await cursor(stuck)).failures).toBe(1);
  });

  it("claims a bounded number of clinics per pass, longest overdue first", async () => {
    const a = await linkedClinic();
    const b = await linkedClinic();
    const c = await linkedClinic();
    await q("update account_signal_cursors set claimed_until = null, next_poll_at = now() - make_interval(mins => case integration_id when $1 then 30 when $2 then 20 else 10 end) where integration_id in ($1, $2, $3)", [a.integration, b.integration, c.integration]);
    const out = await pollAccounts(deps({ clinicsPerPass: 2 }));
    expect(out.map((r) => r.clinicId).sort()).toEqual([a.clinic, b.clinic].sort());
    expect((await cursor(c)).polled).toBe(false);
  });

  it("looks up a bounded number of applications per poll, remembers them, and finishes at later polls", async () => {
    const f = await linkedClinic();
    await pollAccounts(deps());
    const sps = Array.from({ length: 5 }, () => randomUUID());
    f.t.servicePrincipals = sps.map((sp, i) => ({ id: sp, appId: randomUUID(), appDisplayName: `app ${i}` }));
    f.t.permissionGrants = sps.flatMap((sp, i) => [
      { id: `g${i}-s`, clientId: sp, consentType: "Principal" as const, principalId: f.sara, scope: "Mail.Read" },
      { id: `g${i}-o`, clientId: sp, consentType: "Principal" as const, principalId: f.omar, scope: "Files.Read" },
      { id: `g${i}-p`, clientId: sp, consentType: "Principal" as const, principalId: f.omar, scope: "User.Read" },
    ]);
    const d = deps({ servicePrincipalLookups: 2, grantPages: 20 });
    const lookups = () => fake.calls.filter((c) => c.path.includes("/servicePrincipals/")).length;
    const consents = async () => (await alerts(f)).filter((a) => a.kind === "account.app_consent").length;
    await makeDue(f);
    fake.calls.length = 0;
    await pollAccounts(d);
    expect(lookups()).toBe(2);
    expect(await consents()).toBe(4);
    await makeDue(f);
    fake.calls.length = 0;
    await pollAccounts(d);
    expect(lookups()).toBe(2);
    await makeDue(f);
    fake.calls.length = 0;
    await pollAccounts(d);
    // The last one; the four known are not asked for again.
    expect(lookups()).toBe(1);
    await makeDue(f);
    fake.calls.length = 0;
    await pollAccounts(d);
    expect(lookups()).toBe(0);
    // A consent is one kind: ten of them beside each other raise nothing to high.
    expect((await alerts(f)).filter((a) => a.action !== null)).toEqual([]);
  });
});

describe("consents", () => {
  it("a consent with more scopes than can be stored is still reported: the list is cut to fit, mail and file scopes first", async () => {
    // Reviewer scenario X3: before, the scope list was dropped whole, no alert was raised and the consent was marked reported.
    const f = await linkedClinic();
    const sp = randomUUID();
    f.t.servicePrincipals = [{ id: sp, appId: randomUUID(), appDisplayName: "Mail Helper" }];
    await poll(f);
    const others = Array.from({ length: 64 }, (_, i) => `Api.Custom.Scope.Name.Of.Some.Len.${String(i).padStart(2, "0")}`);
    f.t.permissionGrants = [{ id: "g", clientId: sp, consentType: "Principal", principalId: f.sara, scope: [...others, "Mail.ReadWrite", "Mail.Send"].join(" ") }];
    expect(await poll(f)).toMatchObject({ outcome: "stored", code: "" });
    const got = await of(f, "sara");
    expect(got.map((a) => [a.kind, a.severity])).toEqual([["account.app_consent", "medium"]]);
    expect(got[0]!.detail.scopes).toMatch(/^Mail\.ReadWrite Mail\.Send Api\.Custom/);
    expect(got[0]!.detail.scopes!.length).toBeLessThanOrEqual(2048);
    expect(got[0]!.detail.scopes!.split(" ").length).toBeGreaterThan(50);
    expect(await audits(f, "account_signals.rejected")).toEqual([]);
  });
});

describe("which clinics are read", () => {
  it("a clinic whose link is not connected is not read at all", async () => {
    const f = await linkedClinic();
    f.t.signIns = [event(f.sara, 3, HIGH)];
    for (const status of ["disconnected", "pending"]) {
      await q("update integrations set status = $2 where id = $1", [f.integration, status]).catch(() => undefined);
      await makeDue(f);
      fake.calls.length = 0;
      expect(await pollAccounts(deps())).toEqual([]);
      expect(fake.calls).toEqual([]);
    }
    expect(await alerts(f)).toEqual([]);
  });

  it("a reading is discarded when the clinic's link changed while it was being read", async () => {
    const f = await linkedClinic();
    f.t.signIns = [event(f.sara, 3, HIGH)];
    let cut = false;
    const cutting: FetchLike = async (url, init) => {
      if (!cut && url.includes("/auditLogs/signIns")) {
        cut = true;
        await q("update integrations set status = 'disconnected' where id = $1", [f.integration]);
      }
      return fake.fetch(url, init);
    };
    const out = await pollAccounts(deps({}, { graph: graph(cutting) }));
    expect(out).toEqual([{ clinicId: f.clinic, outcome: "discarded", code: "" }]);
    expect(await alerts(f)).toEqual([]);
  });
});
