/**
 * Migration 0010: alerts about a Microsoft 365 account, and the functions
 * the connector hands its readings to. Everything a rule decides is decided
 * here, in the database, so this is where each rule is tested: what fires,
 * and what does not.
 */
import { createHash, randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { migrate, withScope, type Scope } from "../src/index.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_acctalerts_${process.pid}_${Date.now()}`;
let admin: pg.Client;
let db: pg.Client;
let provider = "";
let providerB = "";

async function one<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T> {
  return (await db.query<T>(sql, params)).rows[0] as T;
}
const id = async (sql: string, params: unknown[] = []) => (await one<{ id: string }>(sql, params)).id;
async function run<T extends pg.QueryResultRow>(scope: Scope, sql: string, params: unknown[] = []): Promise<T[]> {
  return withScope(db, scope, async (c) => (await c.query<T>(sql, params)).rows);
}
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
const connector = <T extends pg.QueryResultRow>(sql: string, params: unknown[] = []) => as<T>("cyreva_connector", sql, params);

const fp = (s: string) => createHash("sha256").update(s).digest("hex");
/** An ISO time `minutes` before now, to the second, as Graph writes it. */
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString().replace(/\.\d+Z$/, "Z");

interface World {
  clinic: string;
  tenant: string;
  integration: string;
  /** name -> { user id, account row id, directory id } */
  acct: Record<string, { user: string | null; account: string; ext: string }>;
}

/**
 * A clinic with a connected link, synced accounts, and a cursor. `names`
 * ending in "!" are administrators, in "-" accounts with no clinic user.
 */
async function world(names: string[] = ["sara"], prov = provider): Promise<World> {
  const clinic = await id("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [prov, `c-${randomUUID()}`]);
  const tenant = randomUUID();
  const integration = await id(
    `insert into integrations (clinic_id, kind, tenant_id, status, consented_at, verified_at)
     values ($1, 'microsoft365', $2, 'connected', now(), now()) returning id`,
    [clinic, tenant],
  );
  const w: World = { clinic, tenant, integration, acct: {} };
  const accounts = [];
  for (const raw of names) {
    const name = raw.replace(/[!-]$/, "");
    const email = `${name}@clinic.test`;
    const user = raw.endsWith("-")
      ? null
      : await id("insert into users (clinic_id, email, display_name, role) values ($1, $2, $2, 'staff') returning id", [clinic, email]);
    const ext = randomUUID();
    accounts.push({
      external_id: ext,
      user_principal_name: email,
      display_name: name,
      enabled: true,
      user_type: "member",
      is_admin: raw.endsWith("!"),
      mfa_registered: true,
    });
    w.acct[name] = { user, account: "", ext };
  }
  await connector("select connector_store_sync($1, $2, $3::jsonb)", [integration, tenant, JSON.stringify({ accounts, mfa_known: true, devices: [] })]);
  for (const name of Object.keys(w.acct)) {
    w.acct[name]!.account = await id("select id from identity_accounts where clinic_id = $1 and external_id = $2", [clinic, w.acct[name]!.ext]);
  }
  await due();
  // The cursor is made at now(); the tests' sign-ins lie in the past.
  await db.query("update account_signal_cursors set signins_after = now() - interval '40 days' where integration_id = $1", [integration]);
  return w;
}

interface Due {
  integration_id: string;
  clinic_id: string;
  tenant_id: string;
  signins_due: boolean;
  signins_from: Date;
  risk_due: boolean;
  risk_from: Date;
  rules_due: boolean;
  rule_accounts: string[];
  grants_due: boolean;
}
const due = (limit = 100, accounts = 25) => connector<Due>("select * from connector_account_polls_due($1, $2)", [limit, accounts]);

type Counts = Record<string, number>;
async function signals(w: World, batch: Record<string, unknown>, tenant = w.tenant): Promise<Counts | null> {
  const r = await connector<{ c: Counts | null }>("select connector_account_signals($1, $2, $3::jsonb) as c", [
    w.integration,
    tenant,
    JSON.stringify({ admins: [], ...batch }),
  ]);
  return r[0]!.c;
}

/** Minutes: long enough ago for an account's history to count as established (two weeks). */
const HISTORY = 20000;
let seq = 0;
const signin = (w: World, who: string, minutesAgo: number, country: string | null, over: Record<string, unknown> = {}) => ({
  id: `s-${++seq}-${randomUUID().slice(0, 8)}`,
  account: w.acct[who]!.ext,
  at: ago(minutesAgo),
  country,
  city: "Winnipeg",
  ip: "203.0.113.7",
  app: "Outlook",
  risk_level: "none",
  risk_state: "none",
  ...over,
});
const signins = (w: World, rows: unknown[], complete = true) => signals(w, { signins: { state: "ok", complete, rows } });
/** The second reading of sign-ins: the ones Microsoft rates risky now. */
const risky = (w: World, rows: unknown[]) => signals(w, { risk: { state: "ok", rows } });
/** All four readings made, with nothing found, except what `over` says. */
const full = (w: World, over: Record<string, unknown> = {}) =>
  signals(w, {
    signins: { state: "ok", complete: true, rows: [] },
    risk: { state: "ok", rows: [] },
    rules: { state: "ok", attempted: [], read: [], partial: [], rows: [] },
    grants: { state: "ok", complete: true, rows: [] },
    ...over,
  });
/** Makes the clinic, and each of its four readings, due now. */
const makeDue = (w: World) =>
  db.query(
    `update account_signal_cursors set next_poll_at = now(), claimed_until = null, signins_next_at = now(), risk_next_at = now(),
            rules_next_at = now(), grants_next_at = now() where integration_id = $1`,
    [w.integration],
  );
const dueFor = async (w: World, accounts = 25) => {
  await makeDue(w);
  return (await due(100, accounts)).find((x) => x.integration_id === w.integration)!;
};

const rule = (w: World, who: string, key: string, over: Record<string, unknown> = {}) => ({
  account: w.acct[who]!.ext,
  fingerprint: fp(key),
  name: "Rule",
  actions: "forward",
  forward_domains: "evil.example",
  matched_words: null,
  ...over,
});
/** A rule that hides security mail: the one inbox rule that acts alone. */
const hide = (w: World, who: string, key: string, over: Record<string, unknown> = {}) =>
  rule(w, who, key, { name: ".", actions: "delete", forward_domains: null, matched_words: "phishing", ...over });
/** Reports rules for the accounts named: all of them were read. */
const rules = (w: World, who: string[], rows: unknown[]) => {
  const ids = who.map((n) => w.acct[n]!.ext);
  return signals(w, { rules: { state: "ok", attempted: ids, read: ids, rows } });
};
const grant = (w: World, who: string, key: string, over: Record<string, unknown> = {}) => ({
  account: w.acct[who]!.ext,
  fingerprint: fp(key),
  app_name: "Mail Helper",
  app_id: randomUUID(),
  scopes: "Mail.Read offline_access",
  consent_type: "Principal",
  ...over,
});
const grants = (w: World, rows: unknown[], complete = true) => signals(w, { grants: { state: "ok", complete, rows } });

interface Alert {
  id: string;
  correlated_alert_id: string | null;
  signal_at: Date;
  kind: string;
  severity: string;
  status: string;
  detail: Record<string, string>;
  last_detail: Record<string, string> | null;
  dedup_key: string;
  report_count: number;
  account_id: string;
  response_outcome: string | null;
  response_result: string | null;
  escalation: string | null;
  action_request_id: string | null;
}
const alerts = async (w: World, kind?: string) =>
  (
    await db.query<Alert>(
      `select * from alerts where clinic_id = $1 and ($2::text is null or kind = $2) order by created_at, kind collate "C", id`,
      [w.clinic, kind ?? null],
    )
  ).rows;
const audits = async (w: World, event: string) =>
  (await db.query<{ detail: Record<string, unknown>; actor: string }>("select detail, actor from audit_log where clinic_id = $1 and event = $2 order by seq", [w.clinic, event])).rows;
const chainIntact = async (w: World) =>
  (await one<{ ok: boolean }>("select audit_log_verify($1) is null as ok", [w.clinic])).ok;

/** Past both baselines: the rules of every account were read once, and the consents to their end. */
async function baselined(w: World) {
  await rules(w, Object.keys(w.acct), []);
  await grants(w, []);
}

/** A dispatched detection request to revoke a user's sessions, with its command. */
async function revocation(w: World, who: string, requester = "account") {
  const user = w.acct[who]!.user!;
  const request = await id(
    `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, params, status)
     values ($1, 'account.revoke_sessions', $2, 'detection', $3, 'execute', 'test', '{}', 'dispatched') returning id`,
    [w.clinic, user, requester],
  );
  const command = await id(
    `insert into commands (clinic_id, action_request_id, target_kind, target_id, action, params)
     values ($1, $2, 'account', $3, 'account.revoke_sessions', '{}') returning id`,
    [w.clinic, request, user],
  );
  return { request, command };
}
const claim = (w: World) => connector<{ command_id: string; account_external_id: string | null }>("select * from connector_claim_commands($1)", [w.clinic]);
const start = async (w: World, command: string, who: string) =>
  (await connector<{ ok: boolean }>("select connector_command_started($1, $2, $3, 'worker') as ok", [command, w.tenant, w.acct[who]!.ext]))[0]!.ok;
const finish = async (command: string, status: string) =>
  (await connector<{ ok: boolean }>("select connector_command_result($1, $2, null) as ok", [command, status]))[0]!.ok;
/** Carries a queued revocation out, as the connector would. */
async function carryOut(w: World, command: string, who: string, status = "succeeded") {
  await claim(w);
  expect(await start(w, command, who)).toBe(true);
  expect(await finish(command, status)).toBe(true);
}
/** Records a response on an alert as the application role does. */
const respond = (w: World, alert: string, request: string | null, outcome: string, status: string) =>
  run({ clinicId: w.clinic }, "update alerts set action_request_id = $2, response_outcome = $3, response_reason = 'r', status = $4 where id = $1 returning id", [alert, request, outcome, status]);

/** One high alert for `who` (a rule that hides security mail), after the baseline. */
async function highAlert(w: World, who = "sara", key: string = randomUUID()): Promise<Alert> {
  await rules(w, [who], [hide(w, who, key)]);
  const all = (await alerts(w, "account.inbox_rule")).filter((a) => a.account_id === w.acct[who]!.account && a.dedup_key === `rule:${fp(key).slice(0, 32)}`);
  expect(all).toHaveLength(1);
  return all[0]!;
}

beforeAll(async () => {
  admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName} encoding 'UTF8' template template0`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  db = new pg.Client({ connectionString: url.toString() });
  await db.connect();
  await migrate(db);
  provider = await id("insert into providers (name) values ('A') returning id");
  providerB = await id("insert into providers (name) values ('B') returning id");
});

afterAll(async () => {
  await db?.end();
  await admin?.query(`drop database if exists ${dbName}`);
  await admin?.end();
});

describe("what an account alert is", () => {
  it("is about a device or an account, never both or neither, and the kind says which", async () => {
    const w = await world();
    const device = await id("insert into devices (clinic_id, hostname, platform, public_key) values ($1, 'pc', 'windows', sha256(gen_random_uuid()::text::bytea)) returning id", [w.clinic]);
    const a = w.acct.sara!.account;
    const insert = (cols: string, vals: string, params: unknown[]) => db.query(`insert into alerts (clinic_id, ${cols}) values ($1, ${vals})`, [w.clinic, ...params]);
    await expect(insert("kind, severity, dedup_key", "'decoy.touched', 'low', 'k'", [])).rejects.toMatchObject({ code: "23514" });
    await expect(insert("device_id, account_id, kind, severity, dedup_key, signal_at", "$2, $3, 'account.inbox_rule', 'low', 'k', now()", [device, a])).rejects.toMatchObject({ code: "23514" });
    await expect(insert("account_id, kind, severity, dedup_key, signal_at", "$2, 'decoy.touched', 'low', 'k', now()", [a])).rejects.toMatchObject({ code: "23514" });
    await expect(insert("device_id, kind, severity, dedup_key", "$2, 'account.inbox_rule', 'low', 'k'", [device])).rejects.toMatchObject({ code: "23514" });
    await expect(insert("account_id, kind, severity, dedup_key", "$2, 'account.inbox_rule', 'low', 'k'", [a])).rejects.toMatchObject({ code: "23514" });
    await expect(insert("account_id, kind, severity, dedup_key, signal_at", "$2, 'account.made_up', 'low', 'k', now()", [a])).rejects.toMatchObject({ code: "23514" });
    await expect(insert("device_id, kind, severity, dedup_key, signal_at", "$2, 'decoy.touched', 'low', 'k', now()", [device])).rejects.toMatchObject({ code: "23514" });
    // The account must be the same clinic's.
    const other = await world();
    await expect(insert("account_id, kind, severity, dedup_key, signal_at", "$2, 'account.inbox_rule', 'low', 'k', now()", [other.acct.sara!.account])).rejects.toMatchObject({ code: "23503" });
    await insert("account_id, kind, severity, dedup_key, signal_at", "$2, 'account.inbox_rule', 'low', 'k', now()", [a]);
    await insert("device_id, kind, severity, dedup_key", "$2, 'decoy.touched', 'low', 'k'", [device]);
  });

  it("a device cannot report an account alert through the gateway, and the application role cannot create one", async () => {
    const w = await world();
    const device = await id("insert into devices (clinic_id, hostname, platform, public_key) values ($1, 'pc', 'windows', sha256(gen_random_uuid()::text::bytea)) returning id", [w.clinic]);
    for (const kind of ["account.risky_signin", "account.impossible_travel", "account.inbox_rule", "account.app_consent"]) {
      expect((await one<{ ok: boolean }>("select alert_kind_known($1) as ok", [kind])).ok).toBe(false);
      expect((await one<{ ok: boolean }>("select alert_account_kind_known($1) as ok", [kind])).ok).toBe(true);
      await expect(
        as("cyreva_gateway", "select * from gateway_report_alert($1, $2, $3, 'critical', 'k', '{}'::jsonb)", [device, randomUUID(), kind]),
      ).rejects.toThrow();
    }
    expect(await alerts(w)).toEqual([]);
    await expect(
      run({ clinicId: w.clinic }, "insert into alerts (clinic_id, account_id, kind, severity, dedup_key, signal_at) values ($1, $2, 'account.inbox_rule', 'critical', 'k', now())", [w.clinic, w.acct.sara!.account]),
    ).rejects.toMatchObject({ code: "42501" });
  });

  it("detail is a closed list of members per kind, each bounded and free of invisible characters", async () => {
    const ok = async (kind: string, detail: unknown) => (await one<{ ok: boolean }>("select alert_detail_ok($1, $2::jsonb) as ok", [kind, JSON.stringify(detail)])).ok;
    const appId = randomUUID();
    for (const [kind, good] of [
      ["account.risky_signin", { country: "CA", city: "Montréal", ip: "2001:db8::1", app: "Outlook", risk_level: "high", risk_state: "atRisk", at: "2026-12-01T10:00:00Z" }],
      ["account.impossible_travel", { country: "CA", other_country: "RU", at: "2026-12-01T10:00:00Z", other_at: "2026-12-01T10:30:00Z" }],
      ["account.inbox_rule", { rule_name: "..", actions: "forward,delete", forward_domains: "evil.example,x.test", matched_words: "password,phish", baseline: "false" }],
      ["account.app_consent", { app_name: "Mail Helper 📧", app_id: appId, scopes: "Mail.Read Files.Read.All", consent_type: "Principal", baseline: "true" }],
      ["account.inbox_rule", {}],
      ["account.inbox_rule", { actions: "mark_read,move_hidden,move", matched_words: "phishing,security alert", oversize: "recipients,conditions" }],
      ["account.inbox_rule", { oversize: "rules", baseline: "true" }],
      ["account.impossible_travel", { country: "RU", at: "2026-12-01T10:00:00Z", after_revocation: "true" }],
      // Written by the database when it finds a second kind of signal: one of the other three kinds.
      ["account.impossible_travel", { country: "RU", other_country: "CA", correlated_with: "account.inbox_rule" }],
      ["account.app_consent", { app_id: appId, scopes: "Mail.Read", correlated_with: "account.risky_signin" }],
    ] as const) {
      expect(await ok(kind, good), JSON.stringify(good)).toBe(true);
    }
    for (const [kind, bad] of [
      ["account.risky_signin", { path: "C:\\x" }],
      ["account.risky_signin", { country: "ca" }],
      ["account.risky_signin", { country: "CAN" }],
      ["account.risky_signin", { risk_level: "extreme" }],
      ["account.risky_signin", { risk_state: "fine" }],
      ["account.risky_signin", { at: "yesterday" }],
      ["account.risky_signin", { ip: "1.2.3.4; drop" }],
      ["account.risky_signin", { city: "a\u202eb" }],
      ["account.risky_signin", { city: "a\nb" }],
      ["account.risky_signin", { city: "c".repeat(129) }],
      ["account.risky_signin", { rule_name: "x" }],
      ["account.inbox_rule", { rule_name: "a\u200bb" }],
      ["account.inbox_rule", { rule_name: "a\u001bb" }],
      ["account.inbox_rule", { rule_name: "n".repeat(257) }],
      ["account.inbox_rule", { rule_name: 5 }],
      ["account.inbox_rule", { actions: "wipe" }],
      ["account.inbox_rule", { actions: "forward;delete" }],
      // Domains, never an address.
      ["account.inbox_rule", { forward_domains: "someone@evil.example" }],
      ["account.inbox_rule", { matched_words: "Password!" }],
      ["account.inbox_rule", { baseline: "yes" }],
      ["account.inbox_rule", { country: "CA" }],
      ["account.app_consent", { app_id: "not-a-guid" }],
      ["account.app_consent", { scopes: "Mail.Read\nFiles.Read" }],
      ["account.app_consent", { consent_type: "AllPrincipals" }],
      ["account.app_consent", { app_name: "a\u2066b" }],
      ["account.app_consent", { action: "account.lock" }],
      ["decoy.touched", { rule_name: "x" }],
      ["account.inbox_rule", { oversize: "everything" }],
      ["account.inbox_rule", { after_revocation: "true" }],
      ["account.risky_signin", { after_revocation: "true" }],
      ["account.impossible_travel", { after_revocation: "false" }],
      ["account.impossible_travel", { correlated_with: "account.impossible_travel" }],
      ["account.impossible_travel", { correlated_with: "decoy.touched" }],
      ["decoy.touched", { correlated_with: "account.inbox_rule" }],
    ] as const) {
      expect(await ok(kind, bad), JSON.stringify(bad)).toBe(false);
    }
    // The decoy rules of 0009 are as they were.
    expect(await ok("decoy.touched", { path: "C:\\decoy.docx", operation: "rename" })).toBe(true);
    expect(await ok("decoy.touched", { path: "a\u202eb" })).toBe(false);
  });

  it("text the tenant wrote is stored with invisible characters replaced, cut to size, and never rejected whole", async () => {
    const w = await world();
    await baselined(w);
    await rules(w, ["sara"], [rule(w, "sara", "bidi", { name: `Inv\u202eoice\u200b\n${"x".repeat(400)}` })]);
    const [a] = await alerts(w);
    expect(a!.severity).toBe("medium");
    expect(a!.detail.rule_name!.startsWith("Inv?oice??xxx")).toBe(true);
    expect(Buffer.byteLength(a!.detail.rule_name!)).toBeLessThanOrEqual(256);
    expect((await one<{ ok: boolean }>("select alert_detail_ok(kind, detail) as ok from alerts where id = $1", [a!.id])).ok).toBe(true);
    // A value outside its closed list is dropped, and the rule judges what is left.
    await rules(w, ["sara"], [rule(w, "sara", "odd", { actions: "forward,explode", forward_domains: "a@b" })]);
    expect(await alerts(w)).toHaveLength(1);
  });

  it("the response policy is one table: what acts alone, what is only recorded, and what two kinds together do", async () => {
    const sev = async (kind: string, detail: unknown) => (await one<{ s: string | null }>("select account_signal_severity($1, $2::jsonb) as s", [kind, JSON.stringify(detail)])).s;
    const app = { app_id: randomUUID(), scopes: "Mail.Read" };
    // Acts alone: Microsoft's own verdict, and a rule that DELETES security mail.
    expect(await sev("account.risky_signin", { risk_state: "confirmedCompromised" })).toBe("critical");
    expect(await sev("account.risky_signin", { risk_state: "atRisk", risk_level: "high" })).toBe("high");
    for (const actions of ["delete", "permanent_delete", "delete,mark_read", "forward,delete", "permanent_delete,move"]) {
      expect(await sev("account.inbox_rule", { actions, matched_words: "phishing", forward_domains: "x.test" }), actions).toBe("high");
      expect(await sev("account.inbox_rule", { actions, matched_words: "verification code" }), actions).toBe("high");
    }
    // Recorded at medium, no action when alone.
    const recorded: [string, Record<string, string>][] = [
      ["account.risky_signin", { risk_state: "atRisk", risk_level: "medium" }],
      ["account.impossible_travel", { country: "RU", other_country: "CA" }],
      ["account.impossible_travel", { country: "RU", after_revocation: "true" }],
      ["account.inbox_rule", { actions: "forward", forward_domains: "x.test" }],
      ["account.inbox_rule", { actions: "redirect,forward_as_attachment", forward_domains: "x.test" }],
      // Marked as read or moved to a folder on our words: what staff do with one-time codes. Reviewer scenario N9.
      ["account.inbox_rule", { actions: "move", matched_words: "phishing" }],
      ["account.inbox_rule", { actions: "mark_read", matched_words: "verification code" }],
      ["account.inbox_rule", { actions: "mark_read,move", matched_words: "verification code,security code" }],
      ["account.inbox_rule", { actions: "move_hidden", matched_words: "phishing" }],
      // Deletes everything: no condition at all. Reviewer scenario N4.
      ["account.inbox_rule", { actions: "delete", all_mail: "true" }],
      ["account.inbox_rule", { actions: "permanent_delete", all_mail: "true" }],
      ["account.inbox_rule", { oversize: "recipients" }],
      ["account.inbox_rule", { oversize: "conditions", actions: "delete" }],
      ["account.app_consent", app],
    ];
    for (const [kind, d] of recorded) expect(await sev(kind, d), JSON.stringify(d)).toBe("medium");
    // Correlation: each of those becomes high when the database found another kind beside it...
    for (const [kind, d] of recorded) {
      const other = kind === "account.risky_signin" ? "account.inbox_rule" : "account.risky_signin";
      expect(await sev(kind, { ...d, correlated_with: other }), JSON.stringify(d)).toBe("high");
    }
    // ...but not something that was already there at the baseline, which never goes above medium.
    expect(await sev("account.inbox_rule", { actions: "forward", forward_domains: "x.test", baseline: "true", correlated_with: "account.risky_signin" })).toBe("medium");
    expect(await sev("account.inbox_rule", { actions: "delete", matched_words: "phishing", baseline: "true" })).toBe("medium");
    expect(await sev("account.app_consent", { ...app, baseline: "true" })).toBe("medium");
    expect(await sev("account.risky_signin", { risk_state: "confirmedCompromised", correlated_with: "account.inbox_rule" })).toBe("critical");
    // Not a signal at all, with or without company.
    const nothing: [string, Record<string, string>][] = [
      ["account.risky_signin", { risk_state: "atRisk", risk_level: "low" }],
      ["account.risky_signin", { risk_state: "remediated", risk_level: "high" }],
      ["account.risky_signin", { risk_state: "dismissed", risk_level: "high" }],
      ["account.risky_signin", { risk_state: "confirmedSafe", risk_level: "high" }],
      ["account.risky_signin", { risk_state: "none", risk_level: "none" }],
      ["account.risky_signin", {}],
      ["account.impossible_travel", { country: "CA", other_country: "CA" }],
      ["account.impossible_travel", { country: "CA" }],
      ["account.impossible_travel", { after_revocation: "true" }],
      ["account.inbox_rule", { actions: "move" }],
      ["account.inbox_rule", { actions: "delete" }],
      ["account.inbox_rule", { actions: "delete", forward_domains: "x.test" }],
      ["account.inbox_rule", { actions: "mark_read", all_mail: "true" }],
      ["account.inbox_rule", { actions: "move", all_mail: "true" }],
      ["account.inbox_rule", { all_mail: "true" }],
      ["account.inbox_rule", { actions: "forward", matched_words: "phishing" }],
      ["account.app_consent", { app_id: randomUUID() }],
    ];
    for (const [kind, d] of nothing) {
      expect(await sev(kind, d), JSON.stringify(d)).toBeNull();
      expect(await sev(kind, { ...d, correlated_with: "account.app_consent" }), JSON.stringify(d)).toBeNull();
    }
    // What takes part in correlation: not a baseline finding, not "too large to read".
    const correlates = async (kind: string, detail: unknown) => (await one<{ c: boolean }>("select account_signal_correlates($1, $2::jsonb) as c", [kind, JSON.stringify(detail)])).c;
    expect(await correlates("account.inbox_rule", { actions: "forward", forward_domains: "x.test", baseline: "false" })).toBe(true);
    expect(await correlates("account.impossible_travel", { country: "RU", other_country: "CA" })).toBe(true);
    expect(await correlates("account.inbox_rule", { actions: "forward", forward_domains: "x.test", baseline: "true" })).toBe(false);
    expect(await correlates("account.app_consent", { ...app, baseline: "true" })).toBe(false);
    expect(await correlates("account.inbox_rule", { oversize: "rules", baseline: "false" })).toBe(false);
    // A rule too large to read that is known to delete keeps that fact and does take part.
    expect(await correlates("account.inbox_rule", { oversize: "conditions", actions: "delete", baseline: "false" })).toBe(true);
    expect(await correlates("account.inbox_rule", { actions: "delete", all_mail: "true", baseline: "false" })).toBe(true);
    // all_mail is a closed value.
    const ok = async (detail: unknown) => (await one<{ ok: boolean }>("select alert_detail_ok('account.inbox_rule', $1::jsonb) as ok", [JSON.stringify(detail)])).ok;
    expect(await ok({ actions: "delete", all_mail: "true" })).toBe(true);
    expect(await ok({ actions: "delete", all_mail: "false" })).toBe(false);
    expect((await one<{ ok: boolean }>("select alert_detail_ok('account.app_consent', $1::jsonb) as ok", [JSON.stringify({ all_mail: "true" })])).ok).toBe(false);

    // The rule from severity to action: high and critical revoke; nothing locks.
    const action = async (kind: string, s: string) => (await one<{ a: string | null }>("select alert_response_action($1, $2) as a", [kind, s])).a;
    for (const kind of ["account.risky_signin", "account.impossible_travel", "account.inbox_rule", "account.app_consent"]) {
      expect(await action(kind, "critical")).toBe("account.revoke_sessions");
      expect(await action(kind, "high")).toBe("account.revoke_sessions");
      expect(await action(kind, "medium")).toBeNull();
      expect(await action(kind, "low")).toBeNull();
    }
    expect(await action("decoy.touched", "high")).toBe("device.isolate");
    expect(await action("account.made_up", "critical")).toBeNull();
  });

  it("detection may ask for exactly two things, each as its own principal", async () => {
    const w = await world();
    const device = await id("insert into devices (clinic_id, hostname, platform, public_key) values ($1, 'pc', 'windows', sha256(gen_random_uuid()::text::bytea)) returning id", [w.clinic]);
    const ask = (action: string, target: string, requester: string) =>
      db.query(
        `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, params, status)
         values ($1, $2, $3, 'detection', $4, 'shadow', 'test', '{}', 'not_run')`,
        [w.clinic, action, target, requester],
      );
    const user = w.acct.sara!.user!;
    await ask("account.revoke_sessions", user, "account");
    await ask("device.isolate", device, "decoy");
    for (const [action, target, requester] of [
      ["account.lock", user, "account"],
      ["account.delete", user, "account"],
      ["account.unlock", user, "account"],
      ["account.reset_password", user, "account"],
      ["device.isolate", device, "account"],
      ["device.wipe", device, "account"],
      ["account.revoke_sessions", user, "decoy"],
      ["account.revoke_sessions", user, "Account"],
      ["account.lock", user, "decoy"],
      ["device.release", device, "decoy"],
    ] as const) {
      await expect(ask(action, target, requester), `${action} as ${requester}`).rejects.toMatchObject({ code: "23514" });
    }
  });
});

describe("sign-ins", () => {
  it("a sign-in Microsoft flags raises an alert by its risk; an ordinary, cleared or low-risk one raises none", async () => {
    const w = await world(["sara", "omar", "lena", "noor"]);
    const counts = await signins(w, [
      signin(w, "sara", 50, "CA"),
      signin(w, "sara", 49, "CA", { risk_level: "low", risk_state: "atRisk" }),
      signin(w, "sara", 48, "CA", { risk_level: "high", risk_state: "remediated" }),
      signin(w, "sara", 47, "CA", { risk_level: "high", risk_state: "dismissed" }),
      signin(w, "sara", 46, "CA", { risk_level: "high", risk_state: "confirmedSafe" }),
      signin(w, "omar", 45, "CA", { risk_level: "medium", risk_state: "atRisk" }),
      signin(w, "lena", 44, "CA", { risk_level: "high", risk_state: "atRisk", city: "Brandon" }),
      signin(w, "noor", 43, "CA", { risk_level: "none", risk_state: "confirmedCompromised" }),
    ]);
    expect(counts).toMatchObject({ signins: 8, alerts_new: 3, alerts_repeated: 0, capped: 0, rejected: 0 });
    const got = await alerts(w);
    const order = ["omar", "lena", "noor"].map((n) => w.acct[n]!.account);
    got.sort((x, y) => order.indexOf(x.account_id) - order.indexOf(y.account_id));
    expect(got.map((a) => [a.account_id, a.kind, a.severity])).toEqual([
      [w.acct.omar!.account, "account.risky_signin", "medium"],
      [w.acct.lena!.account, "account.risky_signin", "high"],
      [w.acct.noor!.account, "account.risky_signin", "critical"],
    ]);
    expect(got[1]!.detail).toMatchObject({ country: "CA", city: "Brandon", ip: "203.0.113.7", app: "Outlook", risk_level: "high", risk_state: "atRisk" });
    expect(got.every((a) => a.dedup_key === "signin" && a.status === "open")).toBe(true);
  });

  it("a burst of risky sign-ins for one account is one alert, raised to the worst of them", async () => {
    const w = await world();
    await signins(w, [signin(w, "sara", 30, "CA", { risk_level: "medium", risk_state: "atRisk" })]);
    const counts = await signins(w, [
      signin(w, "sara", 29, "CA", { risk_level: "high", risk_state: "atRisk", city: "Second" }),
      signin(w, "sara", 28, "CA", { risk_level: "medium", risk_state: "atRisk", city: "Third" }),
    ]);
    expect(counts).toMatchObject({ alerts_new: 0, alerts_repeated: 2 });
    const got = await alerts(w);
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({ severity: "high", report_count: 3 });
    // The first detail stays; the latest is kept beside it.
    expect(got[0]!.detail.city).toBe("Winnipeg");
    expect(got[0]!.last_detail!.city).toBe("Third");
  });

  it("the same sign-in read twice (the overlap between polls) counts once", async () => {
    const w = await world();
    const s = signin(w, "sara", 20, "CA", { risk_level: "high", risk_state: "atRisk" });
    await signins(w, [s]);
    expect(await signins(w, [s])).toMatchObject({ signins: 1, alerts_new: 0, alerts_repeated: 0 });
    expect((await alerts(w))[0]!.report_count).toBe(1);
  });

  it("impossible travel: a country new to the account while it signed in from another within the window, recorded at medium", async () => {
    const w = await world();
    // History: Canada, two weeks ago and an hour ago.
    await signins(w, [signin(w, "sara", HISTORY, "CA"), signin(w, "sara", 60, "CA")]);
    expect(await alerts(w)).toEqual([]);
    const counts = await signins(w, [signin(w, "sara", 30, "RU", { city: "Moscow" })]);
    expect(counts).toMatchObject({ alerts_new: 1 });
    const got = await alerts(w);
    expect(got).toHaveLength(1);
    // One heuristic signal is recorded and leads to nothing.
    expect(got[0]).toMatchObject({ kind: "account.impossible_travel", severity: "medium", dedup_key: "travel:RU", status: "open" });
    expect((await one<{ a: string | null }>("select alert_response_action(kind, severity) as a from alerts where id = $1", [got[0]!.id])).a).toBeNull();
    expect(got[0]!.detail).toMatchObject({ country: "RU", city: "Moscow", other_country: "CA" });
    expect(got[0]!.detail.risk_level).toBeUndefined();
    // More sign-ins from there and from home: the same novelty, no further alert and no repeat.
    expect(await signins(w, [signin(w, "sara", 25, "RU"), signin(w, "sara", 24, "CA"), signin(w, "sara", 23, "RU")])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
    expect(await alerts(w)).toHaveLength(1);
  });

  it("impossible travel is seen whichever of the two sign-ins is read first, and once", async () => {
    const w = await world();
    await signins(w, [signin(w, "sara", HISTORY, "CA")]);
    // The intruder's sign-in arrives first; the owner's ordinary one comes after it.
    expect(await signins(w, [signin(w, "sara", 40, "BR")])).toMatchObject({ alerts_new: 0 });
    expect(await signins(w, [signin(w, "sara", 20, "CA")])).toMatchObject({ alerts_new: 1 });
    const got = await alerts(w);
    expect(got[0]).toMatchObject({ dedup_key: "travel:BR", severity: "medium" });
    expect(got[0]!.detail).toMatchObject({ country: "BR", other_country: "CA" });
    // Raised once for that new country.
    await signins(w, [signin(w, "sara", 10, "CA"), signin(w, "sara", 9, "BR"), signin(w, "sara", 8, "CA")]);
    expect(await alerts(w)).toHaveLength(1);
  });

  it("a newly monitored account is only learned: its first VPN or mobile sign-in raises nothing", async () => {
    const w = await world(["sara", "omar"]);
    // Reviewer scenario C: no history; Canada 40 minutes ago, then a phone on a US carrier address.
    expect(await signins(w, [signin(w, "sara", 40, "CA"), signin(w, "sara", 10, "US", { app: "Outlook Mobile" })])).toMatchObject({ alerts_new: 0 });
    // Six days of history are not yet "established" (account_travel_history_days is 7).
    await signins(w, [signin(w, "omar", 6 * 1440, "CA"), signin(w, "omar", 30, "CA")]);
    expect(await signins(w, [signin(w, "omar", 20, "DE")])).toMatchObject({ alerts_new: 0 });
    expect(await alerts(w)).toEqual([]);
    // What was learned is history: the same two countries later raise nothing either.
    await db.query("update account_signin_countries set first_seen_at = first_seen_at - interval '30 days' where clinic_id = $1", [w.clinic]);
    expect(await signins(w, [signin(w, "sara", 5, "CA"), signin(w, "sara", 4, "US"), signin(w, "omar", 3, "DE"), signin(w, "omar", 2, "CA")])).toMatchObject({ alerts_new: 0 });
    expect(await alerts(w)).toEqual([]);
    // The learning period is a setting; at 0 the second country of a new account is judged at once.
    await db.query("update platform_settings set account_travel_history_days = 0");
    try {
      const v = await world();
      expect(await signins(v, [signin(v, "sara", 40, "CA"), signin(v, "sara", 10, "US")])).toMatchObject({ alerts_new: 1 });
    } finally {
      await db.query("update platform_settings set account_travel_history_days = 7");
    }
  });

  it("one alert per novelty: two new countries inside the window are one pair, raised once whichever is read next", async () => {
    const w = await world();
    // Reviewer scenario E, first run: an established account, then CA and RU both new within the window.
    await signins(w, [signin(w, "sara", HISTORY, "US")]);
    expect(await signins(w, [signin(w, "sara", 40, "CA")])).toMatchObject({ alerts_new: 0 });
    expect(await signins(w, [signin(w, "sara", 10, "RU")])).toMatchObject({ alerts_new: 1 });
    // Further sign-ins from both: the reverse branch must not raise the same pair again.
    expect(await signins(w, [signin(w, "sara", 8, "RU"), signin(w, "sara", 7, "CA"), signin(w, "sara", 6, "RU")])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
    const got = await alerts(w);
    expect(got.map((a) => [a.dedup_key, a.report_count])).toEqual([["travel:RU", 1]]);
    const rows = (await db.query<{ country: string; flagged: boolean; suspect: boolean }>(
      `select country, flagged_at is not null as flagged, suspect_at is not null as suspect
       from account_signin_countries where account_id = $1 order by country collate "C"`,
      [w.acct.sara!.account],
    )).rows;
    // Both halves of the pair are marked; only the country the alert is about is suspect.
    expect(rows).toEqual([
      { country: "CA", flagged: true, suspect: false },
      { country: "RU", flagged: true, suspect: true },
      { country: "US", flagged: false, suspect: false },
    ]);
  });

  it("a member of staff travelling does not fire: a new country hours after the last sign-in at home", async () => {
    const w = await world();
    await signins(w, [signin(w, "sara", HISTORY, "CA"), signin(w, "sara", 600, "CA")]);
    // Ten hours later, from Mexico; then several more from there; then home a day later.
    await signins(w, [signin(w, "sara", 0.5, "MX")]);
    await db.query("update account_signin_countries set last_seen_at = last_seen_at - interval '3 days', novel_at = novel_at - interval '3 days', first_seen_at = first_seen_at - interval '3 days' where account_id = $1", [w.acct.sara!.account]);
    await signins(w, [signin(w, "sara", 600, "MX"), signin(w, "sara", 300, "MX"), signin(w, "sara", 1, "CA")]);
    expect(await alerts(w)).toEqual([]);
    expect((await db.query(`select country, suspect_at from account_signin_countries where account_id = $1 order by country collate "C"`, [w.acct.sara!.account])).rows).toEqual([
      { country: "CA", suspect_at: null },
      { country: "MX", suspect_at: null },
    ]);
  });

  it("two countries the account uses all the time do not fire, and neither does an account with no history", async () => {
    const w = await world(["sara", "omar"]);
    // A clinician who lives across a border: both countries within the last 30 days.
    await signins(w, [signin(w, "sara", 20000, "CA"), signin(w, "sara", 15000, "US")]);
    await signins(w, [signin(w, "sara", 30, "CA"), signin(w, "sara", 20, "US"), signin(w, "sara", 10, "CA")]);
    // The first sign-in ever seen for an account, and one without a country.
    await signins(w, [signin(w, "omar", 15, "DE"), signin(w, "omar", 14, null)]);
    expect(await alerts(w)).toEqual([]);
  });

  it("a VPN that is switched on and off all day is one medium alert for its country, and nothing is requested", async () => {
    const w = await world();
    await signins(w, [signin(w, "sara", HISTORY, "CA"), signin(w, "sara", 300, "CA")]);
    const day = [];
    for (let m = 240; m > 0; m -= 20) day.push(signin(w, "sara", m, m % 40 === 0 ? "NL" : "CA"));
    expect(await signins(w, day)).toMatchObject({ alerts_new: 1, alerts_repeated: 0 });
    const got = await alerts(w);
    expect(got.map((a) => [a.kind, a.severity, a.dedup_key, a.report_count])).toEqual([["account.impossible_travel", "medium", "travel:NL", 1]]);
    expect((await one<{ n: number }>("select count(*)::int as n from alerts where clinic_id = $1 and alert_response_action(kind, severity) is not null", [w.clinic])).n).toBe(0);
  });

  it("one sign-in is one event: a sign-in from a new country that Microsoft also rates medium is two medium records, and nobody is signed out", async () => {
    // Reviewer scenarios N1 and X1: a VPN or mobile sign-in, which is what Microsoft rates medium.
    const MEDIUM = { risk_level: "medium", risk_state: "atRisk" };
    const acting = async (v: World) => (await one<{ n: number }>("select count(*)::int as n from alerts where clinic_id = $1 and alert_response_action(kind, severity) is not null", [v.clinic])).n;
    const w = await world();
    await signins(w, [signin(w, "sara", HISTORY, "CA"), signin(w, "sara", 40, "CA")]);
    const vpn = signin(w, "sara", 10, "NL", MEDIUM);
    expect(await signins(w, [vpn])).toMatchObject({ alerts_new: 2 });
    let got = await alerts(w);
    expect(got.map((a) => [a.kind, a.severity, a.correlated_alert_id, a.detail.correlated_with]).sort()).toEqual([
      ["account.impossible_travel", "medium", null, undefined],
      ["account.risky_signin", "medium", null, undefined],
    ]);
    expect(await acting(w)).toBe(0);
    // Both carry the sign-in they came from.
    expect((await db.query("select distinct signin_id from alerts where clinic_id = $1", [w.clinic])).rows).toEqual([{ signin_id: vpn.id }]);
    // Reviewer scenarios M1 and M3: this member of staff really is abroad, and Microsoft rates every sign-in from
    // there medium. Each is counted on the alert that is open; nobody is signed out at each sign-in.
    for (const m of [8, 6, 4]) expect(await signins(w, [signin(w, "sara", m, "NL", MEDIUM)])).toMatchObject({ alerts_new: 0, alerts_repeated: 1 });
    expect((await alerts(w)).map((a) => [a.kind, a.severity, a.report_count]).sort()).toEqual([
      ["account.impossible_travel", "medium", 1],
      ["account.risky_signin", "medium", 4],
    ]);
    expect(await acting(w)).toBe(0);
    // A second kind of signal from something ELSE still acts, once.
    await baselined(w);
    await rules(w, ["sara"], [rule(w, "sara", "fwd")]);
    got = await alerts(w, "account.inbox_rule");
    expect(got.map((a) => [a.severity, a.detail.correlated_with !== undefined])).toEqual([["high", true]]);

    // The other order of reading: the new country's sign-in is read first, the one at home after it.
    const v = await world();
    await signins(v, [signin(v, "sara", HISTORY, "CA")]);
    expect(await signins(v, [signin(v, "sara", 30, "BR", MEDIUM)])).toMatchObject({ alerts_new: 1 });
    expect(await signins(v, [signin(v, "sara", 20, "CA")])).toMatchObject({ alerts_new: 1 });
    expect((await alerts(v)).map((a) => [a.kind, a.severity, a.correlated_alert_id])).toEqual([
      ["account.risky_signin", "medium", null],
      ["account.impossible_travel", "medium", null],
    ]);
    expect(await acting(v)).toBe(0);

    // The verdict is written after the travel alert was raised from the same sign-in.
    const u = await world();
    await signins(u, [signin(u, "sara", HISTORY, "CA"), signin(u, "sara", 40, "CA")]);
    const late = signin(u, "sara", 10, "NL");
    await signins(u, [late]);
    await risky(u, [{ ...late, ...MEDIUM }]);
    expect((await alerts(u)).map((a) => [a.kind, a.severity, a.correlated_alert_id])).toEqual([
      ["account.impossible_travel", "medium", null],
      ["account.risky_signin", "medium", null],
    ]);
    expect(await acting(u)).toBe(0);

    // Two DIFFERENT sign-ins are two events: a medium verdict at home, then a new country, act together as before.
    const t = await world();
    await signins(t, [signin(t, "sara", HISTORY, "CA"), signin(t, "sara", 40, "CA", MEDIUM)]);
    await signins(t, [signin(t, "sara", 10, "NL")]);
    const two = await alerts(t);
    expect(two.map((a) => [a.kind, a.severity, a.correlated_alert_id])).toEqual([
      ["account.risky_signin", "medium", null],
      ["account.impossible_travel", "high", two[0]!.id],
    ]);
  });

  it("a new country that Microsoft also rates medium is one event, whichever sign-in record carries the verdict and whichever is read first", async () => {
    const MEDIUM = { risk_level: "medium", risk_state: "atRisk" };
    const acting = async (v: World) => (await one<{ n: number }>("select count(*)::int as n from alerts where clinic_id = $1 and alert_response_action(kind, severity) is not null", [v.clinic])).n;
    const rows = async (v: World) => (await alerts(v)).map((a) => [a.kind, a.dedup_key, a.severity, a.report_count, a.correlated_alert_id]).sort();
    /** A month of history at home and a sign-in there 40 minutes ago. */
    const home = async () => {
      const v = await world();
      await signins(v, [signin(v, "sara", HISTORY, "CA"), signin(v, "sara", 40, "CA")]);
      return v;
    };

    // Reviewer scenario A1a: the VPN goes on and two apps sign in from NL; Microsoft rates the SECOND record only.
    const a = await home();
    await signins(a, [signin(a, "sara", 6, "NL"), signin(a, "sara", 4, "NL", MEDIUM)]);
    expect(await rows(a)).toEqual([
      ["account.impossible_travel", "travel:NL", "medium", 1, null],
      ["account.risky_signin", "signin", "medium", 1, null],
    ]);
    expect(await acting(a)).toBe(0);

    // A1b, its mirror: the first record is rated, the second is not. The same outcome.
    const b = await home();
    await signins(b, [signin(b, "sara", 6, "NL", MEDIUM), signin(b, "sara", 4, "NL")]);
    expect(await rows(b)).toEqual(await rows(a));
    expect(await acting(b)).toBe(0);

    // A1c: both records are read unrated; the verdict arrives later, on the second record only.
    const c = await home();
    const second = signin(c, "sara", 4, "NL");
    await signins(c, [signin(c, "sara", 6, "NL"), second]);
    await risky(c, [{ ...second, ...MEDIUM }]);
    expect(await rows(c)).toEqual(await rows(a));
    expect(await acting(c)).toBe(0);

    // A1d: VPN to NL rated medium, home again, then a second exit country, DE, rated medium.
    const d = await home();
    await signins(d, [signin(d, "sara", 30, "NL", MEDIUM)]);
    await signins(d, [signin(d, "sara", 20, "CA")]);
    await signins(d, [signin(d, "sara", 10, "DE", MEDIUM)]);
    expect(await rows(d)).toEqual([
      ["account.impossible_travel", "travel:DE", "medium", 1, null],
      ["account.impossible_travel", "travel:NL", "medium", 1, null],
      ["account.risky_signin", "signin", "medium", 2, null],
    ]);
    expect(await acting(d)).toBe(0);

    // Reviewer scenario A6, THE CONSEQUENCE: an intruder abroad whose every sign-in Microsoft rates medium, all from
    // one new country, is recorded and not signed out...
    const e = await home();
    for (const m of [12, 10, 8, 6, 4, 2]) await signins(e, [signin(e, "sara", m, "RU", MEDIUM)]);
    expect(await rows(e)).toEqual([
      ["account.impossible_travel", "travel:RU", "medium", 1, null],
      ["account.risky_signin", "signin", "medium", 6, null],
    ]);
    expect(await acting(e)).toBe(0);
    // ...until another KIND of signal arrives: a rule (or a consent) beside either of them acts.
    await baselined(e);
    await rules(e, ["sara"], [rule(e, "sara", "fwd")]);
    expect((await alerts(e, "account.inbox_rule")).map((x) => [x.severity, x.detail.correlated_with !== undefined])).toEqual([["high", true]]);
    expect(await acting(e)).toBe(1);

    // The exception is about that pair only. A medium verdict in one country and a new country that is another one
    // are two events and still make each other high (the test above); and Microsoft's HIGH verdict acts alone,
    // on a second record from the country a travel alert is about as anywhere.
    const h = await home();
    await signins(h, [signin(h, "sara", 6, "NL")]);
    await signins(h, [signin(h, "sara", 4, "NL", { risk_level: "high", risk_state: "atRisk" })]);
    expect((await alerts(h, "account.risky_signin")).map((x) => x.severity)).toEqual(["high"]);
    expect(await acting(h)).toBe(1);
    // Outside the travel window the two are no longer one event.
    const o = await home();
    await signins(o, [signin(o, "sara", 30, "NL")]);
    await db.query("update platform_settings set account_travel_window_minutes = 10");
    try {
      await signins(o, [signin(o, "sara", 2, "NL", MEDIUM)]);
    } finally {
      await db.query("update platform_settings set account_travel_window_minutes = 120");
    }
    expect((await alerts(o, "account.risky_signin")).map((x) => [x.severity, x.detail.correlated_with])).toEqual([["high", "account.impossible_travel"]]);
  });

  it("a country last seen more than 30 days ago counts as new again", async () => {
    const w = await world();
    await signins(w, [signin(w, "sara", 45 * 1440, "FR"), signin(w, "sara", 60, "CA")]);
    expect(await signins(w, [signin(w, "sara", 30, "FR")])).toMatchObject({ alerts_new: 1 });
  });

  it("the window is a setting, and outside it nothing fires", async () => {
    const w = await world();
    await signins(w, [signin(w, "sara", HISTORY, "CA"), signin(w, "sara", 200, "CA")]);
    // 170 minutes apart: outside the default 120.
    expect(await signins(w, [signin(w, "sara", 30, "RU")])).toMatchObject({ alerts_new: 0 });
    await db.query("update platform_settings set account_travel_window_minutes = 180");
    try {
      // The same distance on another account, with the window widened to hold it.
      const v = await world();
      await signins(v, [signin(v, "sara", HISTORY, "CA"), signin(v, "sara", 200, "CA")]);
      expect(await signins(v, [signin(v, "sara", 30, "CN")])).toMatchObject({ alerts_new: 1 });
    } finally {
      await db.query("update platform_settings set account_travel_window_minutes = 120");
    }
  });

  it("a sign-in for an account that is not synced, or was removed, raises nothing and is counted", async () => {
    const w = await world();
    const stranger = { ...signin(w, "sara", 10, "CA", { risk_level: "high", risk_state: "atRisk" }), account: randomUUID() };
    expect(await signins(w, [stranger])).toMatchObject({ signins: 1, unknown_accounts: 1, alerts_new: 0 });
    await db.query("update identity_accounts set removed_at = now(), user_id = null where id = $1", [w.acct.sara!.account]);
    expect(await signins(w, [signin(w, "sara", 9, "CA", { risk_level: "high", risk_state: "atRisk" })])).toMatchObject({ unknown_accounts: 1, alerts_new: 0 });
    expect(await alerts(w)).toEqual([]);
  });

  it("no account keeps more than 64 countries", async () => {
    const w = await world();
    const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const rows = [];
    for (let i = 0; i < 80; i++) rows.push(signin(w, "sara", 20000 - i * 200, `${letters[Math.floor(i / 26)]}${letters[i % 26]}`));
    await signins(w, rows);
    expect((await one<{ n: number }>("select count(*)::int as n from account_signin_countries where account_id = $1", [w.acct.sara!.account])).n).toBe(64);
  });
});

describe("inbox rules", () => {
  it("a new rule that deletes security mail is a high alert; one that forwards outside, or marks security mail as read, is recorded at medium; an ordinary rule is none", async () => {
    const w = await world(["sara", "omar", "lena", "noor", "ines"]);
    await baselined(w);
    const counts = await rules(w, ["sara", "omar", "lena", "noor", "ines"], [
      rule(w, "sara", "fwd", { name: "Backup", actions: "forward", forward_domains: "evil.example" }),
      rule(w, "omar", "hide", { name: ".", actions: "delete", forward_domains: null, matched_words: "password reset,phishing" }),
      // What the connector would not send, and the database would not act on if it did:
      // a rule that files newsletters (a move with no security word, no outside address).
      rule(w, "lena", "news", { name: "Newsletters", actions: "move", forward_domains: null, matched_words: null }),
      // Reviewer scenario N9: files verification-code mail and marks it as read. Recorded, and nobody is signed out.
      rule(w, "noor", "read", { name: "Codes", actions: "mark_read,move", forward_domains: null, matched_words: "verification code" }),
      // Files them into a folder that is not known to hide mail: recorded, no more.
      rule(w, "ines", "file", { name: "IT", actions: "move", forward_domains: null, matched_words: "security alert" }),
    ]);
    expect(counts).toMatchObject({ rules: 5, alerts_new: 4, rejected: 0 });
    const got = await alerts(w);
    const by = (n: string) => got.filter((a) => a.account_id === w.acct[n]!.account).map((a) => [a.kind, a.severity]);
    expect(by("sara")).toEqual([["account.inbox_rule", "medium"]]);
    expect(by("omar")).toEqual([["account.inbox_rule", "high"]]);
    expect(by("lena")).toEqual([]);
    expect(by("noor")).toEqual([["account.inbox_rule", "medium"]]);
    expect((await one<{ n: number }>("select count(*)::int as n from alerts where clinic_id = $1 and alert_response_action(kind, severity) is not null", [w.clinic])).n).toBe(1);
    expect(by("ines")).toEqual([["account.inbox_rule", "medium"]]);
    const sara = got.find((a) => a.account_id === w.acct.sara!.account)!;
    expect(sara.detail).toEqual({ rule_name: "Backup", actions: "forward", forward_domains: "evil.example", baseline: "false" });
    expect(sara.dedup_key).toBe(`rule:${fp("fwd").slice(0, 32)}`);
    const omar = got.find((a) => a.account_id === w.acct.omar!.account)!;
    expect(omar.detail).toEqual({ rule_name: ".", actions: "delete", matched_words: "password reset,phishing", baseline: "false" });
  });

  it("a legitimate forward to a partner clinic, and each later edit of it, is recorded and never acted on", async () => {
    const w = await world(["omar"]);
    await baselined(w);
    // Reviewer scenario B: a forward to the accountant, then a second recipient elsewhere.
    await rules(w, ["omar"], [rule(w, "omar", "books", { name: "Invoices", forward_domains: "accountant.example" })]);
    await rules(w, ["omar"], [rule(w, "omar", "books+payroll", { name: "Invoices", forward_domains: "accountant.example,payroll-co.example" })]);
    const got = await alerts(w);
    expect(got.map((a) => [a.kind, a.severity, a.correlated_alert_id])).toEqual([
      ["account.inbox_rule", "medium", null],
      ["account.inbox_rule", "medium", null],
    ]);
    expect((await one<{ n: number }>("select count(*)::int as n from alerts where clinic_id = $1 and alert_response_action(kind, severity) is not null", [w.clinic])).n).toBe(0);
  });

  it("a rule or a mailbox too large to read fully is a medium alert of its own, and takes no part in correlation", async () => {
    const w = await world(["sara"]);
    await baselined(w);
    await rules(w, ["sara"], [rule(w, "sara", "huge", { name: "Big", actions: null, forward_domains: null, matched_words: null, oversize: "recipients" })]);
    let got = await alerts(w);
    expect(got.map((a) => [a.severity, a.detail])).toEqual([["medium", { rule_name: "Big", oversize: "recipients", baseline: "false" }]]);
    // A medium-risk sign-in beside it stays medium: "we could not read it all" is not a second signal.
    await signins(w, [signin(w, "sara", 5, "CA", { risk_level: "medium", risk_state: "atRisk" })]);
    got = await alerts(w);
    expect(got.map((a) => a.severity)).toEqual(["medium", "medium"]);
    expect(got.every((a) => a.correlated_alert_id === null)).toBe(true);
  });

  it("a rule that deletes all mail, and a rule too large to read that is known to delete, are recorded at medium and act beside another kind of signal", async () => {
    // Reviewer scenario N4.
    const w = await world(["sara", "omar", "lena"]);
    await baselined(w);
    expect(
      await rules(w, ["sara", "omar", "lena"], [
        rule(w, "sara", "all", { name: "x", actions: "delete", forward_domains: null, matched_words: null, all_mail: "true" }),
        rule(w, "omar", "padded", { name: "y", actions: "delete", forward_domains: null, matched_words: null, oversize: "conditions" }),
        // A value outside the closed list is dropped, and then this is an ordinary deleting rule: nothing.
        rule(w, "lena", "odd", { name: "z", actions: "delete", forward_domains: null, matched_words: null, all_mail: "yes" }),
      ]),
    ).toMatchObject({ rules: 3, alerts_new: 2, rejected: 0 });
    let got = await alerts(w);
    expect(got).toHaveLength(2);
    const of = (n: string) => got.filter((a) => a.account_id === w.acct[n]!.account).map((a) => [a.severity, a.detail]);
    expect(of("sara")).toEqual([["medium", { rule_name: "x", actions: "delete", all_mail: "true", baseline: "false" }]]);
    expect(of("omar")).toEqual([["medium", { rule_name: "y", actions: "delete", oversize: "conditions", baseline: "false" }]]);
    // Beside a medium-risk sign-in of the same account each of them counts as a second kind.
    await signins(w, [
      signin(w, "sara", 5, "CA", { risk_level: "medium", risk_state: "atRisk" }),
      signin(w, "omar", 5, "CA", { risk_level: "medium", risk_state: "atRisk" }),
    ]);
    got = await alerts(w, "account.risky_signin");
    expect(got.map((a) => [a.severity, a.detail.correlated_with])).toEqual([
      ["high", "account.inbox_rule"],
      ["high", "account.inbox_rule"],
    ]);
  });

  it("a rule is reported once however often it is read, and a changed rule is a new one", async () => {
    const w = await world();
    await baselined(w);
    await rules(w, ["sara"], [rule(w, "sara", "r1")]);
    for (let i = 0; i < 3; i++) expect(await rules(w, ["sara"], [rule(w, "sara", "r1")])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
    expect(await alerts(w)).toHaveLength(1);
    expect((await alerts(w))[0]!.report_count).toBe(1);
    // Dismissed by a person: reading the rule again does not bring the alert back.
    await db.query("update alerts set status = 'dismissed', resolution_reason = 'known', resolved_by = 'technician:t' where clinic_id = $1", [w.clinic]);
    await rules(w, ["sara"], [rule(w, "sara", "r1")]);
    expect(await alerts(w)).toHaveLength(1);
    await rules(w, ["sara"], [rule(w, "sara", "r1-changed")]);
    expect(await alerts(w)).toHaveLength(2);
  });

  it("rules that were there when an account was first read are reported at medium and lead to nothing", async () => {
    const w = await world(["sara", "omar"]);
    // Sara's first reading: a long-standing forward to her accountant.
    await rules(w, ["sara"], [rule(w, "sara", "old")]);
    let got = await alerts(w);
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({ severity: "medium" });
    expect(got[0]!.detail.baseline).toBe("true");
    expect((await one<{ a: string | null }>("select alert_response_action(kind, severity) as a from alerts where id = $1", [got[0]!.id])).a).toBeNull();
    // Her second reading: a hiding rule that is new since. The same kind of rule found at
    // her first reading would have been medium.
    await rules(w, ["sara"], [rule(w, "sara", "old"), hide(w, "sara", "new")]);
    got = await alerts(w);
    expect(got.map((a) => [a.severity, a.detail.baseline]).sort()).toEqual([["high", "false"], ["medium", "true"]]);
    // Omar's first reading comes later, and is his own baseline.
    await rules(w, ["omar"], [hide(w, "omar", "omar-old")]);
    expect((await alerts(w)).filter((a) => a.account_id === w.acct.omar!.account).map((a) => [a.severity, a.detail.baseline])).toEqual([["medium", "true"]]);
  });

  it("a mailbox whose rules were read only part of the way is judged but not baselined, and says so", async () => {
    const w = await world(["sara", "omar"]);
    const [sara, omar] = [w.acct.sara!.ext, w.acct.omar!.ext];
    const state = async (n: string) =>
      one<{ baselined: boolean; partial: boolean }>("select rules_baselined_at is not null as baselined, rules_partial_at is not null as partial from account_signal_state where account_id = $1", [w.acct[n]!.account]);
    // Sara's list was cut at the page limit; Omar's was read to the end.
    const partial = { ...rule(w, "sara", "rules-not-read", { name: "", actions: null, forward_domains: null, oversize: "rules" }) };
    expect(await signals(w, { rules: { state: "ok", attempted: [sara, omar], read: [omar], partial: [sara], rows: [hide(w, "sara", "early"), partial] } })).toMatchObject({ rules: 2, alerts_new: 2 });
    expect(await state("sara")).toEqual({ baselined: false, partial: true });
    expect(await state("omar")).toEqual({ baselined: true, partial: false });
    expect((await one<{ n: number }>("select rules_partial as n from account_signal_cursors where integration_id = $1", [w.integration])).n).toBe(1);
    // What was found on the pages that were read is reported (as "already there": no baseline yet),
    // and one alert says the list was not read to its end.
    const got = (await alerts(w)).map((a) => [a.severity, a.detail.actions ?? null, a.detail.oversize ?? null, a.detail.baseline]);
    expect(got.sort()).toEqual([["medium", "delete", null, "true"], ["medium", null, "rules", "true"]].sort());
    // Still not read to the end: said once, not at every poll.
    expect(await signals(w, { rules: { state: "ok", attempted: [sara], read: [], partial: [sara], rows: [hide(w, "sara", "early"), partial] } })).toMatchObject({ alerts_new: 0 });
    // Once the whole list is read, the mailbox is baselined, and a rule new after that is judged in full.
    await rules(w, ["sara"], [hide(w, "sara", "early")]);
    expect(await state("sara")).toEqual({ baselined: true, partial: false });
    expect((await one<{ n: number }>("select rules_partial as n from account_signal_cursors where integration_id = $1", [w.integration])).n).toBe(0);
    await rules(w, ["sara"], [hide(w, "sara", "early"), hide(w, "sara", "later")]);
    expect((await alerts(w)).map((a) => a.severity).sort()).toEqual(["high", "medium", "medium"]);
  });

  it("a mailbox that could not be read is not baselined, and rules sent for it are ignored", async () => {
    const w = await world(["sara"]);
    const ext = w.acct.sara!.ext;
    // Tried, not read: goes to the back of the queue, nothing else.
    expect(await signals(w, { rules: { state: "ok", attempted: [ext], read: [], rows: [rule(w, "sara", "x")] } })).toMatchObject({ rules: 0, alerts_new: 0 });
    expect(await one("select rules_checked_at is not null as checked, rules_baselined_at is null as fresh from account_signal_state where account_id = $1", [w.acct.sara!.account])).toEqual({ checked: true, fresh: true });
    // So its first real reading is still a baseline.
    await rules(w, ["sara"], [rule(w, "sara", "x")]);
    expect((await alerts(w)).map((a) => a.severity)).toEqual(["medium"]);
  });
});

describe("application consents", () => {
  it("a new consent of mail or file scopes to an unverified application is recorded at medium; the first reading is a baseline", async () => {
    const w = await world(["sara", "omar"]);
    await rules(w, ["sara", "omar"], []);
    // First complete reading of the tenant's consents: what was already there.
    await grants(w, [grant(w, "sara", "old-grant")]);
    let got = await alerts(w);
    expect(got.map((a) => [a.kind, a.severity, a.detail.baseline])).toEqual([["account.app_consent", "medium", "true"]]);
    const appId = randomUUID();
    const counts = await grants(w, [grant(w, "sara", "old-grant"), grant(w, "omar", "new-grant", { app_name: "PDF Tools", app_id: appId.toUpperCase(), scopes: "Mail.ReadWrite Files.Read.All User.Read" })]);
    expect(counts).toMatchObject({ grants: 2, alerts_new: 1 });
    got = await alerts(w);
    const omar = got.find((a) => a.account_id === w.acct.omar!.account)!;
    expect(omar).toMatchObject({ kind: "account.app_consent", severity: "medium", dedup_key: `grant:${fp("new-grant").slice(0, 32)}` });
    expect((await one<{ a: string | null }>("select alert_response_action(kind, severity) as a from alerts where id = $1", [omar.id])).a).toBeNull();
    expect(omar.detail).toEqual({ app_name: "PDF Tools", app_id: appId, scopes: "Mail.ReadWrite Files.Read.All User.Read", consent_type: "Principal", baseline: "false" });
    // Read again: nothing more.
    expect(await grants(w, [grant(w, "omar", "new-grant")])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
  });

  it("the baseline ends only with a complete reading", async () => {
    const w = await world();
    await grants(w, [grant(w, "sara", "g1")], false);
    await grants(w, [grant(w, "sara", "g2")], false);
    expect((await alerts(w)).map((a) => a.severity)).toEqual(["medium", "medium"]);
    await grants(w, [grant(w, "sara", "g1"), grant(w, "sara", "g2")], true);
    await grants(w, [grant(w, "sara", "g3")], false);
    expect((await alerts(w)).map((a) => a.detail.baseline).sort()).toEqual(["false", "true", "true"]);
  });

  it("a consent without the facts the rule needs raises nothing", async () => {
    const w = await world();
    await baselined(w);
    expect(await grants(w, [
      grant(w, "sara", "no-scopes", { scopes: "" }),
      grant(w, "sara", "bad-app", { app_id: "x" }),
      { ...grant(w, "sara", "stranger"), account: randomUUID() },
      { ...grant(w, "sara", "bad-fp"), fingerprint: "short" },
    ])).toMatchObject({ alerts_new: 0 });
    expect(await alerts(w)).toEqual([]);
  });
});

describe("the response policy at work: correlation, and what follows a response", () => {
  const actionOf = async (alert: string) => (await one<{ a: string | null }>("select alert_response_action(kind, severity) as a from alerts where id = $1", [alert])).a;
  const age = async (w: World, hours: number) => {
    await db.query("alter table alerts disable trigger user");
    await db.query("update alerts set created_at = created_at - make_interval(hours => $2) where clinic_id = $1", [w.clinic, hours]);
    await db.query("alter table alerts enable trigger user");
  };
  /** A detection request that was decided and not run (kill switch: deny; no autonomy grant: shadow). */
  const notRun = (w: World, who: string, outcome: string) =>
    id(
      `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, params, status)
       values ($1, 'account.revoke_sessions', $2, 'detection', 'account', $3, 'test', '{}', 'not_run') returning id`,
      [w.clinic, w.acct[who]!.user, outcome],
    );
  const HIGH = { risk_level: "high", risk_state: "atRisk" };

  it("two different kinds for one account within 24 hours: the later alert is raised to high, and only it", async () => {
    const w = await world(["sara", "omar"]);
    await baselined(w);
    // Sara: impossible travel, then a new forward to an outside address. Neither acts alone.
    await signins(w, [signin(w, "sara", HISTORY, "CA"), signin(w, "sara", 60, "CA")]);
    await signins(w, [signin(w, "sara", 30, "RU")]);
    await rules(w, ["sara"], [rule(w, "sara", "fwd")]);
    let got = (await alerts(w)).filter((a) => a.account_id === w.acct.sara!.account);
    expect(got.map((a) => [a.kind, a.severity])).toEqual([
      ["account.impossible_travel", "medium"],
      ["account.inbox_rule", "high"],
    ]);
    expect(got[0]!.correlated_alert_id).toBeNull();
    expect(got[0]!.detail.correlated_with).toBeUndefined();
    expect(got[1]!.correlated_alert_id).toBe(got[0]!.id);
    expect(got[1]!.detail).toMatchObject({ correlated_with: "account.impossible_travel", actions: "forward", baseline: "false" });
    expect(await actionOf(got[0]!.id)).toBeNull();
    expect(await actionOf(got[1]!.id)).toBe("account.revoke_sessions");
    expect((await audits(w, "alert.reported")).map((a) => a.detail.correlated_alert_id)).toEqual([null, got[0]!.id]);
    // One pair, one high alert: a second forward beside the same travel alert is recorded, no more.
    await rules(w, ["sara"], [rule(w, "sara", "fwd2", { forward_domains: "other.example" })]);
    got = (await alerts(w)).filter((a) => a.account_id === w.acct.sara!.account);
    expect(got.map((a) => [a.severity, a.correlated_alert_id])).toEqual([["medium", null], ["high", got[0]!.id], ["medium", null]]);

    // Omar: the other order. The forward is seen first, the travel after it: the travel alert is the later one.
    await rules(w, ["omar"], [rule(w, "omar", "o-fwd")]);
    await signins(w, [signin(w, "omar", HISTORY, "CA"), signin(w, "omar", 50, "CA")]);
    await signins(w, [signin(w, "omar", 20, "BR")]);
    const omar = (await alerts(w)).filter((a) => a.account_id === w.acct.omar!.account);
    expect(omar.map((a) => [a.kind, a.severity, a.correlated_alert_id])).toEqual([
      ["account.inbox_rule", "medium", null],
      ["account.impossible_travel", "high", omar[0]!.id],
    ]);
    // Another account's alerts are never a partner: nothing of Sara's raised Omar's first alert.
    expect(omar[0]!.detail.correlated_with).toBeUndefined();
  });

  it("no correlation: the same kind twice, a signal more than 24 hours away, a dismissed alert, something that was already there", async () => {
    // The same kind twice.
    const a = await world();
    await baselined(a);
    await rules(a, ["sara"], [rule(a, "sara", "one"), rule(a, "sara", "two", { forward_domains: "b.example" })]);
    expect((await alerts(a)).map((x) => x.severity)).toEqual(["medium", "medium"]);

    // A medium-risk sign-in 25 hours before the rule was first seen: too far apart. 23 hours: together.
    for (const [hours, severity] of [[25, "medium"], [23, "high"]] as const) {
      const b = await world();
      await baselined(b);
      await signins(b, [signin(b, "sara", hours * 60, "CA", { risk_level: "medium", risk_state: "atRisk" })]);
      await rules(b, ["sara"], [rule(b, "sara", "fwd")]);
      expect((await alerts(b)).map((x) => [x.kind, x.severity]), String(hours)).toEqual([
        ["account.risky_signin", "medium"],
        ["account.inbox_rule", severity],
      ]);
    }

    // A person dismissed the first alert as legitimate: it no longer counts.
    const c = await world();
    await baselined(c);
    await signins(c, [signin(c, "sara", 30, "CA", { risk_level: "medium", risk_state: "atRisk" })]);
    await db.query("update alerts set status = 'dismissed', resolution_reason = 'known', resolved_by = 'technician:t' where clinic_id = $1", [c.clinic]);
    await rules(c, ["sara"], [rule(c, "sara", "fwd")]);
    expect((await alerts(c)).map((x) => [x.kind, x.severity])).toEqual([
      ["account.risky_signin", "medium"],
      ["account.inbox_rule", "medium"],
    ]);

    // A forward that was there when the mailbox was first read is never a partner, and is never raised itself.
    const d = await world();
    await rules(d, ["sara"], [rule(d, "sara", "old")]);
    await grants(d, []);
    await grants(d, [grant(d, "sara", "g")]);
    await signins(d, [signin(d, "sara", 5, "CA", { risk_level: "medium", risk_state: "atRisk" })]);
    const got = await alerts(d);
    expect(got.map((x) => [x.kind, x.severity, x.detail.baseline ?? null])).toEqual([
      ["account.inbox_rule", "medium", "true"],
      ["account.app_consent", "medium", "false"],
      // The sign-in and the consent are two kinds: the later one is raised.
      ["account.risky_signin", "high", null],
    ]);
    expect(got[2]!.correlated_alert_id).toBe(got[1]!.id);
  });

  it("after a revocation, a sign-in from the alerted country is a new alert: the alerted country never became trusted history", async () => {
    // Reviewer scenario E. Steady state: Canada. Then Canada and Russia inside the window.
    const w = await world();
    await baselined(w);
    await signins(w, [signin(w, "sara", HISTORY, "CA"), signin(w, "sara", 60, "CA")]);
    await signins(w, [signin(w, "sara", 30, "RU")]);
    const country = async (c: string) =>
      one<{ suspect: boolean }>("select suspect_at is not null as suspect from account_signin_countries where account_id = $1 and country = $2", [w.acct.sara!.account, c]);
    expect(await country("RU")).toEqual({ suspect: true });
    expect(await country("CA")).toEqual({ suspect: false });
    // More from there before anything was revoked: the open alert already says it.
    expect(await signins(w, [signin(w, "sara", 20, "RU")])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
    // A second kind of signal makes it high, and the sessions are revoked.
    await rules(w, ["sara"], [rule(w, "sara", "fwd")]);
    const [travel, forward] = await alerts(w);
    expect(forward).toMatchObject({ severity: "high", correlated_alert_id: travel!.id });
    const r = await revocation(w, "sara");
    await respond(w, forward!.id, r.request, "execute", "responding");
    await carryOut(w, r.command, "sara");
    expect((await alerts(w)).map((a) => a.status)).toEqual(["open", "contained"]);

    // The intruder still has the password and signs in again from the same country.
    await new Promise((res) => setTimeout(res, 1100));
    expect(await signins(w, [signin(w, "sara", 0, "RU", { city: "Moscow" })])).toMatchObject({ alerts_new: 1, alerts_repeated: 0 });
    let got = await alerts(w);
    expect(got.map((a) => [a.kind, a.status, a.report_count])).toEqual([
      ["account.impossible_travel", "open", 1],
      ["account.inbox_rule", "contained", 1],
      ["account.impossible_travel", "open", 1],
    ]);
    expect(got[2]).toMatchObject({ dedup_key: "travel:RU", severity: "medium", response_outcome: null });
    expect(got[2]!.detail).toMatchObject({ country: "RU", city: "Moscow", after_revocation: "true" });
    // One pair led to one revocation: the same pair does not lead to a second one by itself.
    expect(got[2]!.correlated_alert_id).toBeNull();
    expect(await country("RU")).toEqual({ suspect: true });
    // Again from there: counted on the new alert. From home: nothing.
    expect(await signins(w, [signin(w, "sara", 0, "RU"), signin(w, "sara", 0, "CA")])).toMatchObject({ alerts_new: 0, alerts_repeated: 1 });
    // A person looks and dismisses the alert: the place is the owner's own, and is trusted from then on.
    await db.query("update alerts set status = 'dismissed', resolution_reason = 'on holiday', resolved_by = 'technician:t' where id = $1", [got[2]!.id]);
    expect(await country("RU")).toEqual({ suspect: false });
    expect(await signins(w, [signin(w, "sara", 0, "RU")])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
    got = await alerts(w);
    expect(got).toHaveLength(3);

    // Closing instead (dealt with, not "legitimate") leaves the country suspect.
    const v = await world();
    await signins(v, [signin(v, "sara", HISTORY, "CA"), signin(v, "sara", 60, "CA")]);
    await signins(v, [signin(v, "sara", 30, "RU")]);
    await db.query("update alerts set status = 'closed', resolution_reason = 'password reset', resolved_by = 'technician:t' where clinic_id = $1", [v.clinic]);
    expect((await one<{ suspect: boolean }>("select suspect_at is not null as suspect from account_signin_countries where account_id = $1 and country = 'RU'", [v.acct.sara!.account])).suspect).toBe(true);
    // A person revoking the sessions by hand counts as a revocation too.
    const manual = await revocation(v, "sara");
    await db.query("update action_requests set requested_by = 'technician', requester_id = 't' where id = $1", [manual.request]).catch(() => undefined);
    await carryOut(v, manual.command, "sara");
    await new Promise((res) => setTimeout(res, 1100));
    expect(await signins(v, [signin(v, "sara", 0, "RU")])).toMatchObject({ alerts_new: 1 });
    expect((await alerts(v)).at(-1)!.detail).toMatchObject({ after_revocation: "true" });
  });

  it("a suspect country does not make an account's history established", async () => {
    const w = await world();
    await signins(w, [signin(w, "sara", HISTORY, "CA"), signin(w, "sara", 60, "CA")]);
    await db.query("update account_signin_countries set suspect_at = now() where account_id = $1", [w.acct.sara!.account]);
    // The only old country is one an alert is about: there is no trusted history to judge a new one against.
    expect(await signins(w, [signin(w, "sara", 30, "BR")])).toMatchObject({ alerts_new: 0 });
    expect(await alerts(w)).toEqual([]);
  });

  it("a verdict Microsoft changes after the sign-in was first read is judged, once per worsening", async () => {
    // Reviewer scenario F / s7: read with no risk, then rated high, then confirmed compromised.
    const w = await world();
    const s = signin(w, "sara", 20, "CA");
    expect(await signins(w, [s])).toMatchObject({ signins: 1, alerts_new: 0 });
    const high = { ...s, ...HIGH };
    // The reading of risky sign-ins brings the same id back with its new verdict.
    expect(await risky(w, [high])).toMatchObject({ signins: 1, alerts_new: 1 });
    expect((await alerts(w)).map((a) => [a.kind, a.severity, a.report_count])).toEqual([["account.risky_signin", "high", 1]]);
    // Read again at the same verdict, by either reading: judged already.
    expect(await risky(w, [high])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
    expect(await signins(w, [high])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
    // Worse still, this time seen through the overlap of the cursor's own reading.
    expect(await signins(w, [{ ...s, risk_level: "high", risk_state: "confirmedCompromised" }])).toMatchObject({ alerts_new: 0, alerts_repeated: 1 });
    expect((await alerts(w)).map((a) => [a.kind, a.severity, a.report_count])).toEqual([["account.risky_signin", "critical", 2]]);
    // A verdict that got better, or the same one again, is not judged.
    expect(await risky(w, [{ ...s, risk_level: "high", risk_state: "remediated" }, high])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
    expect((await one<{ r: number }>("select risk_rank as r from account_signins_seen where integration_id = $1 and signin_id = $2", [w.integration, s.id])).r).toBe(3);

    // A sign-in met first through the risk reading is judged there, and not a second time by the cursor's.
    const v = await world();
    const t = signin(v, "sara", 600, "CA", { risk_level: "none", risk_state: "confirmedCompromised" });
    expect(await risky(v, [t])).toMatchObject({ alerts_new: 1 });
    expect(await signins(v, [t])).toMatchObject({ alerts_new: 0, alerts_repeated: 0 });
    expect((await alerts(v)).map((a) => [a.severity, a.report_count])).toEqual([["critical", 1]]);
    // A sign-in is remembered for as long as it can be read again (48 hours of risk reading).
    const old = signin(v, "sara", 49 * 60, "CA");
    await signins(v, [old, signin(v, "sara", 1, "CA")]);
    expect((await one<{ n: number }>("select count(*)::int as n from account_signins_seen where integration_id = $1 and signin_id = $2", [v.integration, old.id])).n).toBe(1);
  });

  it("a backlog of old rules cannot crowd out a critical sign-in: high and critical have their own allowance", async () => {
    // Reviewer scenario s2: 25 accounts, 24 mailboxes with a long-standing forward each.
    const names = Array.from({ length: 25 }, (_, i) => `u${i}`);
    const w = await world(names);
    await grants(w, []);
    const old = names.slice(0, 24);
    expect(await rules(w, old, old.map((n) => rule(w, n, `old-${n}`)))).toMatchObject({ alerts_new: 20, capped: 4 });
    // The general allowance is used up. A confirmed-compromised sign-in for the 25th account is raised all the same.
    expect(await signins(w, [signin(w, "u24", 5, "CA", { risk_state: "confirmedCompromised" })])).toMatchObject({ alerts_new: 1, capped: 0, waiting: 0 });
    const got = (await alerts(w)).filter((a) => a.account_id === w.acct.u24!.account);
    expect(got.map((a) => [a.kind, a.severity])).toEqual([["account.risky_signin", "critical"]]);
    // And the other way round: urgent alerts do not use up the room of the ordinary ones.
    await db.query("update platform_settings set account_urgent_alerts_per_clinic_per_hour = 1");
    try {
      const v = await world(["sara", "omar"]);
      await baselined(v);
      await signins(v, [signin(v, "sara", 5, "CA", HIGH)]);
      expect(await rules(v, ["omar"], [rule(v, "omar", "fwd")])).toMatchObject({ alerts_new: 1, capped: 0 });
    } finally {
      await db.query("update platform_settings set account_urgent_alerts_per_clinic_per_hour = 20");
    }
  });

  it("a high sign-in signal the allowance refuses waits and is raised at the next poll with room; none is dropped silently", async () => {
    await db.query("update platform_settings set account_urgent_alerts_per_clinic_per_hour = 1");
    try {
      const w = await world(["sara", "omar", "lena", "noor", "ines"]);
      const waiting = async () => (await one<{ n: number }>("select count(*)::int as n from account_signals_pending where clinic_id = $1", [w.clinic])).n;
      await signins(w, [signin(w, "sara", 9, "CA", HIGH)]);
      const critical = signin(w, "omar", 8, "CA", { risk_state: "confirmedCompromised" });
      expect(await signins(w, [critical])).toMatchObject({ alerts_new: 0, capped: 1, waiting: 1, dropped: 0 });
      expect((await audits(w, "account_alerts.capped")).map((a) => a.detail)).toEqual([{ integration_id: w.integration, count: 1, waiting: 1 }]);
      expect((await alerts(w)).filter((a) => a.account_id === w.acct.omar!.account)).toEqual([]);
      // Still no room at the next poll: it keeps waiting. The sign-in itself is not judged twice.
      expect(await signins(w, [critical])).toMatchObject({ alerts_new: 0, alerts_repeated: 0, waiting: 1 });
      // An hour later there is room: raised before anything new, with the sign-in's own time.
      await age(w, 2);
      expect(await signins(w, [])).toMatchObject({ alerts_new: 1, waiting: 0 });
      const omar = (await alerts(w)).filter((a) => a.account_id === w.acct.omar!.account);
      expect(omar.map((a) => [a.kind, a.severity, a.status])).toEqual([["account.risky_signin", "critical", "open"]]);
      expect(omar[0]!.signal_at.toISOString().replace(".000Z", "Z")).toBe(critical.at);
      expect(await waiting()).toBe(0);

      // One that waited seven days is given up, with an audit entry.
      await signins(w, [signin(w, "lena", 7, "CA", HIGH)]);
      expect(await waiting()).toBe(1);
      await db.query("update account_signals_pending set queued_at = queued_at - interval '8 days' where clinic_id = $1", [w.clinic]);
      expect(await signins(w, [])).toMatchObject({ alerts_new: 0, dropped: 1, waiting: 0 });
      expect((await audits(w, "account_alerts.dropped")).map((a) => a.detail)).toEqual([{ integration_id: w.integration, no_room: 0, too_old: 1 }]);

      // The waiting list is bounded: when it is full, the signal is counted as dropped, with an audit entry.
      await db.query(
        `insert into account_signals_pending (clinic_id, account_id, kind, detail, dedup_key, signal_at)
         select $1, $2, 'account.risky_signin', '{"risk_state":"atRisk","risk_level":"high"}', 'signin', now() - make_interval(secs => g)
         from generate_series(1, 500) g`,
        [w.clinic, w.acct.ines!.account],
      );
      expect(await signins(w, [signin(w, "noor", 6, "CA", HIGH)])).toMatchObject({ alerts_new: 0, dropped: 1, waiting: 500 });
      expect((await audits(w, "account_alerts.dropped")).map((a) => a.detail).at(-1)).toEqual({ integration_id: w.integration, no_room: 1, too_old: 0 });
      expect(await chainIntact(w)).toBe(true);
    } finally {
      await db.query("update platform_settings set account_urgent_alerts_per_clinic_per_hour = 20");
    }
  });

  it("one signal that cannot be stored does not fail the batch: the others are judged and the cursor moves", async () => {
    const w = await world(["sara", "omar"]);
    await baselined(w);
    // A time that fits the pattern and is not a time: that row is left out, the batch is not refused.
    const notATime = { ...signin(w, "sara", 9, "CA", { risk_state: "confirmedCompromised" }), at: "2026-99-99T00:00:00Z" };
    expect(await signins(w, [notATime, signin(w, "omar", 8, "CA", { risk_level: "medium", risk_state: "atRisk" })])).toMatchObject({ signins: 1, alerts_new: 1, failed: 0 });

    // Rows that raise an error inside the database (here: made to, by a trigger that exists in this test only).
    await db.query(`create function test_boom() returns trigger language plpgsql set search_path = pg_catalog as $$ begin raise exception 'boom'; end $$`);
    await db.query(`create trigger test_boom_signin before insert on account_signins_seen for each row when (new.signin_id = 'boom') execute function test_boom()`);
    await db.query(`create trigger test_boom_object before insert on account_seen_objects for each row when (new.fingerprint = '${fp("boom")}') execute function test_boom()`);
    try {
      const ids = [w.acct.sara!.ext, w.acct.omar!.ext];
      const counts = await full(w, {
        signins: { state: "ok", complete: true, rows: [{ ...signin(w, "sara", 7, "CA", { risk_state: "confirmedCompromised" }), id: "boom" }, signin(w, "sara", 6, "CA", HIGH)] },
        rules: { state: "ok", attempted: ids, read: ids, partial: [], rows: [rule(w, "omar", "boom"), hide(w, "omar", "hide")] },
        grants: { state: "ok", complete: true, rows: [{ ...grant(w, "omar", "boom") }, grant(w, "sara", "g")] },
      });
      expect(counts).toMatchObject({ failed: 3, signins: 2, rules: 2, grants: 2 });
      // What could be stored was: Sara's high sign-in and her consent, Omar's hiding rule.
      const got = (await alerts(w)).map((a) => [a.account_id === w.acct.sara!.account ? "sara" : "omar", a.kind]).sort();
      expect(got).toEqual([
        ["omar", "account.inbox_rule"],
        ["omar", "account.risky_signin"],
        ["sara", "account.app_consent"],
        ["sara", "account.risky_signin"],
      ]);
      expect((await audits(w, "account_signals.rejected")).map((a) => a.detail)).toEqual([{ integration_id: w.integration, failed: 3, rejected: 0 }]);
      // The reading counts as made: no failure, no back-off, and the cursor moved.
      const k = await one<{ s: string; f: number; e: string | null; n: number }>(
        "select signins_state as s, failures as f, last_error as e, signins_failures as n from account_signal_cursors where integration_id = $1",
        [w.integration],
      );
      expect(k).toEqual({ s: "ok", f: 0, e: null, n: 0 });
      expect(await chainIntact(w)).toBe(true);
    } finally {
      await db.query("drop trigger test_boom_signin on account_signins_seen");
      await db.query("drop trigger test_boom_object on account_seen_objects");
      await db.query("drop function test_boom()");
    }
    // Why the connector must clean its text before it sends it: half a surrogate pair written as a JSON
    // escape is refused by the jsonb parser before the function is even entered, whole document and all.
    await expect(signals(w, { rules: { state: "ok", attempted: [], read: [], rows: [rule(w, "sara", "x", { name: "Invoices \ud83d" })] } })).rejects.toMatchObject({ code: "22P02" });
  });

  it("after a response that did not run: a failed revocation is asked for again once; a denied or shadow decision is not, and a paused one not within the hour", async () => {
    // Failed (Graph refused or was down): the next signal after the failure is a new alert, which is answered afresh.
    const w = await world();
    await signins(w, [signin(w, "sara", 30, "CA", HIGH)]);
    const [first] = await alerts(w);
    const r1 = await revocation(w, "sara");
    await respond(w, first!.id, r1.request, "execute", "responding");
    await carryOut(w, r1.command, "sara", "failed");
    expect((await alerts(w))[0]).toMatchObject({ status: "open", response_result: "failed" });
    // A record from before the failure is still the same incident.
    expect(await signins(w, [signin(w, "sara", 29, "CA", HIGH)])).toMatchObject({ alerts_repeated: 1, alerts_new: 0 });
    await new Promise((res) => setTimeout(res, 1100));
    expect(await signins(w, [signin(w, "sara", 0, "CA", HIGH)])).toMatchObject({ alerts_new: 1, alerts_repeated: 0 });
    let got = await alerts(w);
    expect(got.map((a) => [a.status, a.response_outcome, a.response_result])).toEqual([["open", "execute", "failed"], ["open", null, null]]);
    // Once: when that one fails as well, later signals are counted on it and a person has to act.
    const r2 = await revocation(w, "sara");
    await respond(w, got[1]!.id, r2.request, "execute", "responding");
    await carryOut(w, r2.command, "sara", "failed");
    await new Promise((res) => setTimeout(res, 1100));
    expect(await signins(w, [signin(w, "sara", 0, "CA", HIGH)])).toMatchObject({ alerts_new: 0, alerts_repeated: 1 });
    expect(await alerts(w)).toHaveLength(2);

    // Decided and not run: the decision stands. Later signals are counted on the open alert, worst severity kept.
    for (const outcome of ["deny", "shadow", "pause_and_escalate"]) {
      const v = await world();
      await signins(v, [signin(v, "sara", 30, "CA", HIGH)]);
      const [alert] = await alerts(v);
      await respond(v, alert!.id, await notRun(v, "sara", outcome), outcome, "open");
      await new Promise((res) => setTimeout(res, 1100));
      expect(await signins(v, [signin(v, "sara", 0, "CA", { risk_state: "confirmedCompromised" })]), outcome).toMatchObject({ alerts_new: 0, alerts_repeated: 1 });
      got = await alerts(v);
      expect(got.map((a) => [a.status, a.severity, a.response_outcome, a.report_count]), outcome).toEqual([["open", "critical", outcome, 2]]);
    }
  }, 30_000);

  it("a response paused by the hourly limit on accounts is a rate limit: a signal after the hour is decided afresh, once", async () => {
    // Reviewer scenario N7: a phishing wave; this account was the sixth of the hour.
    /** Moves the responses on record `hours` into the past, as time passing would. */
    const responded = async (w: World, hours: number) => {
      await db.query("alter table alerts disable trigger user");
      await db.query("update alerts set responded_at = responded_at - make_interval(hours => $2) where clinic_id = $1 and responded_at is not null", [w.clinic, hours]);
      await db.query("alter table alerts enable trigger user");
    };
    const w = await world();
    await signins(w, [signin(w, "sara", 30, "CA", HIGH)]);
    const [first] = await alerts(w);
    await respond(w, first!.id, await notRun(w, "sara", "pause_and_escalate"), "pause_and_escalate", "open");
    // Within the hour the limit may still be full: counted on the open alert, no new request.
    expect(await signins(w, [signin(w, "sara", 0, "CA", HIGH)])).toMatchObject({ alerts_new: 0, alerts_repeated: 1 });
    // The limit's window has passed. A sign-in from before that is still the paused incident...
    await responded(w, 3);
    expect(await signins(w, [signin(w, "sara", 150, "CA", HIGH)])).toMatchObject({ alerts_new: 0, alerts_repeated: 1 });
    // ...and one from after it is a new alert, with no response yet: the responder decides it afresh.
    expect(await signins(w, [signin(w, "sara", 0, "CA", HIGH)])).toMatchObject({ alerts_new: 1, alerts_repeated: 0 });
    let got = await alerts(w);
    expect(got.map((a) => [a.status, a.severity, a.response_outcome, a.report_count])).toEqual([
      ["open", "high", "pause_and_escalate", 3],
      ["open", "high", null, 1],
    ]);
    expect((await one<{ a: string | null }>("select alert_response_action(kind, severity) as a from alerts where id = $1", [got[1]!.id])).a).toBe("account.revoke_sessions");
    // Once: when that one is paused as well, later signals are counted on it, hour after hour.
    await respond(w, got[1]!.id, await notRun(w, "sara", "pause_and_escalate"), "pause_and_escalate", "open");
    await responded(w, 3);
    expect(await signins(w, [signin(w, "sara", 0, "CA", HIGH)])).toMatchObject({ alerts_new: 0, alerts_repeated: 1 });
    expect(await alerts(w)).toHaveLength(2);

    // The kill switch and shadow mode are decisions, not a rate: never tried again, however long ago.
    for (const outcome of ["deny", "shadow"]) {
      const v = await world();
      await signins(v, [signin(v, "sara", 30, "CA", HIGH)]);
      const [alert] = await alerts(v);
      await respond(v, alert!.id, await notRun(v, "sara", outcome), outcome, "open");
      await responded(v, 3);
      expect(await signins(v, [signin(v, "sara", 0, "CA", HIGH)]), outcome).toMatchObject({ alerts_new: 0, alerts_repeated: 1 });
      got = await alerts(v);
      expect(got.map((a) => [a.response_outcome, a.report_count]), outcome).toEqual([[outcome, 2]]);
    }
  });
});

describe("one incident, one alert; and bounds", () => {
  it("at most 20 new account alerts per clinic per hour, with one audit entry that counts the rest", async () => {
    const w = await world(Array.from({ length: 8 }, (_, i) => `u${i}`));
    await baselined(w);
    const names = Object.keys(w.acct);
    const rows = [];
    for (const n of names) for (let i = 0; i < 3; i++) rows.push(rule(w, n, `${n}-${i}`));
    const counts = await rules(w, names, rows);
    expect(counts).toMatchObject({ rules: 24, alerts_new: 20, capped: 4 });
    expect(await alerts(w)).toHaveLength(20);
    expect((await audits(w, "account_alerts.capped")).map((a) => a.detail)).toEqual([{ integration_id: w.integration, count: 4, waiting: 0 }]);
    // What was capped is not lost: it is reported when there is room again.
    await db.query("alter table alerts disable trigger user");
    await db.query("update alerts set created_at = created_at - interval '2 hours' where clinic_id = $1", [w.clinic]);
    await db.query("alter table alerts enable trigger user");
    expect(await rules(w, names, rows)).toMatchObject({ alerts_new: 4, capped: 0 });
    expect(await alerts(w)).toHaveLength(24);
    // Another clinic is not affected by this one's cap.
    const other = await world();
    await baselined(other);
    expect(await rules(other, ["sara"], [rule(other, "sara", "x")])).toMatchObject({ alerts_new: 1, capped: 0 });
  });

  it("at most 5 new alerts per account per hour, so one noisy mailbox does not use up the clinic's", async () => {
    const w = await world(["sara", "omar"]);
    await baselined(w);
    const rows = Array.from({ length: 9 }, (_, i) => rule(w, "sara", `s-${i}`));
    expect(await rules(w, ["sara", "omar"], [...rows, rule(w, "omar", "o-1")])).toMatchObject({ alerts_new: 6, capped: 4 });
    const got = await alerts(w);
    expect(got.filter((a) => a.account_id === w.acct.sara!.account)).toHaveLength(5);
    expect(got.filter((a) => a.account_id === w.acct.omar!.account)).toHaveLength(1);
  });

  it("the limits are settings", async () => {
    const s = await one<Record<string, number>>(
      `select account_alerts_per_clinic_per_hour as c, account_alerts_per_account_per_hour as a,
              account_urgent_alerts_per_clinic_per_hour as uc, account_urgent_alerts_per_account_per_hour as ua,
              account_poll_interval_seconds as p, account_travel_window_minutes as w, account_travel_history_days as h
       from platform_settings`,
    );
    expect(s).toEqual({ c: 20, a: 5, uc: 20, ua: 5, p: 300, w: 120, h: 7 });
    await expect(db.query("update platform_settings set account_poll_interval_seconds = 5")).rejects.toMatchObject({ code: "23514" });
  });

  it("a batch over its sizes is refused whole", async () => {
    const w = await world();
    const many = (n: number) => Array.from({ length: n }, (_, i) => signin(w, "sara", 100 + i, "CA"));
    await expect(signins(w, many(501))).rejects.toMatchObject({ code: "CY011" });
    await expect(rules(w, ["sara"], Array.from({ length: 201 }, (_, i) => rule(w, "sara", `r${i}`)))).rejects.toMatchObject({ code: "CY011" });
    await expect(grants(w, Array.from({ length: 201 }, (_, i) => grant(w, "sara", `g${i}`)))).rejects.toMatchObject({ code: "CY011" });
    await expect(signals(w, { rules: { state: "ok", attempted: Array.from({ length: 101 }, () => randomUUID()), read: [], rows: [] } })).rejects.toMatchObject({ code: "CY011" });
    expect(await signins(w, many(500))).toMatchObject({ signins: 500 });
  });

  it("what is reported is audited without its detail, and the chain holds", async () => {
    const w = await world();
    await baselined(w);
    await rules(w, ["sara"], [rule(w, "sara", "audit", { name: "SECRET-RULE-NAME", forward_domains: "secret-domain.example" })]);
    await signins(w, [signin(w, "sara", 5, "CA", { risk_level: "high", risk_state: "atRisk", city: "SECRET-CITY" })]);
    const [a, b] = await alerts(w);
    const entries = await audits(w, "alert.reported");
    expect(entries.map((e) => e.actor)).toEqual(["connector", "connector"]);
    expect(entries.map((e) => Object.keys(e.detail).sort())).toEqual([
      ["account_id", "alert_id", "correlated_alert_id", "detail_bytes", "detail_members", "kind", "repeat", "report_count", "severity"],
      ["account_id", "alert_id", "correlated_alert_id", "detail_bytes", "detail_members", "kind", "repeat", "report_count", "severity"],
    ]);
    expect(entries.map((e) => e.detail.alert_id).sort()).toEqual([a!.id, b!.id].sort());
    const all = JSON.stringify((await db.query("select detail from audit_log where clinic_id = $1", [w.clinic])).rows);
    expect(all).not.toMatch(/SECRET|secret-domain|203\.0\.113/);
    expect(await chainIntact(w)).toBe(true);
  });
});

describe("the poll schedule", () => {
  it("lists connected links only, creates the cursor at now with no replay of history, and claims what it lists", async () => {
    const w = await world();
    await db.query("delete from account_signal_cursors where integration_id = $1", [w.integration]);
    const pending = await id("insert into clinics (provider_id, name, jurisdiction) values ($1, 'pending', 'CA-MB') returning id", [provider]);
    const pendingLink = await id("insert into integrations (clinic_id, kind, status) values ($1, 'microsoft365', 'pending') returning id", [pending]).catch(() => null);
    const before = Date.now();
    const listed = await due();
    const mine = listed.filter((d) => d.integration_id === w.integration);
    expect(mine).toHaveLength(1);
    expect(mine[0]).toMatchObject({ clinic_id: w.clinic, tenant_id: w.tenant, rule_accounts: [w.acct.sara!.ext], signins_due: true, risk_due: true, rules_due: true, grants_due: true });
    // From the moment monitoring began, exactly: neither reading reaches back over its
    // overlap into the tenant's past, so a sign-in from before that moment is never asked for.
    const start = (await one<{ t: Date }>("select signins_start as t from account_signal_cursors where integration_id = $1", [w.integration])).t;
    expect(start.getTime()).toBeGreaterThanOrEqual(before - 2000);
    expect(mine[0]!.signins_from.getTime()).toBe(start.getTime());
    expect(mine[0]!.risk_from.getTime()).toBe(start.getTime());
    if (pendingLink) expect(listed.some((d) => d.integration_id === pendingLink)).toBe(false);
    // Claimed: a second worker does not get it.
    expect((await due()).some((d) => d.integration_id === w.integration)).toBe(false);
    // A claim that was never answered lapses.
    await db.query("update account_signal_cursors set claimed_until = now() - interval '1 second' where integration_id = $1", [w.integration]);
    expect((await due()).some((d) => d.integration_id === w.integration)).toBe(true);
    // A link that is disconnected is not polled, and its reading is discarded.
    await db.query("update account_signal_cursors set claimed_until = null where integration_id = $1", [w.integration]);
    await db.query("update integrations set status = 'disconnected' where id = $1", [w.integration]);
    expect((await due()).some((d) => d.integration_id === w.integration)).toBe(false);
    expect(await signins(w, [signin(w, "sara", 5, "CA", { risk_level: "high", risk_state: "atRisk" })])).toBeNull();
    expect(await alerts(w)).toEqual([]);
  });

  it("a stored reading waits one interval; a reading for another tenant is discarded", async () => {
    const w = await world();
    expect(await full(w)).toMatchObject({ next_poll_seconds: 300 });
    expect((await due()).some((d) => d.integration_id === w.integration)).toBe(false);
    const k = await one<{ wait: number; state: string; caught: boolean }>("select round(extract(epoch from next_poll_at - last_poll_at))::int as wait, signins_state as state, signins_caught_up as caught from account_signal_cursors where integration_id = $1", [w.integration]);
    expect(k).toEqual({ wait: 300, state: "ok", caught: true });
    expect(await signals(w, { signins: { state: "ok", complete: true, rows: [signin(w, "sara", 5, "CA", { risk_level: "high", risk_state: "atRisk" })] } }, randomUUID())).toBeNull();
    expect(await alerts(w)).toEqual([]);
    // A reading that was due and was not made is asked for again within a minute, not an interval later.
    await makeDue(w);
    expect(await signins(w, [])).toMatchObject({ next_poll_seconds: 60 });
    const d = await (async () => {
      await db.query("update account_signal_cursors set next_poll_at = now(), claimed_until = null where integration_id = $1", [w.integration]);
      return (await due()).find((x) => x.integration_id === w.integration)!;
    })();
    // The clinic is claimed, and told that only what is due is due: sign-ins were just read.
    expect(d).toMatchObject({ signins_due: false, risk_due: false, rules_due: false, grants_due: false, rule_accounts: [] });
  });

  it("the sign-in cursor moves to the last row read, and reads again with a two-hour overlap once caught up", async () => {
    const w = await world();
    const at = async () => (await one<{ t: Date; caught: boolean }>("select signins_after as t, signins_caught_up as caught from account_signal_cursors where integration_id = $1", [w.integration]));
    await db.query("update account_signal_cursors set signins_start = now() - interval '60 days' where integration_id = $1", [w.integration]);
    const s1 = signin(w, "sara", 90, "CA");
    const s2 = signin(w, "sara", 80, "CA");
    // Cut short at the page limit: a prefix. The cursor is its last row, and the next reading starts exactly there.
    expect(await signins(w, [s1, s2], false)).toMatchObject({ next_poll_seconds: 30 });
    let k = await at();
    expect(k.t.toISOString().replace(".000Z", "Z")).toBe(s2.at);
    expect(k.caught).toBe(false);
    let d = await dueFor(w);
    expect(d.signins_from.getTime()).toBe(k.t.getTime());
    // Read to the end: from now on each reading reaches two hours back, for records that arrive late.
    await signins(w, [signin(w, "sara", 70, "CA")], true);
    k = await at();
    expect(k.caught).toBe(true);
    d = await dueFor(w);
    expect(k.t.getTime() - d.signins_from.getTime()).toBe(120 * 60_000);
    // The risky sign-ins are asked for over 48 hours, whatever the cursor.
    expect(Math.abs(Date.now() - d.risk_from.getTime() - 48 * 3600_000)).toBeLessThan(60_000);
  });

  it("a sign-in written to the log late, inside the overlap, is judged; one already judged is not judged twice", async () => {
    const w = await world();
    // Reviewer scenario G: the cursor stands at a sign-in from one minute ago...
    await db.query("update account_signal_cursors set signins_start = now() - interval '60 days' where integration_id = $1", [w.integration]);
    const first = signin(w, "sara", 1, "CA");
    await signins(w, [first]);
    // ...and a high-risk sign-in from 15 minutes ago appears only now. The reading reaches two
    // hours back, so the connector is asked for it, and it has not been judged: it is.
    const d = await dueFor(w);
    const late = signin(w, "sara", 15, "RU", { risk_level: "high", risk_state: "atRisk" });
    expect(Date.parse(late.at)).toBeGreaterThan(d.signins_from.getTime());
    expect(await signins(w, [late, first])).toMatchObject({ signins: 2, alerts_new: 1 });
    expect(await signins(w, [late, first])).toMatchObject({ signins: 2, alerts_new: 0, alerts_repeated: 0 });
    expect((await alerts(w)).map((a) => [a.kind, a.severity, a.report_count])).toEqual([["account.risky_signin", "high", 1]]);
  });

  it("after an outage longer than is read back, the gap is on the cursor and in the audit log, never silent", async () => {
    const w = await world();
    await db.query("update account_signal_cursors set signins_start = now() - interval '60 days', signins_after = now() - interval '3 days', signins_caught_up = false where integration_id = $1", [w.integration]);
    // Reviewer scenario H: three days behind. The whole stretch is asked for, not just the last day.
    let d = await dueFor(w);
    expect(Math.abs(Date.now() - d.signins_from.getTime() - 3 * 86400_000)).toBeLessThan(60_000);
    const old = signin(w, "sara", 30 * 60, "RU", { risk_level: "none", risk_state: "confirmedCompromised" });
    expect(await signals(w, { signins: { state: "ok", complete: true, from: d.signins_from.toISOString(), rows: [old, signin(w, "sara", 5, "CA")] } })).toMatchObject({ alerts_new: 1, gap: false });
    expect((await alerts(w)).map((a) => [a.kind, a.severity])).toEqual([["account.risky_signin", "critical"]]);
    expect(await audits(w, "account_signals.gap")).toEqual([]);

    // Ten days behind: more than the seven that are read back. The reading starts seven days ago...
    const stood = (await one<{ t: Date }>("update account_signal_cursors set signins_after = now() - interval '10 days', signins_caught_up = false where integration_id = $1 returning signins_after as t", [w.integration])).t;
    d = await dueFor(w);
    expect(Math.abs(Date.now() - d.signins_from.getTime() - 7 * 86400_000)).toBeLessThan(60_000);
    // ...and the three days before that are recorded as not read: in the result, on the cursor, in the audit log.
    expect(await signals(w, { signins: { state: "ok", complete: true, from: d.signins_from.toISOString(), rows: [] } })).toMatchObject({ gap: true });
    const k = await one<{ f: Date; t: Date; at: Date | null; after: Date }>("select signins_gap_from as f, signins_gap_to as t, signins_gap_at as at, signins_after as after from account_signal_cursors where integration_id = $1", [w.integration]);
    expect(k.f.getTime()).toBe(stood.getTime());
    expect(k.t.getTime()).toBe(d.signins_from.getTime());
    expect(k.at).not.toBeNull();
    expect(k.after.getTime()).toBe(d.signins_from.getTime());
    const gaps = await audits(w, "account_signals.gap");
    expect(gaps).toHaveLength(1);
    expect(gaps[0]!.detail).toMatchObject({ integration_id: w.integration, signal: "signins" });
    expect(Math.abs(Number(gaps[0]!.detail.seconds) - 3 * 86400)).toBeLessThan(120);
    // The next ordinary reading records no further gap, and the last one stays on show.
    d = await dueFor(w);
    expect(await signals(w, { signins: { state: "ok", complete: true, from: d.signins_from.toISOString(), rows: [] } })).toMatchObject({ gap: false });
    expect(await audits(w, "account_signals.gap")).toHaveLength(1);
    expect((await one<{ f: Date | null }>("select signins_gap_from as f from account_signal_cursors where integration_id = $1", [w.integration])).f).not.toBeNull();
    expect(await chainIntact(w)).toBe(true);
  });

  it("a reading of the overlap that is cut short moves the cursor back to its last row: nothing unread is skipped", async () => {
    const w = await world();
    await db.query("update account_signal_cursors set signins_after = now(), signins_caught_up = true where integration_id = $1", [w.integration]);
    const s = signin(w, "sara", 8, "CA");
    await signins(w, [s], false);
    const k = await one<{ t: Date; caught: boolean }>("select signins_after as t, signins_caught_up as caught from account_signal_cursors where integration_id = $1", [w.integration]);
    expect(k.t.toISOString().replace(".000Z", "Z")).toBe(s.at);
    expect(k.caught).toBe(false);
    // A reading that broke off before its first row leaves the cursor where it was.
    await db.query("update account_signal_cursors set signins_after = now(), signins_caught_up = true where integration_id = $1", [w.integration]);
    const before = await one<{ t: Date }>("select signins_after as t from account_signal_cursors where integration_id = $1", [w.integration]);
    await signals(w, { signins: { state: "error", error: "x", complete: false, rows: [] } });
    expect(await one("select signins_after as t, signins_caught_up as caught from account_signal_cursors where integration_id = $1", [w.integration])).toEqual({ t: before.t, caught: true });
  });

  it("a full page of sign-ins at one instant does not hold the cursor for ever", async () => {
    const w = await world();
    const same = ago(50);
    await signins(w, [{ ...signin(w, "sara", 0, "CA"), at: same }], false);
    const first = (await one<{ t: Date }>("select signins_after as t from account_signal_cursors where integration_id = $1", [w.integration])).t;
    await signins(w, [{ ...signin(w, "sara", 0, "CA"), at: same }], false);
    const second = (await one<{ t: Date }>("select signins_after as t from account_signal_cursors where integration_id = $1", [w.integration])).t;
    expect(second.getTime() - first.getTime()).toBe(1000);
  });

  it("inbox rules go round: the accounts read longest ago come first, and administrators' mailboxes are read too", async () => {
    const w = await world(["a1", "a2", "a3", "a4", "boss!"]);
    const all = Object.values(w.acct).map((a) => a.ext);
    const next = async (n: number) => (await dueFor(w, n)).rule_accounts;
    const first = await next(2);
    expect(first).toHaveLength(2);
    await signals(w, { rules: { state: "ok", attempted: first, read: first, rows: [] } });
    const second = await next(2);
    expect(second.some((x) => first.includes(x))).toBe(false);
    await signals(w, { rules: { state: "ok", attempted: second, read: second, rows: [] } });
    const third = await next(2);
    expect([...first, ...second, third[0]!].sort()).toEqual([...all].sort());
    // Then round again, oldest first.
    expect(first).toContain(third[1]);
    // Disabled, removed and guest accounts are not read.
    await db.query("update identity_accounts set enabled = false where id = $1", [w.acct.a1!.account]);
    await db.query("update identity_accounts set removed_at = now(), user_id = null where id = $1", [w.acct.a2!.account]);
    await db.query("update identity_accounts set user_type = 'guest' where id = $1", [w.acct.a3!.account]);
    expect((await next(25)).sort()).toEqual([w.acct.a4!.ext, w.acct.boss!.ext].sort());
  });

  it("a poll that could store nothing backs off, doubling to an hour at most, and waits at least as long as Microsoft asked", async () => {
    const w = await world();
    const fail = async (retry = 0) => (await connector<{ ok: boolean }>("select connector_account_poll_failed($1, $2, $3, $4) as ok", [w.integration, w.tenant, "token could not be had\n(HTTP 429) é", retry]))[0]!.ok;
    const wait = async () => (await one<{ s: number }>("select round(extract(epoch from next_poll_at - last_poll_at))::int as s from account_signal_cursors where integration_id = $1", [w.integration])).s;
    const waits = [];
    for (let i = 0; i < 6; i++) {
      expect(await fail()).toBe(true);
      waits.push(await wait());
    }
    expect(waits).toEqual([300, 600, 1200, 2400, 3600, 3600]);
    expect(await fail(7200)).toBe(true);
    expect(await wait()).toBe(7200);
    await fail(10_000_000);
    expect(await wait()).toBe(86_400);
    const k = await one<{ failures: number; last_error: string }>("select failures, last_error from account_signal_cursors where integration_id = $1", [w.integration]);
    expect(k.failures).toBe(8);
    expect(k.last_error).toMatch(/^[\x20-\x7e]{1,200}$/);
    // Audited once for the run of failures, not eight times.
    expect(await audits(w, "account_signals.poll_failed")).toHaveLength(1);
    // A reading that is stored resets it.
    expect(await full(w)).toMatchObject({ next_poll_seconds: 300 });
    expect((await one<{ f: number; e: string | null }>("select failures as f, last_error as e from account_signal_cursors where integration_id = $1", [w.integration]))).toEqual({ f: 0, e: null });
    expect(await fail()).toBe(true);
    expect((await connector<{ ok: boolean }>("select connector_account_poll_failed($1, $2, 'x', 0) as ok", [w.integration, randomUUID()]))[0]!.ok).toBe(false);
    expect(await chainIntact(w)).toBe(true);
  });

  it("each reading fails, backs off and recovers on its own: sign-ins failing does not slow rules or consents", async () => {
    const w = await world();
    const state = () =>
      one<Record<string, number | string | null>>(
        `select signins_state as s, signins_failures as sf, round(extract(epoch from signins_next_at - last_poll_at))::int as sw, signins_error as se,
                rules_state as r, rules_failures as rf, round(extract(epoch from rules_next_at - last_poll_at))::int as rw, rules_error as re,
                grants_state as g, grants_failures as gf, round(extract(epoch from grants_next_at - last_poll_at))::int as gw,
                risk_failures as kf, round(extract(epoch from next_poll_at - last_poll_at))::int as next
         from account_signal_cursors where integration_id = $1`,
        [w.integration],
      );
    const broken = { signins: { state: "error", error: "reading broke off (HTTP 500)\nsecond line é", complete: false, rows: [] } };
    // Reviewer scenario K: /auditLogs/signIns answers 500, poll after poll.
    const waits = [];
    for (let i = 0; i < 6; i++) {
      await full(w, broken);
      const k = await state();
      waits.push(k.sw);
      // The other three were read, are ok, and are due again one interval later, every time.
      expect(k).toMatchObject({ s: "error", sf: i + 1, r: "ok", rf: 0, rw: 300, re: null, g: "ok", gf: 0, gw: 300, kf: 0, next: 300 });
      expect(String(k.se)).toMatch(/^[\x20-\x7e]{1,200}$/);
    }
    expect(waits).toEqual([300, 600, 1200, 2400, 3600, 3600]);
    // So the clinic is due after one interval, and is then told to read rules and consents but not sign-ins.
    await db.query(
      `update account_signal_cursors set next_poll_at = now(), claimed_until = null, rules_next_at = now(), grants_next_at = now(), risk_next_at = now()
       where integration_id = $1`,
      [w.integration],
    );
    expect((await due()).find((x) => x.integration_id === w.integration)).toMatchObject({ signins_due: false, risk_due: true, rules_due: true, grants_due: true });
    // The failing reading is audited once for its run, with its name; a rule found meanwhile is reported.
    const failed = await audits(w, "account_signals.poll_failed");
    expect(failed.map((a) => a.detail.signal)).toEqual(["signins"]);
    await baselined(w);
    expect(await signals(w, { ...broken, rules: { state: "ok", attempted: [w.acct.sara!.ext], read: [w.acct.sara!.ext], partial: [], rows: [hide(w, "sara", "meanwhile")] } })).toMatchObject({ alerts_new: 1 });
    // Sign-ins recover: their own count goes back to zero.
    await full(w);
    expect(await state()).toMatchObject({ s: "ok", sf: 0, sw: 300, se: null });
    // Rules failing later is a second run with its own audit entry and its own wait.
    await full(w, { rules: { state: "error", error: "no mailbox could be read", attempted: [], read: [], partial: [], rows: [] } });
    expect(await state()).toMatchObject({ s: "ok", sf: 0, sw: 300, r: "error", rf: 1, rw: 300 });
    await full(w, { rules: { state: "error", error: "no mailbox could be read", attempted: [], read: [], partial: [], rows: [] } });
    expect(await state()).toMatchObject({ r: "error", rf: 2, rw: 600, sw: 300 });
    expect((await audits(w, "account_signals.poll_failed")).map((a) => a.detail.signal)).toEqual(["signins", "rules"]);
    // A tenant that asks to be left alone (Retry-After) is: none of the four is due before that.
    await makeDue(w);
    await signals(w, { signins: { state: "error", error: "throttled", complete: false, rows: [] }, retry_after_seconds: 900 });
    expect(await state()).toMatchObject({ sw: 900, rw: 900, gw: 900, next: 900 });
    expect(await chainIntact(w)).toBe(true);
  });

  it("which signals can be read is on record, and one that is refused is asked for again less often", async () => {
    const w = await world();
    await signals(w, { signins: { state: "unavailable", complete: false, rows: [] }, grants: { state: "ok", complete: true, rows: [] } });
    expect(await one("select signins_state as s, risk_state as k, rules_state as r, grants_state as g, round(extract(epoch from signins_next_at - last_poll_at))::int as sw from account_signal_cursors where integration_id = $1", [w.integration])).toEqual({ s: "unavailable", k: "pending", r: "pending", g: "ok", sw: 900 });
  });
});

describe("administrators", () => {
  it("the reading's administrators are marked before anything is judged, and never unmarked by it", async () => {
    const w = await world(["sara", "omar"]);
    await baselined(w);
    await signals(w, { admins: [w.acct.sara!.ext.toUpperCase(), "not-a-guid"], rules: { state: "ok", attempted: [], read: [], rows: [] } });
    expect((await one<{ a: boolean }>("select is_admin as a from identity_accounts where id = $1", [w.acct.sara!.account])).a).toBe(true);
    await signals(w, { admins: [] });
    expect((await one<{ a: boolean }>("select is_admin as a from identity_accounts where id = $1", [w.acct.sara!.account])).a).toBe(true);
    expect((await one<{ a: boolean }>("select is_admin as a from identity_accounts where id = $1", [w.acct.omar!.account])).a).toBe(false);
  });

  it("an alert about an administrator's account cannot be tied to a revocation, by anyone", async () => {
    const w = await world(["boss!", "sara"]);
    await baselined(w);
    const alert = await highAlert(w, "boss");
    const r = await revocation(w, "boss");
    await expect(respond(w, alert.id, r.request, "execute", "responding")).rejects.toMatchObject({ code: "CY022" });
    // Nor to a revocation of somebody else.
    const other = await revocation(w, "sara");
    await expect(respond(w, alert.id, other.request, "execute", "responding")).rejects.toMatchObject({ code: "CY022" });
    // Left to a person, the reason is the database's own finding.
    await respond(w, alert.id, null, "not_requested", "open");
    expect((await alerts(w))[0]).toMatchObject({ status: "open", response_outcome: "not_requested", escalation: "administrator_account", action_request_id: null });
  });

  it("the connector refuses a detection's revocation of an administrator at the start, whatever was queued", async () => {
    const w = await world(["sara"]);
    await baselined(w);
    const alert = await highAlert(w);
    const r = await revocation(w, "sara");
    await respond(w, alert.id, r.request, "execute", "responding");
    // She is made an administrator after the request and before the connector acts.
    await db.query("update identity_accounts set is_admin = true where id = $1", [w.acct.sara!.account]);
    await claim(w);
    expect(await start(w, r.command, "sara")).toBe(false);
    const cmd = await one<{ status: string; result_status: string; started_at: Date | null }>("select status, result_status, started_at from commands where id = $1", [r.command]);
    expect(cmd).toMatchObject({ status: "delivered", result_status: "refused", started_at: null });
    expect((await alerts(w))[0]).toMatchObject({ status: "open", response_result: "refused" });
    // A technician's own request for the same account is not affected by this rule.
    const req = await id(
      `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
       values ($1, 'account.revoke_sessions', $2, 'technician', 't', 'execute', 'test', 'dispatched') returning id`,
      [w.clinic, w.acct.sara!.user],
    );
    const cmd2 = await id("insert into commands (clinic_id, action_request_id, target_kind, target_id, action) values ($1, $2, 'account', $3, 'account.revoke_sessions') returning id", [w.clinic, req, w.acct.sara!.user]);
    await claim(w);
    expect(await start(w, cmd2, "sara")).toBe(true);
  });
});

describe("the response on record", () => {
  it("an account with no clinic user, or one that is gone, is escalated; an ordinary one cannot be", async () => {
    const w = await world(["shared-", "sara", "gone"]);
    await baselined(w);
    const shared = await highAlert(w, "shared");
    const sara = await highAlert(w, "sara");
    const gone = await highAlert(w, "gone");
    await db.query("update identity_accounts set removed_at = now(), user_id = null where id = $1", [w.acct.gone!.account]);
    await respond(w, shared.id, null, "not_requested", "open");
    await respond(w, gone.id, null, "not_requested", "open");
    const got = await alerts(w);
    expect(got.find((a) => a.id === shared.id)!.escalation).toBe("no_linked_user");
    expect(got.find((a) => a.id === gone.id)!.escalation).toBe("account_removed");
    await expect(respond(w, sara.id, null, "not_requested", "open")).rejects.toMatchObject({ code: "CY022" });
    // The reason is not the caller's to write, then or later.
    await expect(run({ clinicId: w.clinic }, "update alerts set escalation = 'administrator_account' where id = $1", [sara.id])).rejects.toMatchObject({ code: "42501" });
    await db.query("update alerts set escalation = 'administrator_account' where id = $1", [shared.id]);
    expect((await alerts(w)).find((a) => a.id === shared.id)!.escalation).toBe("no_linked_user");
  });

  it("only detection:account's revocation of the alert's own user can be recorded, once", async () => {
    const w = await world(["sara", "omar"]);
    await baselined(w);
    const alert = await highAlert(w);
    const omars = await revocation(w, "omar");
    await expect(respond(w, alert.id, omars.request, "execute", "responding")).rejects.toMatchObject({ code: "CY022" });
    const lock = await id(
      `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
       values ($1, 'account.lock', $2, 'technician', 't', 'execute', 'test', 'dispatched') returning id`,
      [w.clinic, w.acct.sara!.user],
    );
    await expect(respond(w, alert.id, lock, "execute", "responding")).rejects.toThrow();
    const r = await revocation(w, "sara");
    await respond(w, alert.id, r.request, "execute", "responding");
    const again = await revocation(w, "sara");
    await expect(respond(w, alert.id, again.request, "execute", "responding")).rejects.toMatchObject({ code: "CY021" });
    // A medium alert has no response at all.
    await signins(w, [signin(w, "omar", 5, "CA", { risk_level: "medium", risk_state: "atRisk" })]);
    const medium = (await alerts(w, "account.risky_signin"))[0]!;
    await expect(respond(w, medium.id, omars.request, "execute", "responding")).rejects.toThrow();
    // account_id and signal_at are pinned.
    await db.query("update alerts set account_id = $2, signal_at = now() + interval '1 day' where id = $1", [alert.id, w.acct.omar!.account]).catch(() => undefined);
    expect((await alerts(w)).find((a) => a.id === alert.id)!.account_id).toBe(w.acct.sara!.account);
  });

  it("the connector's result settles the alert: succeeded contains it; failed, refused or simulated leave it open", async () => {
    for (const [status, alertStatus] of [["succeeded", "contained"], ["failed", "open"], ["simulated", "open"]] as const) {
      const w = await world();
      await baselined(w);
      const alert = await highAlert(w);
      const r = await revocation(w, "sara");
      await respond(w, alert.id, r.request, "execute", "responding");
      await carryOut(w, r.command, "sara", status);
      expect((await alerts(w))[0], status).toMatchObject({ status: alertStatus, response_result: status });
      const entry = (await audits(w, "alert.response_result"))[0]!;
      expect(entry.detail).toMatchObject({ alert_id: alert.id, account_id: w.acct.sara!.account, result: status });
      expect(await chainIntact(w)).toBe(true);
    }
  });

  it("re-linking the account while the revocation is under way does not stop its result from being recorded", async () => {
    const w = await world(["sara", "omar"]);
    await baselined(w);
    const alert = await highAlert(w);
    const r = await revocation(w, "sara");
    await respond(w, alert.id, r.request, "execute", "responding");
    await claim(w);
    expect(await start(w, r.command, "sara")).toBe(true);
    await db.query("update identity_accounts set user_id = null where id = $1", [w.acct.sara!.account]);
    expect(await finish(r.command, "succeeded")).toBe(true);
    expect((await alerts(w))[0]).toMatchObject({ status: "contained", response_result: "succeeded" });
  });

  it("an alert joins a revocation only when it was started after the alert's signal", async () => {
    const w = await world();
    await baselined(w);
    const first = await highAlert(w);
    const r = await revocation(w, "sara");
    await respond(w, first.id, r.request, "execute", "responding");
    // Queued and not started: a second alert joins.
    const second = await highAlert(w);
    await respond(w, second.id, r.request, "joined", "responding");
    await carryOut(w, r.command, "sara");
    expect((await alerts(w)).map((a) => a.status)).toEqual(["contained", "contained"]);
    // A signal after the revocation is not covered by it: sessions were ended before it happened.
    const third = await highAlert(w);
    await expect(respond(w, third.id, r.request, "joined", "contained")).rejects.toMatchObject({ code: "CY023" });
    // One whose signal was comfortably before the start is.
    await db.query("alter table alerts disable trigger user");
    await db.query("update alerts set signal_at = now() - interval '1 hour' where id = $1", [third.id]);
    await db.query("alter table alerts enable trigger user");
    await db.query("update commands set started_at = now() - interval '10 minutes' where id = $1", [r.command]).catch(() => undefined);
    const covers = await one<{ a: boolean; b: boolean; c: boolean }>(
      "select account_revocation_covers(now() - interval '3 minutes', now()) as a, account_revocation_covers(now() - interval '1 minute', now()) as b, account_revocation_covers(now(), null) as c",
    );
    expect(covers).toEqual({ a: true, b: false, c: false });
  });

  it("a signal after the revocation that contained an alert is a new alert, not a repeat of the old one", async () => {
    const w = await world();
    await signins(w, [signin(w, "sara", 30, "CA", { risk_level: "high", risk_state: "atRisk" })]);
    const [first] = await alerts(w);
    const r = await revocation(w, "sara");
    await respond(w, first!.id, r.request, "execute", "responding");
    // While it is under way, more of the same burst is the same alert.
    expect(await signins(w, [signin(w, "sara", 29, "CA", { risk_level: "high", risk_state: "atRisk" })])).toMatchObject({ alerts_repeated: 1 });
    await carryOut(w, r.command, "sara");
    // A late record from before the revocation: still the same incident.
    expect(await signins(w, [signin(w, "sara", 28, "CA", { risk_level: "high", risk_state: "atRisk" })])).toMatchObject({ alerts_repeated: 1, alerts_new: 0 });
    // The intruder signs in again afterwards (the password is still theirs).
    await new Promise((r) => setTimeout(r, 1100));
    expect(await signins(w, [signin(w, "sara", 0, "CA", { risk_level: "high", risk_state: "atRisk" })])).toMatchObject({ alerts_new: 1 });
    expect((await alerts(w)).map((a) => a.status)).toEqual(["contained", "open"]);
  });
});

describe("the kill switch reaches detection's account commands", () => {
  it("a queued revocation is not handed out, and one already claimed is not started, while a switch is on", async () => {
    for (const where of ["clinic", "platform"] as const) {
      const on = (v: boolean) =>
        where === "clinic"
          ? db.query("update clinics set ai_kill_switch = $2 where id = $1", [w.clinic, v])
          : db.query("update platform_settings set ai_kill_switch = $1", [v]);
      const w = await world();
      await baselined(w);
      const alert = await highAlert(w);
      const r = await revocation(w, "sara");
      await respond(w, alert.id, r.request, "execute", "responding");
      try {
        await on(true);
        expect((await claim(w)).map((c) => c.command_id), where).not.toContain(r.command);
        expect(await start(w, r.command, "sara"), where).toBe(false);
        const cmd = await one<{ status: string; started_at: Date | null }>("select status, started_at from commands where id = $1", [r.command]);
        expect(cmd.started_at, where).toBeNull();
        expect(cmd.status, where).toBe("cancelled");
        expect((await alerts(w))[0], where).toMatchObject({ status: "open", response_result: "cancelled" });
      } finally {
        await on(false);
      }
      // A technician's command for the same account is untouched by the switch.
      const req = await id(
        `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
         values ($1, 'account.revoke_sessions', $2, 'technician', 't', 'execute', 'test', 'dispatched') returning id`,
        [w.clinic, w.acct.sara!.user],
      );
      const cmd2 = await id("insert into commands (clinic_id, action_request_id, target_kind, target_id, action) values ($1, $2, 'account', $3, 'account.revoke_sessions') returning id", [w.clinic, req, w.acct.sara!.user]);
      await on(true);
      try {
        expect((await claim(w)).map((c) => c.command_id), where).toContain(cmd2);
      } finally {
        await on(false);
      }
    }
  });
});

describe("who can see and call what", () => {
  it("a clinic's account alerts and reading state are visible to that clinic and its provider only", async () => {
    const a = await world(["sara"]);
    const b = await world(["sara"], providerB);
    for (const w of [a, b]) {
      await baselined(w);
      await highAlert(w);
    }
    const seen = async (scope: Scope, table: string) => (await run<{ clinic_id: string }>(scope, `select distinct clinic_id from ${table} where clinic_id = any($1)`, [[a.clinic, b.clinic]])).map((r) => r.clinic_id);
    expect(await seen({ clinicId: a.clinic }, "alerts")).toEqual([a.clinic]);
    expect(await seen({ clinicId: b.clinic }, "alerts")).toEqual([b.clinic]);
    expect(await seen({ providerId: provider }, "alerts")).toEqual([a.clinic]);
    expect(await seen({ providerId: providerB }, "alerts")).toEqual([b.clinic]);
    expect(await seen({ clinicId: a.clinic }, "account_signal_cursors")).toEqual([a.clinic]);
    expect(await seen({ providerId: providerB }, "account_signal_cursors")).toEqual([b.clinic]);
    const [theirs] = await alerts(b);
    expect(await run({ clinicId: a.clinic }, "update alerts set status = 'dismissed', resolution_reason = 'x', resolved_by = 'technician:t' where id = $1 returning id", [theirs!.id])).toEqual([]);
    // A reading for one clinic names accounts by directory id: another clinic's account with that id is not touched.
    await db.query("update identity_accounts set external_id = $2 where id = $1", [b.acct.sara!.account, a.acct.sara!.ext]);
    const before = (await alerts(b)).length;
    await rules(a, ["sara"], [rule(a, "sara", "only-a")]);
    expect((await alerts(b)).length).toBe(before);
  });

  it("the application role reads the cursor and nothing else of the detection state; the connector role reads no table at all", async () => {
    const w = await world();
    const privileges = await db.query<{ t: string; g: string; p: string }>(
      `select table_name as t, grantee as g, string_agg(privilege_type, ',' order by privilege_type collate "C") as p
       from information_schema.table_privileges
       where table_name in ('account_signal_cursors', 'account_signins_seen', 'account_signal_state', 'account_signin_countries', 'account_seen_objects')
         and grantee in ('cyreva_app', 'cyreva_gateway', 'cyreva_connector', 'PUBLIC')
       group by table_name, grantee order by table_name collate "C", grantee collate "C"`,
    );
    expect(privileges.rows).toEqual([{ t: "account_signal_cursors", g: "cyreva_app", p: "SELECT" }]);
    const rls = await db.query<{ t: string; on: boolean; forced: boolean }>(
      `select relname as t, relrowsecurity as on, relforcerowsecurity as forced from pg_class
       where relname in ('account_signal_cursors', 'account_signins_seen', 'account_signal_state', 'account_signin_countries', 'account_seen_objects')
       order by relname collate "C"`,
    );
    expect(rls.rows.every((r) => r.on)).toBe(true);
    for (const table of ["alerts", "identity_accounts", "account_signal_cursors", "account_seen_objects", "audit_log"]) {
      await expect(connector(`select 1 from ${table} limit 1`), table).rejects.toMatchObject({ code: "42501" });
    }
    await expect(connector("select account_signal_raise($1, $2, 'account.inbox_rule', '{}'::jsonb, 'k', now())", [w.clinic, w.acct.sara!.account])).rejects.toMatchObject({ code: "42501" });
    for (const role of ["cyreva_app", "cyreva_gateway"]) {
      await expect(as(role, "select * from connector_account_polls_due(1, 1)"), role).rejects.toMatchObject({ code: "42501" });
      await expect(as(role, "select connector_account_signals($1, $2, '{}'::jsonb)", [w.integration, w.tenant]), role).rejects.toMatchObject({ code: "42501" });
      await expect(as(role, "select connector_account_poll_failed($1, $2, 'x', 0)", [w.integration, w.tenant]), role).rejects.toMatchObject({ code: "42501" });
    }
  });

  it("every function of this migration pins its search_path, and no definer function is open to everyone", async () => {
    const fns = await db.query<{ name: string; definer: boolean; config: string[] | null; pub: boolean }>(
      `select p.proname as name, p.prosecdef as definer, p.proconfig as config,
              exists (select from aclexplode(p.proacl) a where a.grantee = 0) as pub
       from pg_proc p where p.pronamespace = 'public'::regnamespace
         and p.proname in ('alert_account_kind_known', 'alert_text_clean', 'alert_detail_ok', 'account_signal_severity',
                           'alert_response_action', 'account_revocation_covers', 'alerts_before_update',
                           'command_account_alert_response', 'account_signal_raise', 'connector_account_polls_due',
                           'connector_account_signals', 'connector_account_poll_failed', 'connector_claim_commands',
                           'connector_command_started')
       order by 1`,
    );
    expect(fns.rows).toHaveLength(14);
    for (const f of fns.rows) {
      expect(f.config?.some((c) => /^search_path=pg_catalog, (public, )?pg_temp$/.test(c)), f.name).toBe(true);
      expect(f.pub, f.name).toBe(false);
    }
    expect(fns.rows.filter((f) => f.definer).map((f) => f.name).sort()).toEqual(
      expect.arrayContaining(["account_signal_raise", "connector_account_poll_failed", "connector_account_polls_due", "connector_account_signals"]),
    );
  });
});
