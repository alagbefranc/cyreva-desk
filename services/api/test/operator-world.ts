/**
 * A database, an API on it, and clinics with what the AI operator works on:
 * alerts raised the way production raises them (a clinic computer through
 * the gateway's function, the connector through its own) and tickets opened
 * by the clinic. Used by the API's operator tests and by services/operator,
 * whose tests run the operator against this API in process.
 *
 * Clinics are made with the operator switched ON unless asked otherwise
 * (production default: off), and the daily brief is not due until a test
 * says so.
 */
import { createHash, randomUUID } from "node:crypto";
import { issueApiToken, migrate } from "@cyreva/db";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { buildApp, type AppOptions } from "../src/app.ts";

export interface World {
  admin: pg.Client;
  pool: pg.Pool;
  app: FastifyInstance;
  dbName: string;
  dbUrl: string;
  provider: string;
  otherProvider: string;
  /** Tokens: the AI operator and a technician of the provider, and the same of another provider. */
  t: { ai: string; tech: string; aiOther: string; techOther: string };
  close: () => Promise<void>;
}

export interface Person {
  user: string | null;
  account: string;
  ext: string;
}
export interface Clinic {
  id: string;
  manager: string;
  managerUser: string;
  devices: string[];
  tenant: string;
  integration: string;
  people: Record<string, Person>;
}

export const ALLOW = "10.20.0.5,10.20.0.6:443,ehr.clinic.example";

export async function createWorld(prefix: string, opts: AppOptions = {}): Promise<World> {
  const adminUrl = process.env.TEST_DATABASE_URL;
  if (!adminUrl) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");
  const dbName = `${prefix}_${process.pid}_${Date.now()}`;
  const admin = new pg.Client({ connectionString: adminUrl });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  const url = new URL(adminUrl);
  url.pathname = `/${dbName}`;
  const setup = new pg.Client({ connectionString: url.toString() });
  await setup.connect();
  await migrate(setup);
  await setup.query("update platform_settings set operator_brief_hour_utc = 24");
  await setup.end();
  const pool = new pg.Pool({ connectionString: url.toString(), max: 12 });
  const app = buildApp(pool, opts);
  const id = async (sql: string) => (await pool.query<{ id: string }>(sql)).rows[0]!.id;
  const provider = await id("insert into providers (name) values ('Cyreva') returning id");
  const otherProvider = await id("insert into providers (name) values ('Other') returning id");
  const t = { ai: "", tech: "", aiOther: "", techOther: "" };
  const c = await pool.connect();
  try {
    t.ai = await issueApiToken(c, { kind: "ai_operator", principalId: "ai", providerId: provider });
    t.tech = await issueApiToken(c, { kind: "technician", principalId: "tech-1", providerId: provider });
    t.aiOther = await issueApiToken(c, { kind: "ai_operator", principalId: "ai-x", providerId: otherProvider });
    t.techOther = await issueApiToken(c, { kind: "technician", principalId: "tech-x", providerId: otherProvider });
  } finally {
    c.release();
  }
  return {
    admin,
    pool,
    app,
    dbName,
    dbUrl: url.toString(),
    provider,
    otherProvider,
    t,
    close: async () => {
      await app.close();
      await pool.end();
      await admin.query(`drop database if exists ${dbName} with (force)`);
      await admin.end();
    },
  };
}

export async function one(w: World, sql: string, params: unknown[] = []): Promise<string> {
  return (await w.pool.query<{ id: string }>(sql, params)).rows[0]!.id;
}
export async function rows<T extends pg.QueryResultRow>(w: World, sql: string, params: unknown[] = []): Promise<T[]> {
  return (await w.pool.query<T>(sql, params)).rows;
}
export async function count(w: World, sql: string, params: unknown[] = []): Promise<number> {
  return (await w.pool.query<{ n: number }>(`select count(*)::int as n from ${sql}`, params)).rows[0]!.n;
}

/** One statement as another database role, in a transaction of its own. */
async function as<T extends pg.QueryResultRow>(w: World, role: string, sql: string, params: unknown[]): Promise<T[]> {
  const c = await w.pool.connect();
  try {
    await c.query(`begin; set local role ${role}`);
    const r = await c.query<T>(sql, params);
    await c.query("commit");
    return r.rows;
  } catch (err) {
    await c.query("rollback");
    throw err;
  } finally {
    c.release();
  }
}

/**
 * A clinic with a manager, enrolled computers and, when `accounts` are
 * named, a linked Microsoft 365 tenant. An account name ending in "!" is an
 * administrator in the tenant, in "-" an account no clinic user is linked to.
 * `allow` null leaves the clinic without a care-safe allow-list; `autonomy`
 * lists the actions the clinic lets run without a person.
 */
export async function mkClinic(
  w: World,
  opts: {
    devices?: number | string[];
    accounts?: string[];
    allow?: string | null;
    autonomy?: string[];
    enabled?: boolean;
    provider?: string;
  } = {},
): Promise<Clinic> {
  const id = await one(w, "insert into clinics (provider_id, name, jurisdiction, operator_enabled) values ($1, $2, 'CA-MB', $3) returning id", [
    opts.provider ?? w.provider,
    `Clinic ${randomUUID()}`,
    opts.enabled !== false,
  ]);
  const managerUser = await one(w, "insert into users (clinic_id, email, display_name, role) values ($1, $2, 'Manager', 'manager') returning id", [
    id,
    `mgr-${randomUUID()}@clinic.test`,
  ]);
  const out: Clinic = { id, manager: "", managerUser, devices: [], tenant: randomUUID(), integration: "", people: {} };
  const hostnames = Array.isArray(opts.devices) ? opts.devices : Array.from({ length: opts.devices ?? 1 }, (_, i) => `pc-${i + 1}`);
  for (const hostname of hostnames) {
    out.devices.push(
      await one(
        w,
        `insert into devices (clinic_id, hostname, platform, public_key, assigned_user)
         values ($1, $2, 'windows', sha256(gen_random_uuid()::text::bytea), $3) returning id`,
        [id, hostname, managerUser],
      ),
    );
  }
  const c = await w.pool.connect();
  try {
    out.manager = await issueApiToken(c, { kind: "manager", userId: managerUser, clinicId: id });
  } finally {
    c.release();
  }
  for (const action of opts.autonomy ?? []) {
    await w.pool.query("insert into clinic_autonomy (clinic_id, action, granted_by) values ($1, $2, 'technician:tech-1')", [id, action]);
  }
  if (opts.allow !== null) {
    await w.pool.query("insert into clinic_isolation_allowlists (clinic_id, allow, set_by) values ($1, $2, 'technician:tech-1')", [
      id,
      opts.allow ?? ALLOW,
    ]);
  }
  if (opts.accounts && opts.accounts.length > 0) {
    out.integration = await one(
      w,
      `insert into integrations (clinic_id, kind, tenant_id, status, consented_at, verified_at)
       values ($1, 'microsoft365', $2, 'connected', now(), now()) returning id`,
      [id, out.tenant],
    );
    for (const raw of opts.accounts) {
      const name = raw.replace(/[!-]$/, "");
      const user = raw.endsWith("-")
        ? null
        : await one(w, "insert into users (clinic_id, email, display_name, role) values ($1, $2, $3, 'staff') returning id", [
            id,
            `${name}@clinic.test`,
            name,
          ]);
      const ext = randomUUID();
      const account = await one(
        w,
        `insert into identity_accounts (clinic_id, integration_id, provider, external_id, user_principal_name, display_name,
                                        enabled, user_type, is_admin, synced_at, user_id)
         values ($1, $2, 'microsoft365', $3, $4, $5, true, 'member', $6, now(), $7) returning id`,
        [id, out.integration, ext, `${name}@clinic.test`, `Dr ${name}`, raw.endsWith("!"), user],
      );
      out.people[name] = { user, account, ext };
    }
    // The cursor, and both baselines behind us.
    await as(w, "cyreva_connector", "select * from connector_account_polls_due(1000, 0)", []);
    const all = Object.values(out.people).map((p) => p.ext);
    await signals(w, out, { rules: { state: "ok", attempted: all, read: all, rows: [] }, grants: { state: "ok", complete: true, rows: [] } });
  }
  return out;
}

async function signals(w: World, c: Clinic, batch: Record<string, unknown>): Promise<Record<string, number>> {
  const r = await as<{ counts: Record<string, number> | null }>(w, "cyreva_connector", "select connector_account_signals($1, $2, $3::jsonb) as counts", [
    c.integration,
    c.tenant,
    JSON.stringify({ admins: [], ...batch }),
  ]);
  if (!r[0]!.counts) throw new Error("the signals were not taken");
  return r[0]!.counts;
}

/** What a clinic computer reports through the gateway when a decoy file is touched. */
export async function decoyAlert(
  w: World,
  deviceId: string,
  severity = "critical",
  detail: Record<string, string> = {},
  /** The report's key: the same key again is the same alert, reported again (and its severity only rises). */
  key = `k-${randomUUID()}`,
): Promise<string> {
  const r = await as<{ alert_id: string }>(w, "cyreva_gateway", "select alert_id from gateway_report_alert($1, $2, 'decoy.touched', $3, $4, $5::jsonb)", [
    deviceId,
    randomUUID(),
    severity,
    key,
    JSON.stringify({ path: "C:\\Users\\Public\\Documents\\passwords.xlsx", user: "CLINIC\\reception", process: "explorer.exe", operation: "write", ...detail }),
  ]);
  return r[0]!.alert_id;
}

/** A new inbox rule that forwards outside the clinic: a medium account alert, which detection's fixed rule leaves alone. */
export async function forwardingRuleAlert(w: World, c: Clinic, who: string, ruleName = "auto-forward"): Promise<string> {
  const fingerprint = createHash("sha256").update(randomUUID()).digest("hex");
  const ext = c.people[who]!.ext;
  await signals(w, c, {
    rules: {
      state: "ok",
      attempted: [ext],
      read: [ext],
      rows: [{ account: ext, fingerprint, name: ruleName, actions: "forward", forward_domains: "mail-relay.example", matched_words: null }],
    },
  });
  return one(w, "select id from alerts where account_id = $1 and dedup_key = $2", [c.people[who]!.account, `rule:${fingerprint.slice(0, 32)}`]);
}

/** A new inbox rule that deletes mail about phishing: a high account alert, which detection answers by its fixed rule. */
export async function hidingRuleAlert(w: World, c: Clinic, who: string): Promise<string> {
  const fingerprint = createHash("sha256").update(randomUUID()).digest("hex");
  const ext = c.people[who]!.ext;
  await signals(w, c, {
    rules: {
      state: "ok",
      attempted: [ext],
      read: [ext],
      rows: [{ account: ext, fingerprint, name: "tidy", actions: "delete", forward_domains: null, matched_words: "phishing" }],
    },
  });
  return one(w, "select id from alerts where account_id = $1 and dedup_key = $2", [c.people[who]!.account, `rule:${fingerprint.slice(0, 32)}`]);
}

type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
export function call(w: World, token: string, method: Method, url: string, body?: unknown) {
  return w.app.inject({
    method,
    url,
    headers: token ? { authorization: `Bearer ${token}` } : {},
    ...(body === undefined ? {} : { payload: body as object }),
  });
}
export const api = (w: World, token: string, method: Method, path: string, body?: unknown) => call(w, token, method, `/v1/clinics/${path}`, body);

/** The clinic's manager opens a ticket. Returns its id. */
export async function openTicket(w: World, c: Clinic, subject: string, details?: string, extra: Record<string, unknown> = {}): Promise<string> {
  const r = await api(w, c.manager, "POST", `${c.id}/tickets`, { subject, ...(details === undefined ? {} : { details }), ...extra });
  if (r.statusCode !== 201) throw new Error(`ticket not opened: ${r.statusCode} ${r.body}`);
  return r.json().ticket.id;
}

/** One pass of the detection responder over everything that waits for it. */
export const respond = (w: World) => w.app.alertResponder.runOnce();

/**
 * Puts the moment the operator was switched on for a clinic into the past,
 * for tests that give an alert or a message an earlier time. The database
 * keeps that moment itself (migration 0011), so its trigger is set aside.
 */
export async function switchedOnAgo(w: World, clinicId: string, interval: string): Promise<void> {
  await w.pool.query("alter table clinics disable trigger clinics_operator_stamp");
  try {
    await w.pool.query("update clinics set operator_enabled_at = now() - $2::interval where id = $1", [clinicId, interval]);
  } finally {
    await w.pool.query("alter table clinics enable trigger clinics_operator_stamp");
  }
}

/** Makes a task's lease run out, as if the operator that claimed it had died. */
export async function expireLease(w: World, taskId: string): Promise<void> {
  await w.pool.query("update operator_tasks set lease_until = now() - interval '1 second' where id = $1", [taskId]);
}
