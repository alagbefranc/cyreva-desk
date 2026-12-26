/**
 * The connector's whole view of the database: the security definer functions
 * granted to cyreva_connector. It has no table access.
 */
import { randomUUID } from "node:crypto";
import type pg from "pg";

export interface Integration {
  integrationId: string;
  clinicId: string;
  tenantId: string;
  status: string;
  lastSyncAt: Date | null;
}

export interface SyncAccount {
  external_id: string;
  user_principal_name: string;
  display_name: string;
  enabled: boolean;
  user_type: "member" | "guest";
  is_admin: boolean;
  mfa_registered: boolean | null;
}

export interface SyncDevice {
  external_id: string;
  name: string;
  serial: string | null;
  os: string;
  os_version: string;
  compliance_state: string;
  encrypted: boolean | null;
  last_contact_at: string | null;
}

export interface SyncBatch {
  accounts: SyncAccount[];
  /** False: the MFA report could not be read, so nothing is known. */
  mfa_known: boolean;
  /** Null: device management could not be read; stored devices are left alone. */
  devices: SyncDevice[] | null;
}

export type SyncCounts = Record<string, number | boolean | null>;

export interface ClaimedCommand {
  id: string;
  clinicId: string;
  action: string;
  userId: string;
  /** Status of the clinic's Microsoft 365 link; null when it has none. */
  linkStatus: string | null;
  tenantId: string | null;
  /** The directory account linked to the target user; null when there is none. */
  accountId: string | null;
  accountIsAdmin: boolean | null;
  /** The command lease, in seconds. The work on one command must stay well under it. */
  leaseSeconds: number;
}

export type ResultStatus = "succeeded" | "failed" | "refused" | "simulated";

export interface Store {
  integrations(): Promise<Integration[]>;
  /** Null when the link is gone or now points at another tenant; nothing was stored. */
  storeSync(integration: Integration, batch: SyncBatch): Promise<SyncCounts | null>;
  syncFailed(integration: Integration, error: string): Promise<boolean>;
  commandClinics(): Promise<string[]>;
  claimCommands(clinicId: string): Promise<ClaimedCommand[]>;
  /**
   * True only if this call marked the command started; the caller may then
   * act, on exactly the tenant and account the claim named. The database
   * checks again, under the clinic's lock, that both are still what is
   * linked; if not, it records the command as refused and returns false.
   */
  commandStarted(cmd: ClaimedCommand): Promise<boolean>;
  /**
   * Records the result. Also accepted late, once, from the process that
   * started the command, when a claim has meanwhile marked it interrupted.
   * partial.accountDisabled: a failed lock that did disable the account; the
   * stored account is then marked disabled too.
   */
  commandResult(
    commandId: string,
    status: ResultStatus,
    detail: string,
    partial?: { accountDisabled?: boolean },
  ): Promise<boolean>;
}

/** One tenant that is due for a reading of its account signals. */
export interface AccountPoll {
  integrationId: string;
  clinicId: string;
  tenantId: string;
  /** Which of the four readings are due now. Each has its own schedule in the database. */
  due: { signIns: boolean; risk: boolean; rules: boolean; grants: boolean };
  /** Read sign-ins from this time on. */
  signinsFrom: Date;
  /** Read the sign-ins Microsoft rates risky from this time on (a longer stretch). */
  riskFrom: Date;
  /** Directory ids of the accounts whose inbox rules are due now. */
  ruleAccounts: string[];
}

export type SignalState = "ok" | "unavailable" | "error";

export interface SignInRow {
  id: string;
  account: string;
  at: string;
  country: string | null;
  city: string;
  ip: string;
  app: string;
  risk_level: string;
  risk_state: string;
}

/**
 * What one reading found. The shape connector_account_signals takes
 * (migration 0010). A reading that was not due or not attempted is left
 * out; `error` is a short reason in our own words, per reading.
 */
export interface SignalBatch {
  admins: string[];
  signins?: {
    state: SignalState;
    error?: string;
    complete: boolean;
    /** The time the reading was asked from, so the database can tell a stretch that was never read. */
    from: string;
    rows: SignInRow[];
  };
  risk?: { state: SignalState; error?: string; rows: SignInRow[] };
  rules?: {
    state: SignalState;
    error?: string;
    /** Every mailbox that was asked for, whatever came back: it goes to the back of the queue, in this order (the last one listed is last). */
    attempted: string[];
    /** Mailboxes whose rules were read to the end. Only these are baselined. */
    read: string[];
    /** Mailboxes whose list of rules was not read to its end (the page limit, its share of the time, an error part of the way): judged, never baselined. */
    partial: string[];
    /** Mailboxes whose own request Microsoft answered with a wait (429 and Retry-After): not asked again for that many seconds (the database caps it at an hour). */
    throttled?: { account: string; seconds: number }[];
    rows: {
      account: string;
      fingerprint: string;
      name: string;
      actions: string | null;
      forward_domains: string | null;
      matched_words: string | null;
      oversize: string | null;
      /** "true": the rule deletes and has no condition at all. */
      all_mail: string | null;
    }[];
  };
  grants?: {
    state: SignalState;
    error?: string;
    complete: boolean;
    rows: { account: string; fingerprint: string; app_name: string; app_id: string; scopes: string; consent_type: string }[];
  };
  /** Microsoft asked, on a request about the whole tenant, to be left alone for this long: no reading of this tenant before that. */
  retry_after_seconds?: number;
}

export type SignalCounts = Record<string, number | boolean>;

/** The part of the database surface that account takeover detection uses. */
export interface SignalStore {
  /** Claims the tenants that are due, longest overdue first. */
  accountPollsDue(limit: number, ruleAccounts: number): Promise<AccountPoll[]>;
  /** Null when the link is gone or now points at another tenant; nothing was stored. */
  accountSignals(poll: AccountPoll, batch: SignalBatch): Promise<SignalCounts | null>;
  /** A poll that stored nothing. The next one waits longer, and at least retryAfterSeconds. */
  accountPollFailed(poll: AccountPoll, error: string, retryAfterSeconds: number): Promise<boolean>;
}

/**
 * A string as Postgres can take it inside JSON: no NUL, and no half of a
 * surrogate pair (JSON.stringify writes one as an escape that the jsonb
 * parser refuses, and then the whole document with it). Each becomes "?".
 */
export function storable(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\u0000|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "?");
}

/**
 * The batch as JSON text. EVERY string in it passes through `storable`, so
 * no single value (a rule name, an application name, a city) can make the
 * document unparseable.
 */
export function batchJson(batch: SignalBatch): string {
  return JSON.stringify(batch, (_key, value: unknown) => (typeof value === "string" ? storable(value) : value));
}

/** The batch with every tenant-written text left out: what is stored when the text itself cannot be. */
export function withoutFreeText(batch: SignalBatch): SignalBatch {
  const bare = (r: SignInRow): SignInRow => ({ ...r, city: "", app: "" });
  return {
    ...batch,
    ...(batch.signins ? { signins: { ...batch.signins, rows: batch.signins.rows.map(bare) } } : {}),
    ...(batch.risk ? { risk: { ...batch.risk, rows: batch.risk.rows.map(bare) } } : {}),
    ...(batch.rules ? { rules: { ...batch.rules, rows: batch.rules.rows.map((r) => ({ ...r, name: "" })) } } : {}),
    ...(batch.grants ? { grants: { ...batch.grants, rows: batch.grants.rows.map((r) => ({ ...r, app_name: "" })) } } : {}),
  };
}

export class PgStore implements Store, SignalStore {
  private readonly pool: pg.Pool;
  /** Names this connector process on the commands it starts. Random, and not a secret. */
  readonly workerId: string;

  constructor(pool: pg.Pool, workerId: string = randomUUID()) {
    this.pool = pool;
    this.workerId = workerId;
  }

  /** One function call in its own transaction, as cyreva_connector. Committed before it returns. */
  private async run<T extends pg.QueryResultRow>(sql: string, params: unknown[]): Promise<T[]> {
    const client = await this.pool.connect();
    let broken = false;
    try {
      await client.query("begin");
      await client.query("set local role cyreva_connector");
      await client.query("set local lock_timeout = '10s'");
      await client.query("set local statement_timeout = '60s'");
      const r = await client.query<T>(sql, params);
      await client.query("commit");
      return r.rows;
    } catch (err) {
      await client.query("rollback").catch(() => {
        broken = true;
      });
      throw err;
    } finally {
      client.release(broken ? true : undefined);
    }
  }

  async integrations(): Promise<Integration[]> {
    const rows = await this.run<{
      integration_id: string;
      clinic_id: string;
      tenant_id: string;
      status: string;
      last_sync_at: Date | null;
    }>("select * from connector_integrations()", []);
    return rows.map((r) => ({
      integrationId: r.integration_id,
      clinicId: r.clinic_id,
      tenantId: r.tenant_id,
      status: r.status,
      lastSyncAt: r.last_sync_at,
    }));
  }

  async storeSync(integration: Integration, batch: SyncBatch): Promise<SyncCounts | null> {
    const rows = await this.run<{ counts: SyncCounts | null }>(
      "select connector_store_sync($1, $2, $3::jsonb) as counts",
      [integration.integrationId, integration.tenantId, JSON.stringify(batch)],
    );
    return rows[0]?.counts ?? null;
  }

  async syncFailed(integration: Integration, error: string): Promise<boolean> {
    const rows = await this.run<{ ok: boolean }>("select connector_sync_failed($1, $2, $3) as ok", [
      integration.integrationId,
      integration.tenantId,
      error,
    ]);
    return rows[0]?.ok ?? false;
  }

  async commandClinics(): Promise<string[]> {
    const rows = await this.run<{ clinic_id: string }>("select clinic_id from connector_command_clinics()", []);
    return rows.map((r) => r.clinic_id);
  }

  async claimCommands(clinicId: string): Promise<ClaimedCommand[]> {
    const rows = await this.run<{
      command_id: string;
      command_action: string;
      target_user: string;
      link_status: string | null;
      link_tenant: string | null;
      account_external_id: string | null;
      account_is_admin: boolean | null;
      lease_seconds: number;
    }>("select * from connector_claim_commands($1)", [clinicId]);
    return rows.map((r) => ({
      id: r.command_id,
      clinicId,
      action: r.command_action,
      userId: r.target_user,
      linkStatus: r.link_status,
      tenantId: r.link_tenant,
      accountId: r.account_external_id,
      accountIsAdmin: r.account_is_admin,
      leaseSeconds: r.lease_seconds,
    }));
  }

  async commandStarted(cmd: ClaimedCommand): Promise<boolean> {
    const rows = await this.run<{ ok: boolean }>("select connector_command_started($1, $2, $3, $4) as ok", [
      cmd.id,
      cmd.tenantId,
      cmd.accountId,
      this.workerId,
    ]);
    return rows[0]?.ok ?? false;
  }

  async commandResult(
    commandId: string,
    status: ResultStatus,
    detail: string,
    partial: { accountDisabled?: boolean } = {},
  ): Promise<boolean> {
    const rows = await this.run<{ ok: boolean }>("select connector_command_result($1, $2, $3, $4, $5) as ok", [
      commandId,
      status,
      detail,
      this.workerId,
      partial.accountDisabled === true,
    ]);
    return rows[0]?.ok ?? false;
  }

  async accountPollsDue(limit: number, ruleAccounts: number): Promise<AccountPoll[]> {
    const rows = await this.run<{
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
    }>("select * from connector_account_polls_due($1, $2)", [limit, ruleAccounts]);
    return rows.map((r) => ({
      integrationId: r.integration_id,
      clinicId: r.clinic_id,
      tenantId: r.tenant_id,
      due: { signIns: r.signins_due, risk: r.risk_due, rules: r.rules_due, grants: r.grants_due },
      signinsFrom: r.signins_from,
      riskFrom: r.risk_from,
      ruleAccounts: r.rule_accounts,
    }));
  }

  async accountSignals(poll: AccountPoll, batch: SignalBatch): Promise<SignalCounts | null> {
    const send = async (b: SignalBatch) =>
      (
        await this.run<{ counts: SignalCounts | null }>("select connector_account_signals($1, $2, $3::jsonb) as counts", [
          poll.integrationId,
          poll.tenantId,
          batchJson(b),
        ])
      )[0]?.counts ?? null;
    try {
      return await send(batch);
    } catch (err) {
      // Class 22 is "this value cannot be stored" (22P02, 22P05, 22021: text
      // Postgres will not take). batchJson should make that impossible; if a
      // value still gets through, the facts are stored without the
      // tenant-written text rather than not at all.
      const code = (err as { code?: unknown }).code;
      if (typeof code !== "string" || !code.startsWith("22")) throw err;
      return send(withoutFreeText(batch));
    }
  }

  async accountPollFailed(poll: AccountPoll, error: string, retryAfterSeconds: number): Promise<boolean> {
    const rows = await this.run<{ ok: boolean }>("select connector_account_poll_failed($1, $2, $3, $4) as ok", [
      poll.integrationId,
      poll.tenantId,
      error,
      Math.max(0, Math.min(86_400, Math.ceil(retryAfterSeconds))),
    ]);
    return rows[0]?.ok ?? false;
  }
}
