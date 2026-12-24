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

export class PgStore implements Store {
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
}
