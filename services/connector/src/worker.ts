/**
 * What the connector does: sync each connected clinic's directory and Intune
 * devices, and carry out queued account commands.
 *
 * It starts in observe mode, where it decides and reports but calls no
 * endpoint that changes anything. Only an explicit enforce flag lets it act.
 */
import {
  NOT_SUPPORTED_DETAIL,
  describeGraphError,
  executeAccountAction,
  isSupportedAccountAction,
  type GraphClient,
} from "@cyreva/m365";
import type { ClaimedCommand, Integration, ResultStatus, Store, SyncBatch } from "./store.ts";

export type Graph = Pick<
  GraphClient,
  | "listUsers"
  | "listPrivilegedRoleMembers"
  | "listMfaRegistration"
  | "listManagedDevices"
  | "revokeSignInSessions"
  | "setAccountEnabled"
>;

export type Log = (level: "info" | "warn" | "error", message: string, fields?: Record<string, unknown>) => void;

export interface WorkerDeps {
  store: Store;
  graph: Graph;
  /** False (observe) unless the operator asked for enforce explicitly. */
  enforce: boolean;
  log: Log;
  /** Must be the clock the Graph client uses: command deadlines are handed to it. */
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /**
   * The longest this connector works on one command, in milliseconds, retry
   * waits included. Default 60 s, and never more than half the command lease.
   */
  commandBudgetMs?: number;
}

const DEFAULT_COMMAND_BUDGET_MS = 60_000;

/**
 * How long one command may take: the configured budget, cut to half the
 * lease the database reported with the claim. A command that is still being
 * worked on when its lease runs out is recorded as interrupted by the next
 * claim, so the work has to end well before that.
 */
export function commandBudgetMs(deps: Pick<WorkerDeps, "commandBudgetMs">, cmd: Pick<ClaimedCommand, "leaseSeconds">): number {
  const leaseMs = cmd.leaseSeconds > 0 ? cmd.leaseSeconds * 1000 : 120_000;
  return Math.max(1000, Math.min(deps.commandBudgetMs ?? DEFAULT_COMMAND_BUDGET_MS, Math.floor(leaseMs / 2)));
}

export const DETAIL = {
  notConnected: "Microsoft 365 is not connected for this clinic",
  noAccount: "the user has no linked Microsoft 365 account",
  admin:
    "the account holds a privileged directory role and was not locked, so the clinic cannot be locked out of its own tenant",
  observe: "observe mode: nothing was changed",
} as const;

const DETAIL_BYTES = 512;

/**
 * Makes a result detail safe to store and show: printable ASCII only, at
 * most 512 bytes, and no long unbroken run of token-like characters.
 */
export function safeDetail(detail: string): string {
  return detail
    .replace(/[^\x20-\x7e]/g, "?")
    .replace(/[A-Za-z0-9+/_=.-]{40,}/g, "[removed]")
    .slice(0, DETAIL_BYTES);
}

function errorText(err: unknown): string {
  const text = describeGraphError(err);
  return text === "internal error" ? "internal error in the connector" : text;
}

// Sync -------------------------------------------------------------------------

async function readTenant(graph: Graph, tenantId: string): Promise<SyncBatch> {
  const users = await graph.listUsers(tenantId);
  // A tenant always has at least one user. An empty list would mark every
  // stored account as removed, so it is treated as a failed read.
  if (users.length === 0) throw new Error("no users returned");
  const admins = await graph.listPrivilegedRoleMembers(tenantId);
  const mfa = await graph.listMfaRegistration(tenantId);
  const devices = await graph.listManagedDevices(tenantId);
  return {
    accounts: users.map((u) => ({
      external_id: u.id,
      user_principal_name: u.userPrincipalName,
      display_name: u.displayName,
      enabled: u.accountEnabled,
      user_type: u.userType,
      is_admin: admins.has(u.id),
      mfa_registered: mfa === null ? null : (mfa.get(u.id) ?? null),
    })),
    mfa_known: mfa !== null,
    devices:
      devices === null
        ? null
        : devices.map((d) => ({
            external_id: d.id,
            name: d.deviceName,
            serial: d.serialNumber,
            os: d.operatingSystem,
            os_version: d.osVersion,
            compliance_state: d.complianceState,
            encrypted: d.isEncrypted,
            last_contact_at: d.lastSyncDateTime,
          })),
  };
}

/** Syncs one clinic. Returns true when the sync was stored. Never throws. */
export async function syncIntegration(deps: WorkerDeps, integration: Integration): Promise<boolean> {
  const where = { clinic: integration.clinicId };
  let batch: SyncBatch;
  try {
    batch = await readTenant(deps.graph, integration.tenantId);
  } catch (err) {
    const reason = err instanceof Error && err.message === "no users returned" ? err.message : errorText(err);
    deps.log("warn", "sync failed while reading Microsoft 365", { ...where, reason });
    await deps.store
      .syncFailed(integration, safeDetail(reason))
      .catch(() => deps.log("error", "could not record the failed sync", where));
    return false;
  }
  try {
    const counts = await deps.store.storeSync(integration, batch);
    if (counts === null) {
      deps.log("warn", "sync discarded: the clinic's link changed while it ran", where);
      return false;
    }
    // Counts only; no names or addresses in the log.
    deps.log("info", "sync stored", { ...where, ...counts });
    return true;
  } catch (err) {
    const code = (err as { code?: string }).code;
    deps.log("error", "sync could not be stored", { ...where, code: typeof code === "string" ? code : "" });
    await deps.store
      .syncFailed(integration, "the sync could not be stored")
      .catch(() => deps.log("error", "could not record the failed sync", where));
    return false;
  }
}

export interface SyncSchedule {
  intervalMs: number;
  /** Wait before trying again after a failed sync. */
  retryMs: number;
  /** When each link was last tried by this process. */
  attempts: Map<string, number>;
}

/** Syncs every link whose last successful sync is older than the interval. */
export async function syncDue(deps: WorkerDeps, schedule: SyncSchedule): Promise<number> {
  const now = (deps.now ?? Date.now)();
  let done = 0;
  for (const i of await deps.store.integrations()) {
    const last = i.lastSyncAt?.getTime() ?? 0;
    const tried = schedule.attempts.get(i.integrationId) ?? 0;
    if (now - last < schedule.intervalMs || now - tried < schedule.retryMs) continue;
    schedule.attempts.set(i.integrationId, now);
    if (await syncIntegration(deps, i)) done++;
  }
  return done;
}

// Commands ---------------------------------------------------------------------

interface Outcome {
  status: ResultStatus;
  detail: string;
  /** A failed lock that got as far as disabling the account. */
  accountDisabled?: true;
}

/**
 * Decides and, in enforce mode, carries out one claimed command. Returns
 * null when the command turned out not to be ours to run (cancelled, expired,
 * started by another connector, or refused by the database because the link
 * changed after the claim), in which case nothing is reported from here.
 */
async function handle(deps: WorkerDeps, cmd: ClaimedCommand): Promise<Outcome | null> {
  if (!isSupportedAccountAction(cmd.action)) return { status: "refused", detail: NOT_SUPPORTED_DETAIL };
  if (cmd.linkStatus !== "connected" || cmd.tenantId === null) {
    return { status: "refused", detail: DETAIL.notConnected };
  }
  if (cmd.accountId === null) return { status: "refused", detail: DETAIL.noAccount };
  // From the last sync. Unknown is treated as an administrator.
  if (cmd.action === "account.lock" && cmd.accountIsAdmin !== false) {
    return { status: "refused", detail: DETAIL.admin };
  }
  if (!deps.enforce) return { status: "simulated", detail: DETAIL.observe };

  const now = deps.now ?? Date.now;
  const budget = commandBudgetMs(deps, cmd);
  if (cmd.action === "account.lock") {
    // The stored flag can be a sync interval old; ask again before locking.
    // Nothing has been started yet, so this read has a budget of its own.
    let admins: Set<string>;
    try {
      admins = await deps.graph.listPrivilegedRoleMembers(cmd.tenantId, { deadline: now() + budget });
    } catch (err) {
      return {
        status: "failed",
        detail: `could not confirm that the account is not an administrator (${errorText(err)}); not locked`,
      };
    }
    if (admins.has(cmd.accountId)) return { status: "refused", detail: DETAIL.admin };
  }

  // Recorded and committed before the first call that changes anything, so a
  // crash from here on leaves a started command, which is never run again.
  // The database also checks, under the clinic's lock, that the link and the
  // account are still the ones this command was claimed with, and renews the
  // lease. From here the whole action has one deadline, well inside it.
  if (!(await deps.store.commandStarted(cmd))) return null;
  return executeAccountAction(deps.graph, cmd.tenantId, cmd.action, cmd.accountId, { deadline: now() + budget });
}

async function report(deps: WorkerDeps, cmd: ClaimedCommand, outcome: Outcome): Promise<void> {
  const sleep = deps.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const detail = safeDetail(outcome.detail);
  for (let attempt = 1; ; attempt++) {
    try {
      const recorded =
        outcome.accountDisabled === true
          ? await deps.store.commandResult(cmd.id, outcome.status, detail, { accountDisabled: true })
          : await deps.store.commandResult(cmd.id, outcome.status, detail);
      deps.log(recorded ? "info" : "warn", recorded ? "command result recorded" : "command result not accepted", {
        clinic: cmd.clinicId,
        command: cmd.id,
        action: cmd.action,
        status: outcome.status,
      });
      return;
    } catch {
      if (attempt >= 3) {
        // A started command is later reported failed by the claim step; any
        // other is claimed again after its lease.
        deps.log("error", "command result could not be recorded", { clinic: cmd.clinicId, command: cmd.id });
        return;
      }
      await sleep(200 * attempt);
    }
  }
}

/** Claims and handles the account commands waiting now. Returns how many results it reported. */
export async function runCommands(deps: WorkerDeps): Promise<number> {
  let reported = 0;
  for (const clinicId of await deps.store.commandClinics()) {
    let claimed: ClaimedCommand[];
    try {
      claimed = await deps.store.claimCommands(clinicId);
    } catch {
      deps.log("error", "could not claim commands", { clinic: clinicId });
      continue;
    }
    for (const cmd of claimed) {
      let outcome: Outcome | null;
      try {
        outcome = await handle(deps, cmd);
      } catch {
        // Only the database call in handle can throw; the command is still
        // claimed and will come back after its lease.
        deps.log("error", "command could not be handled", { clinic: clinicId, command: cmd.id });
        continue;
      }
      if (outcome === null) {
        deps.log("warn", "command not run: cancelled, expired, already started, or the link changed since the claim", {
          clinic: clinicId,
          command: cmd.id,
        });
        continue;
      }
      await report(deps, cmd, outcome);
      reported++;
    }
  }
  return reported;
}
