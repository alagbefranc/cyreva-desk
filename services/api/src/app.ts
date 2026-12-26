/**
 * Core API. Every request to change a device or account comes through
 * POST /v1/clinics/:clinicId/actions, is judged by the policy engine, and is
 * recorded with its decision before anything is dispatched.
 */
import { hashToken, newToken, withScope, type Scope } from "@cyreva/db";
import {
  ACTION_CATALOG,
  DEFAULT_LIMITS,
  evaluate,
  isActionType,
  type ActionRequest,
  type ActionType,
  type Decision,
  type PastAction,
  type PolicyContext,
  type Requester,
} from "@cyreva/policy-engine";
import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import type pg from "pg";
import {
  createAlertResponder,
  registerAlertRoutes,
  untrustedText,
  type AlertResponder,
  type ResponderOptions,
} from "./alerts.ts";
import { executorOf, isExecutable, isSupported } from "./executors.ts";
import { registerM365Routes, type M365Options } from "./m365.ts";
import {
  OPERATOR_TEXT_LIMITS,
  operatorActionRequest,
  operatorTextOk,
  operatorTicketGate,
  registerOperatorRoutes,
} from "./operator.ts";
import { registerTicketRoutes } from "./tickets.ts";

export interface Principal {
  kind: Requester;
  id: string;
  providerId: string | null;
  clinicId: string | null;
}

declare module "fastify" {
  interface FastifyRequest {
    principal: Principal;
  }
  interface FastifyInstance {
    /** Answers alerts by the fixed rule. Built with the app, started by server.ts. See alerts.ts. */
    alertResponder: AlertResponder;
  }
}

/**
 * What the clinic helpers need to know of whoever is acting: who, in which
 * clinic, and where to log. A request has all three. The alert responder,
 * which acts with no request, supplies them itself.
 */
export type Caller = Pick<FastifyRequest, "principal" | "params" | "log">;

/** What a decided action request comes to. */
export type RequestedAction =
  | { found: false }
  | {
      found: true;
      id: string;
      targetId: string;
      decision: Decision;
      status: "dispatched" | "pending_approval" | "not_run";
      /** Whether a command for the action has anywhere to go (executors.ts). */
      executable: boolean;
      confirmBy: Date | null;
    };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ENROLMENT_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
/** Every status of an action request (migrations 0006, 0012 and 0013). */
const ACTION_STATUSES = [
  "dispatched",
  "pending_approval",
  "not_run",
  "cancelled",
  "completed",
  "failed",
  "declined",
  "approved_not_run",
] as const;
/**
 * What GET /actions takes as `status`: one status, or "decided" for every
 * request that needed a manager's decision and is no longer waiting for it
 * (approved, declined, and whatever became of an approved one).
 */
const ACTION_STATUS_FILTERS = [...ACTION_STATUSES, "decided"] as const;
const LIST_MAX = 100;

/** Text Postgres can store and a person can read: no control characters, valid Unicode. */
function cleanText(s: string): boolean {
  return s.isWellFormed() && !CONTROL_CHARS.test(s);
}

function cleanParams(params: Record<string, string>): boolean {
  return Object.entries(params).every(([k, v]) => cleanText(k) && cleanText(v));
}

/** Key-order-independent comparison of two flat string maps. */
function sameParams(a: Record<string, string>, b: Record<string, string>): boolean {
  const ka = Object.keys(a).sort();
  const kb = Object.keys(b).sort();
  return ka.length === kb.length && ka.every((k, i) => k === kb[i] && a[k] === b[k]);
}

/**
 * In-flight requests allowed per clinic in this process, counted separately
 * for three kinds: decisions (actions and approvals), ticket writes, and
 * administration (enrolment tokens and autonomy changes). The audited steps
 * of the kill switch have the same cap, counted on their own.
 */
const DEFAULT_MAX_IN_FLIGHT_PER_CLINIC = 4;
/**
 * How many of one clinic's requests may hold a handler connection at a time,
 * whatever they are: reads, the three kinds above, the Microsoft 365 routes.
 * The rest wait in memory. server.ts gives the handler pool 10 connections,
 * so one clinic whose locks are stuck leaves two for everyone else.
 */
const DEFAULT_MAX_CONNECTIONS_PER_CLINIC = 8;
/**
 * A transaction that has run this long starts no further statement and is
 * not committed: it is rolled back and answered 503. The statement running
 * at that moment still ends by its own bounds, below.
 */
const DEFAULT_TRANSACTION_MS = 15_000;
/**
 * How long a transaction waits for any one lock, and how long a request
 * waits in memory for its clinic's turn, before it is answered 503.
 */
const DEFAULT_LOCK_TIMEOUT_MS = 5000;
const STATEMENT_TIMEOUT_MS = 15_000;
const KILL_SWITCH_ATTEMPTS = 5;
/** How often an audited transaction is run when Postgres ends it as a deadlock victim. */
const DEADLOCK_ATTEMPTS = 3;
/** Sent with every 503: the database was busy, and a second is long enough to try again. */
const BUSY_RETRY_AFTER_SECONDS = 1;

/**
 * The two advisory locks of a clinic. The audit lock (key 0) is the one the
 * audit_log trigger takes; every audited transaction takes it itself, before
 * any row. The decision lock (key 1) is taken before it by the routes that
 * decide or read an action request.
 */
const AUDIT_LOCK = "select pg_advisory_xact_lock(hashtextextended($1, 0))";
const DECISION_LOCK = "select pg_advisory_xact_lock(hashtextextended($1, 1))";

export interface AppOptions {
  /** Separate pool for token lookups, so busy clinics cannot starve sign-in. */
  authPool?: pg.Pool;
  /**
   * Reserved pool for the kill switch, so it does not queue behind ordinary
   * requests. One clinic holds at most two of its connections: one for
   * setting the switch and one for an audited step (the cancel step of "on",
   * or "off"). server.ts gives it four.
   */
  controlPool?: pg.Pool;
  maxInFlightPerClinic?: number;
  /** See DEFAULT_MAX_CONNECTIONS_PER_CLINIC. */
  maxConnectionsPerClinic?: number;
  /** See DEFAULT_TRANSACTION_MS. */
  transactionMs?: number;
  /** See DEFAULT_LOCK_TIMEOUT_MS. Tests shorten it. */
  lockTimeoutMs?: number;
  logger?: boolean | object;
  /** Microsoft 365 app registration. Without it the connection routes answer 503. */
  m365?: M365Options;
  /**
   * The reverse proxies whose X-Forwarded-For is believed: a hop count or a
   * list of addresses and CIDR ranges (TRUST_PROXY, see proxy.ts). Without
   * it the client address is the TCP peer.
   */
  trustProxy?: number | string[];
  /** The alert responder's pool and pace. See ResponderOptions in alerts.ts. */
  responder?: ResponderOptions;
}

/** A hop count becomes the function proxy-addr would build for it: the nearest n senders are proxies. */
function trustFn(trust: number | string[]): string[] | ((address: string, hop: number) => boolean) {
  return typeof trust === "number" ? (_address, hop) => hop < trust : trust;
}

function httpError(statusCode: number, message: string, extra: object = {}): Error {
  return Object.assign(new Error(message), { statusCode }, extra);
}

/** Deadlock victim or lock wait timed out: safe to run the transaction again. */
function isLockError(err: unknown): boolean {
  const code = (err as { code?: string }).code;
  return code === "40P01" || code === "55P03";
}

/** The database is busy or the connection went away; the caller should retry. */
function isBusyError(err: { code?: string; message: string }): boolean {
  const code = err.code ?? "";
  return (
    isLockError(err) ||
    code === "57014" ||
    /^57P0[123]$/.test(code) ||
    code.startsWith("08") ||
    ["ECONNRESET", "ECONNREFUSED", "EPIPE"].includes(code) ||
    /timeout exceeded when trying to connect|Connection terminated|connection error and is not queryable/.test(
      err.message,
    )
  );
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The 503 of a request that was turned away or given up before it wrote anything. */
const busyError = () => httpError(503, "busy, try again");

/**
 * Lets at most `limit` callers per key run at a time. The others wait in
 * memory, in order, holding no database connection; one that has waited
 * `waitMs` is turned away with a 503.
 */
function turnstile(limit: number, waitMs: number) {
  const keys = new Map<string, { running: number; queue: (() => void)[] }>();
  return async function inTurn<T>(key: string, fn: () => Promise<T>): Promise<T> {
    let k = keys.get(key);
    if (!k) {
      k = { running: 0, queue: [] };
      keys.set(key, k);
    }
    const state = k;
    if (state.running < limit) {
      state.running++;
    } else {
      // Whoever leaves hands its place to the first in the queue.
      await new Promise<void>((resolve, reject) => {
        const enter = () => {
          clearTimeout(timer);
          resolve();
        };
        const timer = setTimeout(() => {
          state.queue.splice(state.queue.indexOf(enter), 1);
          reject(busyError());
        }, waitMs);
        state.queue.push(enter);
      });
    }
    try {
      return await fn();
    } finally {
      const next = state.queue.shift();
      if (next) next();
      else if (--state.running === 0) keys.delete(key);
    }
  };
}

/**
 * The client a transaction's code is given: the same connection, except that
 * no statement is started once the transaction's time is up.
 */
function untilDeadline<C extends pg.ClientBase>(client: C, endsAt: number): C {
  const bounded = Object.create(client) as C;
  const query = (...args: unknown[]) => {
    if (Date.now() > endsAt) return Promise.reject(busyError());
    return Reflect.apply(client.query, client, args);
  };
  bounded.query = query as C["query"];
  return bounded;
}

/** A short pause of uneven length, so two transactions that collided do not meet again at once. */
const jitter = (attempt: number) => sleep(attempt * (20 + Math.floor(Math.random() * 60)));

interface ClinicRow {
  id: string;
  ai_kill_switch: boolean;
  /** The per-clinic switch of the AI operator (migration 0011). */
  operator_enabled: boolean;
}

interface Reply {
  status: number;
  body: unknown;
}

async function audit(
  c: pg.ClientBase,
  clinicId: string,
  actor: string,
  event: string,
  detail: Record<string, unknown>,
): Promise<void> {
  await c.query("insert into audit_log (clinic_id, actor, event, detail) values ($1, $2, $3, $4)", [
    clinicId,
    actor,
    event,
    JSON.stringify(detail),
  ]);
}

function actorOf(p: Principal): string {
  return `${p.kind}:${p.id}`;
}

/**
 * Returns the target's canonical ID, or null if it does not exist in this
 * clinic. Device and account IDs come back exactly as the database stores
 * them, so later comparisons never depend on the caller's letter case.
 */
async function resolveTarget(
  c: pg.ClientBase,
  clinicId: string,
  action: ActionType,
  targetId: string,
): Promise<string | null> {
  const kind = ACTION_CATALOG[action].target;
  if (kind === "clinic") return targetId.toLowerCase() === clinicId ? clinicId : null;
  if (kind === "message") return targetId;
  if (!UUID.test(targetId)) return null;
  const table = kind === "device" ? "devices" : "users";
  const r = await c.query<{ id: string }>(
    `select id::text as id from ${table} where id = $1 and clinic_id = $2`,
    [targetId, clinicId],
  );
  return r.rows[0]?.id ?? null;
}

/**
 * Reads everything the engine needs. The caller holds the clinic's decision
 * lock and audit lock (see `audited`), so no other decision, autonomy change
 * or kill switch step of the clinic is open. The clinic row is read FOR SHARE
 * and held to the end of the transaction for the one writer that takes
 * neither lock, the first step of turning the kill switch on: if that step
 * is open the decision waits and then sees the switch on, and if it arrives
 * during the decision it waits until the decision has committed.
 */
async function policyContext(c: pg.ClientBase, clinic: { id: string }): Promise<PolicyContext & { stamp: string }> {
  const clinicKill = (
    await c.query<{ ai_kill_switch: boolean }>("select ai_kill_switch from clinics where id = $1 for share", [
      clinic.id,
    ])
  ).rows[0]!.ai_kill_switch;
  // The clock, read once, with the locks held and before the global switch
  // is read. `stamp` is the same instant in the database's own precision: it
  // becomes the created_at of a command this decision queues (queueCommand).
  const { now, stamp } = (
    await c.query<{ now: Date; stamp: string }>(
      "select t as now, t::text as stamp from (select clock_timestamp() as t) clock",
    )
  ).rows[0]!;
  const global = (await c.query<{ ai_kill_switch: boolean }>("select ai_kill_switch from platform_settings"))
    .rows[0]!.ai_kill_switch;
  const autonomy = await c.query<{ action: string }>(
    "select action from clinic_autonomy where clinic_id = $1",
    [clinic.id],
  );
  // A request cancelled by the kill switch was still decided, and its command
  // may have reached the device, so it keeps counting towards the limit. So
  // does one whose device has since reported a result ('completed', 'failed').
  // The AI operator and detection draw on one allowance: the limit is on what
  // happens to a clinic automatically, whoever asked.
  const recent = await c.query<{ action: string; target_id: string; created_at: Date }>(
    `select action, target_id, created_at from action_requests
     where clinic_id = $1 and requested_by in ('ai_operator', 'detection')
       and status in ('dispatched', 'cancelled', 'completed', 'failed')
       and created_at >= $2`,
    [clinic.id, new Date(now.getTime() - DEFAULT_LIMITS.windowMs)],
  );
  const recentAiActions: PastAction[] = [];
  for (const r of recent.rows) {
    if (isActionType(r.action)) {
      recentAiActions.push({ action: r.action, targetId: r.target_id, at: r.created_at });
    }
  }
  return {
    now,
    stamp,
    killSwitch: { global, clinic: clinicKill },
    automaticActions: new Set(autonomy.rows.map((r) => r.action).filter(isActionType)),
    recentAiActions,
  };
}

function statusFor(d: Decision): "dispatched" | "pending_approval" | "not_run" {
  if (d.outcome === "execute" || d.outcome === "execute_pending_confirmation") return "dispatched";
  if (d.outcome === "require_approval") return "pending_approval";
  return "not_run";
}

/**
 * Queues a decision's command. `stamp` is the decision's clock reading
 * (policyContext), taken while the clinic's decision lock is held, and
 * becomes the command's created_at, by which a device is handed its commands
 * oldest first. So a clinic's commands are in the order in which their
 * decisions held the lock. The column's default, now(), is the START of the
 * transaction, before it waited for the lock: with it a release whose
 * transaction began first but decided second was queued in front of an
 * isolation decided before it.
 * The stamp is read before the decision reads the global kill switch, so a
 * command decided before a switch went on is still stamped earlier than that
 * switch going off again, which is what a check-in cancels by.
 */
async function queueCommand(
  c: pg.ClientBase,
  clinicId: string,
  requestId: string,
  action: ActionType,
  targetId: string,
  params: unknown,
  stamp: string,
): Promise<void> {
  await c.query(
    `insert into commands (clinic_id, action_request_id, target_kind, target_id, action, params, created_at)
     values ($1, $2, $3, $4, $5, $6, $7::timestamptz)`,
    [clinicId, requestId, ACTION_CATALOG[action].target, targetId, action, JSON.stringify(params), stamp],
  );
}

/**
 * Cancels the clinic's automatically requested commands (the AI operator's
 * and detection's) not yet confirmed delivered. The kill switch means "no
 * automatic actions". An alert waiting on a cancelled isolation goes back to
 * open (the trigger on commands, migration 0009).
 * The caller holds the clinic's audit lock, as a device check-in does when
 * it locks command rows.
 */
async function cancelAiCommands(c: pg.ClientBase, clinicId: string): Promise<{ id: string; was: string }[]> {
  const r = await c.query<{ id: string; was: string; action_request_id: string }>(
    `with pending as (
       select c.id, c.status as was, c.action_request_id from commands c
       join action_requests ar on ar.id = c.action_request_id
       where c.clinic_id = $1 and c.status in ('queued', 'sent')
         and ar.requested_by in ('ai_operator', 'detection')
       for update of c)
     update commands c set status = 'cancelled' from pending
     where c.id = pending.id
     returning c.id, pending.was, c.action_request_id`,
    [clinicId],
  );
  await c.query("update action_requests set status = 'cancelled' where id = any($1::uuid[])", [
    r.rows.map((x) => x.action_request_id),
  ]);
  return r.rows.map((x) => ({ id: x.id, was: x.was }));
}

/**
 * A checked-out client reports a lost connection as an 'error' event on
 * itself, and the pool only listens while the client is idle. With no
 * listener Node treats the event as fatal.
 */
const lostClients = new WeakSet<object>();
const guardedPools = new WeakSet<pg.Pool>();

function guardClient(client: pg.PoolClient, log: (err: Error) => void): void {
  if (client.listenerCount("error") > 0) return;
  client.on("error", (err) => {
    lostClients.add(client);
    log(err);
  });
}

const clinicParams = {
  type: "object",
  required: ["clinicId"],
  properties: { clinicId: { type: "string" } },
} as const;

export function buildApp(pool: pg.Pool, opts: AppOptions = {}): FastifyInstance {
  const authPool = opts.authPool ?? pool;
  const controlPool = opts.controlPool ?? pool;
  const maxInFlight = opts.maxInFlightPerClinic ?? DEFAULT_MAX_IN_FLIGHT_PER_CLINIC;
  const transactionMs = opts.transactionMs ?? DEFAULT_TRANSACTION_MS;
  const lockTimeoutMs = Math.max(1, Math.floor(opts.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS));
  // One clinic's share of the handler pool. The control pool has turns of its
  // own (see the kill switch route).
  const clinicTurn = turnstile(opts.maxConnectionsPerClinic ?? DEFAULT_MAX_CONNECTIONS_PER_CLINIC, lockTimeoutMs);
  const app = Fastify({
    bodyLimit: 64 * 1024,
    logger: opts.logger ?? false,
    ...(opts.trustProxy !== undefined ? { trustProxy: trustFn(opts.trustProxy) } : {}),
    // Reject unexpected fields instead of dropping them, and never coerce
    // types: {"on": null} must not be read as "off".
    ajv: { customOptions: { removeAdditional: false, coerceTypes: false } },
  });

  const logLost = (err: Error) => app.log.error({ err }, "database connection failed");
  for (const p of new Set([pool, authPool, controlPool, ...(opts.responder?.pool ? [opts.responder.pool] : [])])) {
    if (guardedPools.has(p)) continue;
    guardedPools.add(p);
    p.on("connect", (client) => guardClient(client, logLost));
    p.on("error", logLost);
  }

  /** Checks a client out; one whose connection has failed is discarded on release. */
  async function checkout(from: pg.Pool): Promise<{ client: pg.PoolClient; done: () => void }> {
    const client = await from.connect();
    guardClient(client, logLost); // covers clients created before buildApp
    return { client, done: () => client.release(lostClients.has(client) ? true : undefined) };
  }

  app.setErrorHandler((err: Error & { statusCode?: number; code?: string; retryAfter?: number }, req, reply) => {
    let status = err.statusCode && err.statusCode >= 400 ? err.statusCode : 500;
    // Database busy or gone: pool exhausted, lock wait, deadlock, timeout, lost connection.
    if (status === 500 && isBusyError(err)) status = 503;
    if (err.retryAfter) void reply.header("retry-after", String(err.retryAfter));
    else if (status === 503) void reply.header("retry-after", String(BUSY_RETRY_AFTER_SECONDS));
    if (status >= 500) {
      // A database error can quote the row it failed on. On a ticket route
      // that row holds ticket text, so only the error's code is logged.
      // The same on an alert route: the row holds what a device reported.
      const sensitive = req.routeOptions?.config as { ticketText?: boolean; alertDetail?: boolean } | undefined;
      if (sensitive?.ticketText || sensitive?.alertDetail) {
        req.log.error({ code: err.code, errorName: err.name }, "request failed");
      } else {
        req.log.error({ err }, "request failed");
      }
    }
    if (status === 503) return void reply.status(503).send({ error: "busy, try again" });
    // Never send internal error text to the caller.
    void reply.status(status).send({ error: status >= 500 ? "internal error" : err.message });
  });

  // Accept an empty body on JSON requests (approve has none), and drop
  // "__proto__" keys rather than letting them reach any object merge.
  app.addContentTypeParser("application/json", { parseAs: "string" }, (_req, body, done) => {
    if (body === "") return done(null, undefined);
    try {
      done(null, JSON.parse(body as string, (key, value) => (key === "__proto__" ? undefined : value)));
    } catch {
      done(httpError(400, "body is not valid JSON"));
    }
  });

  app.get("/healthz", { config: { public: true } }, async (_req, reply) => reply.status(204).send());

  // Nothing this API answers belongs in a browser's or a proxy's cache. A
  // route that sets its own cache-control keeps it. No CORS header is ever
  // set: a browser reaches the API only through a same-origin server (the
  // manager portal, ADR 0012).
  app.addHook("onSend", async (_req, reply) => {
    if (!reply.hasHeader("cache-control")) void reply.header("cache-control", "no-store");
  });

  app.decorateRequest("principal", null as unknown as Principal);

  app.addHook("onRequest", async (req) => {
    if ((req.routeOptions.config as { public?: boolean }).public) return;
    const header = req.headers.authorization ?? "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!token) throw httpError(401, "not authenticated");
    // Runs as cyreva_app like everything else, so the login role needs no
    // rights of its own.
    const { client, done } = await checkout(authPool);
    let row:
      | { principal_kind: Requester; principal_id: string; provider_id: string | null; clinic_id: string | null }
      | undefined;
    try {
      await client.query("begin; set local role cyreva_app");
      row = (await client.query("select * from auth_lookup_token($1)", [hashToken(token)])).rows[0];
      await client.query("commit");
    } catch (err) {
      await client.query("rollback").catch(() => {});
      throw err;
    } finally {
      done();
    }
    if (!row) throw httpError(401, "not authenticated");
    req.principal = {
      kind: row.principal_kind,
      id: row.principal_id,
      providerId: row.provider_id,
      clinicId: row.clinic_id,
    };
  });

  /**
   * Runs fn in one transaction scoped to the clinic in the URL. A clinic the
   * caller may not see is reported as not found, the same as one that does
   * not exist.
   *
   * Bounds. On the handler pool a clinic's requests take turns for a
   * connection (clinicTurn). In the transaction a lock wait ends after
   * lockTimeoutMs and a statement after STATEMENT_TIMEOUT_MS; once the
   * transaction is transactionMs old no further statement is started and it
   * is not committed. Each of these is a 503 and the transaction is rolled
   * back, so a 503 from here has written nothing.
   */
  async function inClinic(
    req: Caller,
    fn: (c: pg.PoolClient, clinic: ClinicRow) => Promise<Reply>,
    from: pg.Pool = pool,
  ): Promise<Reply> {
    const p = req.principal;
    const { clinicId } = req.params as { clinicId: string };
    if (!UUID.test(clinicId)) throw httpError(404, "clinic not found");
    if (p.clinicId && p.clinicId !== clinicId) throw httpError(404, "clinic not found");
    const scope: Scope = p.clinicId ? { clinicId: p.clinicId } : { providerId: p.providerId! };
    const run = async () => {
      const { client, done } = await checkout(from);
      try {
        return await withScope(client, scope, async (raw) => {
          const endsAt = Date.now() + transactionMs;
          const c = untilDeadline(raw, endsAt);
          // Bound how long one request can hold or wait for the clinic lock.
          await c.query(`set local lock_timeout = '${lockTimeoutMs}ms'`);
          await c.query(`set local statement_timeout = '${STATEMENT_TIMEOUT_MS}ms'`);
          const r = await c.query<ClinicRow>(
            "select id, ai_kill_switch, operator_enabled from clinics where id = $1",
            [clinicId],
          );
          const clinic = r.rows[0];
          if (!clinic) throw httpError(404, "clinic not found");
          // THE OFF SWITCH of the AI operator, in the one place every clinic
          // route passes: a clinic that has not switched the operator on does
          // not exist for its token. It reads nothing there and writes nothing.
          if (p.kind === "ai_operator" && !clinic.operator_enabled) throw httpError(404, "clinic not found");
          const out = await fn(c, clinic);
          // Not committed after its time: withScope rolls back on a throw.
          if (Date.now() > endsAt) throw busyError();
          return out;
        });
      } finally {
        done();
      }
    };
    return from === pool ? clinicTurn(clinicId.toLowerCase(), run) : run();
  }

  // Beyond a few requests of one kind in flight for a clinic, further ones of
  // that kind are turned away with 429. Together with clinicTurn this keeps
  // one clinic's stuck lock from taking every handler connection: the kinds
  // that wait for the clinic's locks are capped here, and whatever a clinic
  // sends, no more than its share of connections is in use for it.
  function limiter() {
    const inFlight = new Map<string, number>();
    return async function limited<T>(req: FastifyRequest, fn: () => Promise<T>): Promise<T> {
      const key = (req.params as { clinicId: string }).clinicId.toLowerCase();
      const n = inFlight.get(key) ?? 0;
      if (n >= maxInFlight) {
        throw httpError(429, "too many requests in progress for this clinic", { retryAfter: 1 });
      }
      inFlight.set(key, n + 1);
      try {
        return await fn();
      } finally {
        const left = inFlight.get(key)! - 1;
        if (left > 0) inFlight.set(key, left);
        else inFlight.delete(key);
      }
    };
  }
  const limited = limiter();
  // Ticket writes are counted on their own, so a pile-up of them can never
  // turn away an action request or an approval for the same clinic.
  const limitedTickets = limiter();
  // Enrolment tokens and autonomy changes, again on their own.
  const limitedAdmin = limiter();
  // The audited steps of the kill switch. Setting the switch is never capped.
  const limitedSwitch = limiter();
  // Turns on the control pool, per clinic: one connection for setting the
  // switch and one for an audited step. Further calls of the same clinic wait
  // in memory, so that clinic never holds more than two control connections
  // and another clinic's kill switch finds one free while only one clinic is
  // stuck. With two stuck clinics the pool of four is full.
  const switchTurn = turnstile(1, lockTimeoutMs);
  const switchAuditTurn = turnstile(1, lockTimeoutMs);
  const clinicKey = (req: FastifyRequest) => (req.params as { clinicId: string }).clinicId.toLowerCase();

  /**
   * inClinic for a transaction that writes an audit entry. One lock order
   * for all of them, the same the gateway's functions use (ADR 0008):
   *
   *   1. the clinic's decision lock, only where an action request is decided
   *      or read (POST actions, an approval, a ticket link);
   *   2. the clinic's audit lock;
   *   3. rows: the clinic, then devices, users, action requests, commands,
   *      tickets and whatever their foreign keys lock.
   *
   * inClinic's own read of the clinic takes no lock. The audit_log trigger
   * takes the audit lock again when the entry is written; by then it is held.
   * Taking it only there, after rows, is what used to deadlock: one
   * transaction held the clinic row and wanted the audit lock, another held
   * the audit lock and wanted the clinic row.
   */
  function locked(
    req: Caller,
    fn: (c: pg.PoolClient, clinic: ClinicRow) => Promise<Reply>,
    opts: { decisionLock?: boolean; from?: pg.Pool } = {},
  ): Promise<Reply> {
    return inClinic(
      req,
      async (c, clinic) => {
        if (opts.decisionLock) await c.query(DECISION_LOCK, [clinic.id]);
        await c.query(AUDIT_LOCK, [clinic.id]);
        return fn(c, clinic);
      },
      opts.from,
    );
  }

  /**
   * `locked`, run again if Postgres ends it as a deadlock victim. The lock
   * order should make that unreachable for the product's own transactions;
   * a session outside it (an administrator's, a migration) can still close a
   * cycle. The whole transaction was rolled back, so running it again is
   * safe. The pause is short and uneven. Only the error code is logged: on a
   * ticket route the error text can quote ticket text.
   */
  async function audited(
    req: Caller,
    fn: (c: pg.PoolClient, clinic: ClinicRow) => Promise<Reply>,
    opts: { decisionLock?: boolean; from?: pg.Pool } = {},
  ): Promise<Reply> {
    for (let attempt = 1; ; attempt++) {
      try {
        return await locked(req, fn, opts);
      } catch (err) {
        if (attempt >= DEADLOCK_ATTEMPTS || (err as { code?: string }).code !== "40P01") throw err;
        req.log.warn({ code: "40P01", attempt }, "transaction was a deadlock victim, running it again");
        await jitter(attempt);
      }
    }
  }

  /** `audited` for the routes that decide, under the decision lock and the per-clinic cap. */
  const decide = (req: FastifyRequest, fn: (c: pg.PoolClient, clinic: ClinicRow) => Promise<Reply>) =>
    limited(req, () => audited(req, fn, { decisionLock: true }));

  /** `audited` for enrolment tokens and autonomy changes, under their per-clinic cap. */
  const administer = (req: FastifyRequest, fn: (c: pg.PoolClient, clinic: ClinicRow) => Promise<Reply>) =>
    limitedAdmin(req, () => audited(req, fn));

  /** Runs a kill switch step again if it lost a deadlock or timed out waiting for a lock. */
  async function retryOnLock<T>(fn: () => Promise<T>): Promise<T> {
    for (let attempt = 1; ; attempt++) {
      try {
        return await fn();
      } catch (err) {
        if (attempt >= KILL_SWITCH_ATTEMPTS || !isLockError(err)) throw err;
        app.log.warn({ err, attempt }, "kill switch step hit a lock error, retrying");
        await sleep(50 * attempt + Math.floor(Math.random() * 50));
      }
    }
  }

  /**
   * An audited step of the kill switch (the cancel step of "on", or "off"):
   * under the per-clinic cap, one at a time per clinic on the control pool,
   * and run again after a lock error.
   */
  const auditedSwitchStep = (req: FastifyRequest, step: () => Promise<Reply>) =>
    limitedSwitch(req, () => retryOnLock(() => switchAuditTurn(clinicKey(req), step)));

  function requireKind(req: FastifyRequest, ...kinds: Requester[]): void {
    if (!kinds.includes(req.principal.kind)) throw httpError(403, "not permitted for this role");
  }

  /**
   * THE decision path. Judges one action request with the policy engine,
   * records it with its decision, audits it and, if the decision is to run
   * it, queues its command. POST /actions calls it for a person or the AI
   * operator, and the alert responder calls it for "detection": there is no
   * second way to an action and no second copy of the policy.
   *
   * The caller holds the clinic's decision lock and audit lock (`decide`, or
   * `audited` with decisionLock), so two requests cannot both slip under a
   * blast-radius limit. `also` is added to the audit entry (ids only).
   * `alertId` is stored on the request: the AI operator's requests name the
   * alert they are for, and the database refuses one that does not (0011).
   */
  async function requestAction(
    c: pg.ClientBase,
    clinic: { id: string; ai_kill_switch: boolean },
    who: { kind: Requester; id: string },
    want: { action: string; targetId: string; params: Record<string, string> },
    also: Record<string, string> = {},
    alertId: string | null = null,
  ): Promise<RequestedAction> {
    const ctx = await policyContext(c, clinic);

    let targetId = want.targetId;
    if (isActionType(want.action)) {
      const canonical = await resolveTarget(c, clinic.id, want.action, want.targetId);
      if (canonical === null) return { found: false };
      targetId = canonical;
    }

    const request: ActionRequest = {
      clinicId: clinic.id,
      action: want.action,
      targetId,
      requestedBy: who.kind,
      requesterId: who.id,
    };
    const decision = evaluate(request, ctx);
    // The decision stands as the engine made it and is stored as made. What
    // follows from "run it" depends on whether a command has anywhere to go:
    // for an action with no executor none is queued, and the request is
    // 'not_run', not 'dispatched' (executors.ts).
    const executable = isExecutable(want.action);
    const decided = statusFor(decision);
    const status = decided === "dispatched" && !executable ? "not_run" : decided;
    const confirmBy = decision.outcome === "execute_pending_confirmation" ? decision.confirmBy : null;

    const inserted = await c.query<{ id: string }>(
      `insert into action_requests
         (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, confirm_by, params, status,
          alert_id)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) returning id`,
      [
        clinic.id,
        want.action,
        targetId,
        who.kind,
        who.id,
        decision.outcome,
        decision.reason,
        confirmBy,
        JSON.stringify(want.params),
        status,
        alertId,
      ],
    );
    const id = inserted.rows[0]!.id;
    await audit(c, clinic.id, `${who.kind}:${who.id}`, "action.requested", {
      request_id: id,
      action: want.action,
      target_id: targetId,
      params: want.params,
      outcome: decision.outcome,
      reason: decision.reason,
      ...(decided === "dispatched" && !executable ? { executable: false, command_queued: false } : {}),
      ...also,
    });
    if (status === "dispatched" && isActionType(want.action)) {
      await queueCommand(c, clinic.id, id, want.action, targetId, want.params, ctx.stamp);
    }
    return { found: true, id, targetId, decision, status, executable, confirmBy };
  }

  // Who is calling ------------------------------------------------------------
  // What a token is: its kind, and for a manager's token the clinic and the
  // user it is tied to. There is no other way to learn the clinic id from a
  // token. The clinic's name and the user's display name were typed by a
  // person, so they are marked like every other such text. A provider-side
  // token (technician, AI operator) has no clinic and no user row.
  app.get("/v1/me", async (req, reply) => {
    const p = req.principal;
    const who = { kind: p.kind, principalId: p.id, clinicId: p.clinicId, providerId: p.providerId };
    const clinicId = p.clinicId;
    if (!clinicId) return reply.send({ ...who, clinic: null, user: null });
    const out = await clinicTurn(clinicId.toLowerCase(), async () => {
      const { client, done } = await checkout(pool);
      try {
        // Scoped to the token's own clinic, like every clinic route.
        return await withScope(client, { clinicId }, async (c) => {
          await c.query(`set local lock_timeout = '${lockTimeoutMs}ms'`);
          await c.query(`set local statement_timeout = '${STATEMENT_TIMEOUT_MS}ms'`);
          const clinic = (await c.query<{ id: string; name: string }>("select id, name from clinics where id = $1", [clinicId]))
            .rows[0];
          const user = UUID.test(p.id)
            ? (
                await c.query<{ display_name: string; role: string; status: string }>(
                  "select display_name, role, status from users where id = $1 and clinic_id = $2",
                  [p.id, clinicId],
                )
              ).rows[0]
            : undefined;
          return {
            clinic: clinic ? { id: clinic.id, name: untrustedText(clinic.name) } : null,
            user: user ? { displayName: untrustedText(user.display_name), role: user.role, status: user.status } : null,
          };
        });
      } finally {
        done();
      }
    });
    return reply.send({ ...who, ...out });
  });

  // Request an action ---------------------------------------------------------

  app.post(
    "/v1/clinics/:clinicId/actions",
    {
      schema: {
        params: clinicParams,
        body: {
          type: "object",
          required: ["action", "targetId"],
          additionalProperties: false,
          properties: {
            action: { type: "string", minLength: 1, maxLength: 64, pattern: "^[a-z0-9_.]+$" },
            targetId: { type: "string", minLength: 1, maxLength: 512 },
            params: {
              type: "object",
              maxProperties: 16,
              additionalProperties: { type: "string", maxLength: 256 },
            },
            // The alert the request is for. The AI operator must send it and
            // nobody else may.
            alertId: { type: "string", maxLength: 36 },
          },
        },
      },
    },
    async (req, reply) => {
      const body = req.body as { action: string; targetId: string; params?: Record<string, string>; alertId?: string };
      const p = req.principal;
      const params = body.params ?? {};
      if (!cleanText(body.targetId) || !cleanParams(params)) {
        throw httpError(400, "targetId and params must be plain text without control characters");
      }
      if (p.kind === "ai_operator") {
        // The AI operator has a path of its own to the same decision: an
        // action only for an alert, only the table's, only on that alert's
        // target (operator.ts). There is no other way for its token.
        let out: Reply;
        try {
          out = await decide(req, (c, clinic) => operatorActionRequest({ audit, requestAction }, c, clinic, p, body));
        } catch (err) {
          // The database's own check of the same rule (0011). The transaction
          // is rolled back: nothing was requested.
          if ((err as { code?: string }).code !== "CY025") throw err;
          req.log.warn({ code: "CY025" }, "the database refused an action request of the AI operator");
          return reply.status(403).send({ error: "not permitted for the AI operator", code: "refused_by_database" });
        }
        return reply.status(out.status).send(out.body);
      }
      if (body.alertId !== undefined) throw httpError(400, "alertId is for the AI operator's requests only");
      const out = await decide(req, async (c, clinic) => {
        const r = await requestAction(c, clinic, p, { action: body.action, targetId: body.targetId, params });
        if (!r.found) return { status: 404, body: { error: "target not found in this clinic" } };
        return {
          status: 201,
          body: {
            id: r.id,
            outcome: r.decision.outcome,
            status: r.status,
            executable: r.executable,
            reason: r.decision.reason,
            tier: "tier" in r.decision ? r.decision.tier : null,
            confirmBy: r.confirmBy,
          },
        };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Approve a tier 3 action ------------------------------------------------------

  // The approver must send back exactly what they are approving. The stored
  // request is dispatched only if it matches, so nobody approves parameters
  // they were not shown.
  app.post(
    "/v1/clinics/:clinicId/actions/:actionId/approve",
    {
      schema: {
        body: {
          type: "object",
          required: ["action", "targetId", "params"],
          additionalProperties: false,
          properties: {
            action: { type: "string", maxLength: 64 },
            targetId: { type: "string", maxLength: 512 },
            params: { type: "object", maxProperties: 16, additionalProperties: { type: "string", maxLength: 256 } },
          },
        },
      },
    },
    async (req, reply) => {
      requireKind(req, "manager");
      const p = req.principal;
      const seen = req.body as { action: string; targetId: string; params: Record<string, string> };
      const { actionId } = req.params as { actionId: string };
      if (!UUID.test(actionId)) throw httpError(404, "action not found");
      const out = await decide(req, async (c, clinic) => {
        const ctx = await policyContext(c, clinic);
        const r = await c.query<{
          action: string;
          target_id: string;
          requested_by: Requester;
          requester_id: string;
          status: string;
          params: Record<string, string>;
        }>(
          `select action, target_id, requested_by, requester_id, status, params
           from action_requests where id = $1 and clinic_id = $2 for update`,
          [actionId, clinic.id],
        );
        const row = r.rows[0];
        if (!row) return { status: 404, body: { error: "action not found" } };
        if (row.status !== "pending_approval" || !isActionType(row.action)) {
          return { status: 409, body: { error: "action is not waiting for approval" } };
        }
        const refuse = async (reason: string): Promise<Reply> => {
          await audit(c, clinic.id, actorOf(p), "action.approval_refused", { request_id: actionId, reason });
          return { status: 409, body: { error: reason } };
        };
        if (seen.action !== row.action || seen.targetId !== row.target_id || !sameParams(seen.params, row.params)) {
          return refuse("approval does not match the stored request");
        }
        // The token says "manager"; the users table has the final word, read
        // inside this transaction.
        const u = await c.query<{ role: "manager" | "staff"; status: string }>(
          "select role, status from users where id = $1 and clinic_id = $2 for share",
          [p.id, clinic.id],
        );
        const approver = u.rows[0];
        if (!approver || approver.status !== "active") {
          return refuse("approver is not an active user of this clinic");
        }
        const decision = evaluate(
          {
            clinicId: clinic.id,
            action: row.action,
            targetId: row.target_id,
            requestedBy: row.requested_by,
            requesterId: row.requester_id,
            approval: {
              approverId: p.id,
              approverRole: approver.role,
              clinicId: clinic.id,
              action: seen.action,
              targetId: seen.targetId,
              approvedAt: ctx.now,
            },
          },
          ctx,
        );
        if (decision.outcome !== "execute") return refuse(decision.reason);
        await c.query(
          "insert into action_approvals (action_request_id, clinic_id, approver_id) values ($1, $2, $3)",
          [actionId, clinic.id, p.id],
        );
        // The approval is recorded either way. A command is queued only if
        // the action has an executor (executors.ts). A wipe goes to the
        // device's agent, as before. A report to the regulator, a deletion
        // of the clinic's data or of an account has nothing to go to: the
        // approval records the manager's decision and nothing else,
        // 'approved_not_run', no command, and the audit entry says so.
        const executable = isExecutable(row.action);
        const status = executable ? "dispatched" : "approved_not_run";
        await c.query("update action_requests set status = $2 where id = $1", [actionId, status]);
        if (executable) {
          await queueCommand(c, clinic.id, actionId, row.action, row.target_id, row.params, ctx.stamp);
        }
        await audit(c, clinic.id, actorOf(p), "action.approved", {
          request_id: actionId,
          action: row.action,
          target_id: row.target_id,
          params: row.params,
          executable,
          command_queued: executable,
        });
        return { status: 200, body: { id: actionId, status, executable } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Decline a request that waits for approval -------------------------------------
  // The manager's "no". Like an approval it is a decision: the same locks in
  // the same order (ADR 0008), the same echo of what the manager was shown,
  // and the users table has the final word on who is deciding. Unlike an
  // approval the policy engine is not asked: declining runs nothing. A
  // manager may decline their own request, which withdraws it.
  app.post(
    "/v1/clinics/:clinicId/actions/:actionId/decline",
    {
      schema: {
        body: {
          type: "object",
          required: ["action", "targetId", "params"],
          additionalProperties: false,
          properties: {
            action: { type: "string", maxLength: 64 },
            targetId: { type: "string", maxLength: 512 },
            params: { type: "object", maxProperties: 16, additionalProperties: { type: "string", maxLength: 256 } },
          },
        },
      },
    },
    async (req, reply) => {
      requireKind(req, "manager");
      const p = req.principal;
      const seen = req.body as { action: string; targetId: string; params: Record<string, string> };
      const { actionId } = req.params as { actionId: string };
      if (!UUID.test(actionId)) throw httpError(404, "action not found");
      const out = await decide(req, async (c, clinic) => {
        const r = await c.query<{ action: string; target_id: string; status: string; params: Record<string, string> }>(
          `select action, target_id, status, params
           from action_requests where id = $1 and clinic_id = $2 for update`,
          [actionId, clinic.id],
        );
        const row = r.rows[0];
        if (!row) return { status: 404, body: { error: "action not found" } };
        if (row.status !== "pending_approval") {
          return { status: 409, body: { error: "action is not waiting for approval" } };
        }
        // The same audit event as a failed approval: an attempt to decide
        // that did not match what is stored, or by someone who may not.
        const refuse = async (reason: string): Promise<Reply> => {
          await audit(c, clinic.id, actorOf(p), "action.approval_refused", { request_id: actionId, reason, decision: "decline" });
          return { status: 409, body: { error: reason } };
        };
        if (seen.action !== row.action || seen.targetId !== row.target_id || !sameParams(seen.params, row.params)) {
          return refuse("approval does not match the stored request");
        }
        const u = await c.query<{ role: "manager" | "staff"; status: string }>(
          "select role, status from users where id = $1 and clinic_id = $2 for share",
          [p.id, clinic.id],
        );
        const decider = u.rows[0];
        if (!decider || decider.status !== "active") {
          return refuse("approver is not an active user of this clinic");
        }
        if (decider.role !== "manager") return refuse("approver is not a manager of this clinic");
        await c.query("insert into action_declines (action_request_id, clinic_id, declined_by) values ($1, $2, $3)", [
          actionId,
          clinic.id,
          p.id,
        ]);
        await c.query("update action_requests set status = 'declined' where id = $1", [actionId]);
        await audit(c, clinic.id, actorOf(p), "action.declined", {
          request_id: actionId,
          action: row.action,
          target_id: row.target_id,
          params: row.params,
        });
        return { status: 200, body: { id: actionId, status: "declined" } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Newest first (by when asked; `status=decided` by when decided), a page at a time: `limit` (1 to 100, 100 when absent) and
  // `after`, the id of the last request of the page before. `status` is one
  // status or "decided". The answer says how many requests match in all
  // (`total`), whether any follow this page (`hasMore`) and what to send as
  // `after` to get them (`nextAfter`), so that no waiting request is out of
  // reach however many there are.
  app.get(
    "/v1/clinics/:clinicId/actions",
    {
      schema: {
        querystring: {
          type: "object",
          additionalProperties: false,
          properties: {
            status: { type: "string", enum: ACTION_STATUS_FILTERS },
            limit: { type: "string", pattern: "^[0-9]{1,3}$" },
            after: { type: "string", maxLength: 36 },
          },
        },
      },
    },
    async (req, reply) => {
      const { status, limit: rawLimit, after } = req.query as { status?: string; limit?: string; after?: string };
      if (after !== undefined && !UUID.test(after)) throw httpError(400, "after must be an action request id");
      const limit = Math.min(Math.max(Number(rawLimit ?? LIST_MAX), 1), LIST_MAX);
      // A name is what a person typed (a staff member's display name, the
      // clinic's name) or what a device called itself. The people who decide
      // and the technician get it. The AI operator does not: it learns a
      // name only inside the alert it works on (ADR 0011).
      const named = req.principal.kind === "manager" || req.principal.kind === "technician";
      const out = await inClinic(req, async (c, clinic) => {
        const filter = `ar.clinic_id = $1 and case when $2::text is null then true
                          when $2 = 'decided' then ar.outcome = 'require_approval' and ar.status <> 'pending_approval'
                          else ar.status = $2 end`;
        // Decided requests are listed by when they were decided, so that the
        // one a manager has just decided is first whenever it was asked. A
        // request closed with no decision of a person's (withdrawn by the
        // kill switch) is placed by when it was asked. Every other list is by
        // when the request was asked.
        const sortKey = (t: string): string =>
          status === "decided"
            ? `coalesce((select a.approved_at from action_approvals a where a.action_request_id = ${t}.id and a.clinic_id = ${t}.clinic_id),
                        (select n.created_at from action_declines n where n.action_request_id = ${t}.id and n.clinic_id = ${t}.clinic_id),
                        ${t}.created_at)`
            : `${t}.created_at`;
        if (after !== undefined) {
          const known = await c.query("select 1 from action_requests where id = $1 and clinic_id = $2", [after, clinic.id]);
          if (known.rowCount === 0) return { status: 400, body: { error: "after is not an action request of this clinic" } };
        }
        const total = (
          await c.query<{ n: number }>(`select count(*)::int as n from action_requests ar where ${filter}`, [
            clinic.id,
            status ?? null,
          ])
        ).rows[0]!.n;
        // The command columns are null for a request that queued no command,
        // and the result columns until the device has reported one. The page
        // starts after the cursor's own row, compared inside the database:
        // its time has more digits than a client could send back.
        const r = await c.query<{
          id: string;
          action: string;
          resultDetail: string | null;
          device_name: string | null;
          user_name: string | null;
          clinic_name: string;
        }>(
          `select ar.id, ar.action, ar.target_id, ar.params, ar.requested_by, ar.requester_id, ar.outcome,
                  ar.status, ar.reason, ar.confirm_by, ar.created_at,
                  cmd.status as "commandStatus", cmd.result_status as "resultStatus",
                  cmd.result_detail as "resultDetail", cmd.result_at as "resultAt",
                  case when ap.action_request_id is not null then 'approved'
                       when dc.action_request_id is not null then 'declined' end as decision,
                  coalesce(ap.approved_at, dc.created_at) as "decidedAt",
                  d.hostname as device_name, u.display_name as user_name, k.name as clinic_name
           from action_requests ar
           join clinics k on k.id = ar.clinic_id
           left join devices d on d.clinic_id = ar.clinic_id and d.id::text = ar.target_id
           left join users u on u.clinic_id = ar.clinic_id and u.id::text = ar.target_id
           left join action_approvals ap on ap.action_request_id = ar.id and ap.clinic_id = ar.clinic_id
           left join action_declines dc on dc.action_request_id = ar.id and dc.clinic_id = ar.clinic_id
           left join lateral (
             select c.status, c.result_status, c.result_detail, c.result_at from commands c
             where c.action_request_id = ar.id and c.clinic_id = ar.clinic_id
             order by c.created_at, c.id limit 1) cmd on true
           where ${filter}
             and ($3::uuid is null or (${sortKey("ar")}, ar.id) <
                    (select ${sortKey("x")}, x.id from action_requests x where x.id = $3 and x.clinic_id = $1))
           order by ${sortKey("ar")} desc, ar.id desc limit $4`,
          [clinic.id, status ?? null, after ?? null, limit + 1],
        );
        const hasMore = r.rows.length > limit;
        const page = r.rows.slice(0, limit);
        // resultDetail is text the device wrote about its command: marked, so
        // that a reader (the AI operator among them) takes it as data.
        // `target` names what the request is about: the kind the catalogue
        // gives the action, and the hostname, the user's display name or the
        // clinic's name. A name is text a device or a person wrote: marked.
        // `executable` says whether a command for the action has anywhere
        // to go; where it is false an approval records the decision only.
        // `executor` says where ("agent", "connector" or null), and
        // `supported` whether that executor carries the action out in this
        // version or will answer "refused" (a wipe, a patch).
        return {
          status: 200,
          body: {
            actions: page.map(({ device_name, user_name, clinic_name, ...row }) => {
              const kind = isActionType(row.action) ? ACTION_CATALOG[row.action].target : null;
              const name = kind === "device" ? device_name : kind === "account" ? user_name : kind === "clinic" ? clinic_name : null;
              return {
                ...row,
                executable: isExecutable(row.action),
                executor: executorOf(row.action),
                supported: isSupported(row.action),
                resultDetail: untrustedText(row.resultDetail),
                target: { kind, name: named ? untrustedText(name) : null },
              };
            }),
            total,
            hasMore,
            nextAfter: hasMore ? page[page.length - 1]!.id : null,
          },
        };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  app.get("/v1/clinics/:clinicId/devices", async (req, reply) => {
    const out = await inClinic(req, async (c, clinic) => {
      const r = await c.query(
        `select d.id, d.hostname, d.platform, d.isolated, d.enrolled_at, d.last_seen_at,
                coalesce((
                  select jsonb_object_agg(f.key, f.value) from (
                    select distinct on (key) key, value from device_facts
                    where device_id = d.id order by key, observed_at desc, id desc
                  ) f), '{}'::jsonb) as facts
         from devices d where d.clinic_id = $1 order by d.hostname`,
        [clinic.id],
      );
      // The hostname and every fact value were written by the device (or
      // came from another system about it): they are marked, like ticket
      // text, alert detail and a command's result text, so that no reader,
      // the AI operator least of all, takes them for instructions. Fact
      // names are left bare: the gateway keeps an agent's fact only under a
      // name from its closed list (knownFacts in services/gateway/server.go),
      // so a name is not the device's text. The platform is from a closed
      // list too.
      const devices = r.rows.map((d: { hostname: string; facts: Record<string, unknown> }) => ({
        ...d,
        hostname: untrustedText(d.hostname),
        facts: Object.fromEntries(
          Object.entries(d.facts).map(([k, v]) => [k, untrustedText(typeof v === "string" ? v : JSON.stringify(v))]),
        ),
      }));
      return { status: 200, body: { devices } };
    });
    return reply.status(out.status).send(out.body);
  });

  // Administration -----------------------------------------------------------
  // None of these are open to the AI operator: it cannot enrol devices, widen
  // its own autonomy or touch its own kill switch.

  app.post("/v1/clinics/:clinicId/enrolment-tokens", async (req, reply) => {
    requireKind(req, "technician", "manager");
    const p = req.principal;
    const out = await administer(req, async (c, clinic) => {
      const token = newToken("enr_");
      const expiresAt = new Date(Date.now() + ENROLMENT_TOKEN_TTL_MS);
      await c.query(
        "insert into enrolment_tokens (token_hash, clinic_id, expires_at, created_by) values ($1, $2, $3, $4)",
        [hashToken(token), clinic.id, expiresAt, actorOf(p)],
      );
      await audit(c, clinic.id, actorOf(p), "enrolment_token.created", { expires_at: expiresAt });
      return { status: 201, body: { token, expiresAt } };
    });
    return reply.status(out.status).send(out.body);
  });

  // The switch as it is: the clinic's own, and the platform's, which only
  // Cyreva changes and which stops automatic actions everywhere. A plain
  // read with no lock. Not for the AI operator, like the switch itself.
  app.get("/v1/clinics/:clinicId/ai-kill-switch", async (req, reply) => {
    requireKind(req, "technician", "manager");
    const out = await inClinic(req, async (c, clinic) => {
      const platformOn = (await c.query<{ ai_kill_switch: boolean }>("select ai_kill_switch from platform_settings")).rows[0]!
        .ai_kill_switch;
      return { status: 200, body: { on: clinic.ai_kill_switch, platformOn } };
    });
    return reply.status(out.status).send(out.body);
  });

  app.put(
    "/v1/clinics/:clinicId/ai-kill-switch",
    {
      schema: {
        body: {
          type: "object",
          required: ["on"],
          additionalProperties: false,
          properties: { on: { type: "boolean" } },
        },
      },
    },
    async (req, reply) => {
      requireKind(req, "technician", "manager");
      const { on } = req.body as { on: boolean };
      const p = req.principal;
      const detail = (cancelled: { id: string; was: string }[]) => ({
        on,
        // "was: sent" means the device may already hold the command.
        cancelled_commands: cancelled,
      });
      if (!on) {
        // Turning off can fail and be retried safely, so it is one transaction.
        // It sweeps again in case the sweep that followed "on" never finished.
        const out = await auditedSwitchStep(req, () =>
          locked(
            req,
            async (c, clinic) => {
              // Under the audit lock, like every audited transaction. The row
              // lock is the one the update below takes anyway; it does not
              // wait for the key-share locks of other clinics' inserts.
              const was = (
                await c.query<{ ai_kill_switch: boolean }>(
                  "select ai_kill_switch from clinics where id = $1 for no key update",
                  [clinic.id],
                )
              ).rows[0]!.ai_kill_switch;
              await c.query("update clinics set ai_kill_switch = false where id = $1", [clinic.id]);
              const cancelled = was ? await cancelAiCommands(c, clinic.id) : [];
              await audit(c, clinic.id, actorOf(p), "clinic.ai_kill_switch", detail(cancelled));
              return { status: 200, body: { on, cancelledCommands: cancelled.length } };
            },
            { from: controlPool },
          ),
        );
        return reply.status(out.status).send(out.body);
      }
      // Step 1: the switch itself, committed alone. It takes only the clinic
      // row, so it waits for at most the one decision in progress and cannot
      // be rolled back by anything the cancel step runs into. It writes no
      // audit entry and takes no audit lock: a transaction that takes one
      // lock and then commits cannot be part of a deadlock, and it must not
      // queue behind the clinic's audited work.
      await retryOnLock(() =>
        switchTurn(clinicKey(req), () =>
          inClinic(
            req,
            async (c, clinic) => {
              await c.query("update clinics set ai_kill_switch = true where id = $1", [clinic.id]);
              return { status: 200, body: null };
            },
            controlPool,
          ),
        ),
      );
      // Step 2: withdraw AI commands not yet confirmed delivered, and audit.
      // Every AI decision that saw the switch off has committed by now.
      //
      // If this step cannot be done now (the clinic's audit lock is held too
      // long, or too many kill switch calls for the clinic are in flight),
      // the answer must not read as "nothing happened": the switch is on.
      // The answer says so, and that the cancel step and the audit entry are
      // still to come; sending the request again does them. Until then no
      // check-in hands over an AI command: gateway_checkin reads the switch
      // itself.
      const cancelStep = () =>
        auditedSwitchStep(req, () =>
          locked(
            req,
            async (c, clinic) => {
              // Under the audit lock, so no "off" and no decision is open. If
              // an "off" got in first it has already swept, and newer AI
              // commands are legitimate.
              const still = (
                await c.query<{ ai_kill_switch: boolean }>(
                  "select ai_kill_switch from clinics where id = $1 for share",
                  [clinic.id],
                )
              ).rows[0]!.ai_kill_switch;
              const cancelled = still ? await cancelAiCommands(c, clinic.id) : [];
              await audit(c, clinic.id, actorOf(p), "clinic.ai_kill_switch", {
                ...detail(cancelled),
                ...(still ? {} : { superseded: true }),
              });
              return { status: 200, body: { on, cancelledCommands: cancelled.length } };
            },
            { from: controlPool },
          ),
        );
      let out: Reply;
      try {
        out = await cancelStep();
      } catch (err) {
        const e = err as Error & { statusCode?: number; code?: string };
        const status = e.statusCode ?? (isBusyError(e) ? 503 : 500);
        if (status !== 503 && status !== 429) throw err;
        req.log.warn({ code: e.code, status }, "kill switch is on; its cancel step is pending");
        return reply
          .header("retry-after", String(BUSY_RETRY_AFTER_SECONDS))
          .status(status)
          .send({
            error: status === 503 ? "busy, try again" : "too many requests in progress for this clinic",
            on: true,
            cancelPending: true,
          });
      }
      return reply.status(out.status).send(out.body);
    },
  );

  app.put(
    "/v1/clinics/:clinicId/autonomy/:action",
    {
      schema: {
        body: {
          type: "object",
          required: ["granted"],
          additionalProperties: false,
          properties: { granted: { type: "boolean" } },
        },
      },
    },
    async (req, reply) => {
      requireKind(req, "technician");
      const { action } = req.params as { action: string };
      const { granted } = req.body as { granted: boolean };
      if (!isActionType(action)) throw httpError(400, "unknown action");
      if (ACTION_CATALOG[action].tier === 3) {
        throw httpError(400, "tier 3 actions always need manager approval");
      }
      const p = req.principal;
      const out = await administer(req, async (c, clinic) => {
        // The audit lock, which a decision holds from its start, keeps every
        // decision out while this change is open. The row lock is kept as a
        // second bar: it conflicts with the FOR SHARE a decision holds.
        await c.query("select 1 from clinics where id = $1 for no key update", [clinic.id]);
        if (granted) {
          await c.query(
            `insert into clinic_autonomy (clinic_id, action, granted_by) values ($1, $2, $3)
             on conflict do nothing`,
            [clinic.id, action, actorOf(p)],
          );
        } else {
          await c.query("delete from clinic_autonomy where clinic_id = $1 and action = $2", [
            clinic.id,
            action,
          ]);
        }
        await audit(c, clinic.id, actorOf(p), "autonomy.changed", { action, granted });
        return { status: 200, body: { action, granted } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // The AI operator: its switch, its work list, its tasks and what it tells
  // the manager. Its writes are counted on their own.
  registerOperatorRoutes(app, {
    pool,
    checkout,
    inClinic,
    audited,
    limited: limiter(),
    administer,
    requireKind,
    audit,
    httpError,
  });
  registerM365Routes(app, { pool, m365: opts.m365, inClinic, requireKind, checkout, audit });
  registerTicketRoutes(app, {
    inClinic,
    audited,
    limited: limitedTickets,
    requireKind,
    audit,
    httpError,
    operator: {
      gate: operatorTicketGate,
      textOk: operatorTextOk,
      replyMaxChars: OPERATOR_TEXT_LIMITS.reply,
      noteMaxChars: OPERATOR_TEXT_LIMITS.note,
    },
  });

  // Alert writes (dismiss, close) are counted on their own as well.
  const alertContext = {
    inClinic,
    audited,
    limited: limiter(),
    administer,
    requireKind,
    audit,
    httpError,
    requestAction,
  };
  registerAlertRoutes(app, alertContext);
  const responder = createAlertResponder(alertContext, {
    log: app.log,
    listPool: opts.responder?.pool ?? pool,
    checkout,
    options: opts.responder ?? {},
  });
  app.decorate("alertResponder", responder);
  app.addHook("onClose", async () => responder.stop());

  return app;
}
