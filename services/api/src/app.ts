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
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ENROLMENT_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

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

export interface AppOptions {
  /** Separate pool for token lookups, so busy clinics cannot starve sign-in. */
  authPool?: pg.Pool;
  logger?: boolean | object;
}

function httpError(statusCode: number, message: string): Error {
  return Object.assign(new Error(message), { statusCode });
}

interface ClinicRow {
  id: string;
  ai_kill_switch: boolean;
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
 * Takes the per-clinic decision lock, then reads everything the engine needs.
 * The kill switch is read after the lock, so a decision that waited in the
 * queue sees a switch that was turned on while it waited.
 */
async function policyContext(c: pg.ClientBase, clinic: ClinicRow): Promise<PolicyContext> {
  await c.query("select pg_advisory_xact_lock(hashtextextended($1, 1))", [clinic.id]);
  const now = (await c.query<{ now: Date }>("select clock_timestamp() as now")).rows[0]!.now;
  const clinicKill = (
    await c.query<{ ai_kill_switch: boolean }>("select ai_kill_switch from clinics where id = $1", [clinic.id])
  ).rows[0]!.ai_kill_switch;
  const global = (await c.query<{ ai_kill_switch: boolean }>("select ai_kill_switch from platform_settings"))
    .rows[0]!.ai_kill_switch;
  const autonomy = await c.query<{ action: string }>(
    "select action from clinic_autonomy where clinic_id = $1",
    [clinic.id],
  );
  const recent = await c.query<{ action: string; target_id: string; created_at: Date }>(
    `select action, target_id, created_at from action_requests
     where clinic_id = $1 and requested_by = 'ai_operator' and status = 'dispatched'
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

async function queueCommand(
  c: pg.ClientBase,
  clinicId: string,
  requestId: string,
  action: ActionType,
  targetId: string,
  params: unknown,
): Promise<void> {
  await c.query(
    `insert into commands (clinic_id, action_request_id, target_kind, target_id, action, params)
     values ($1, $2, $3, $4, $5, $6)`,
    [clinicId, requestId, ACTION_CATALOG[action].target, targetId, action, JSON.stringify(params)],
  );
}

const clinicParams = {
  type: "object",
  required: ["clinicId"],
  properties: { clinicId: { type: "string" } },
} as const;

export function buildApp(pool: pg.Pool, opts: AppOptions = {}): FastifyInstance {
  const authPool = opts.authPool ?? pool;
  const app = Fastify({
    bodyLimit: 64 * 1024,
    logger: opts.logger ?? false,
    // Reject unexpected fields instead of dropping them, and never coerce
    // types: {"on": null} must not be read as "off".
    ajv: { customOptions: { removeAdditional: false, coerceTypes: false } },
  });

  app.setErrorHandler((err: Error & { statusCode?: number; code?: string }, req, reply) => {
    let status = err.statusCode && err.statusCode >= 400 ? err.statusCode : 500;
    // Database busy: pool exhausted, lock wait or statement timed out.
    if (err.code === "55P03" || err.code === "57014" || /timeout exceeded when trying to connect/.test(err.message)) {
      status = 503;
    }
    if (status >= 500) req.log.error({ err }, "request failed");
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

  app.decorateRequest("principal", null as unknown as Principal);

  app.addHook("onRequest", async (req) => {
    if ((req.routeOptions.config as { public?: boolean }).public) return;
    const header = req.headers.authorization ?? "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!token) throw httpError(401, "not authenticated");
    const r = await authPool.query<{
      principal_kind: Requester;
      principal_id: string;
      provider_id: string | null;
      clinic_id: string | null;
    }>("select * from auth_lookup_token($1)", [hashToken(token)]);
    const row = r.rows[0];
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
   */
  async function inClinic(
    req: FastifyRequest,
    fn: (c: pg.PoolClient, clinic: ClinicRow) => Promise<Reply>,
  ): Promise<Reply> {
    const p = req.principal;
    const { clinicId } = req.params as { clinicId: string };
    if (!UUID.test(clinicId)) throw httpError(404, "clinic not found");
    if (p.clinicId && p.clinicId !== clinicId) throw httpError(404, "clinic not found");
    const scope: Scope = p.clinicId ? { clinicId: p.clinicId } : { providerId: p.providerId! };
    const client = await pool.connect();
    try {
      return await withScope(client, scope, async (c) => {
        // Bound how long one request can hold or wait for the clinic lock.
        await c.query("set local lock_timeout = '5s'");
        await c.query("set local statement_timeout = '15s'");
        const r = await c.query<ClinicRow>("select id, ai_kill_switch from clinics where id = $1", [
          clinicId,
        ]);
        const clinic = r.rows[0];
        if (!clinic) throw httpError(404, "clinic not found");
        return fn(c, clinic);
      });
    } finally {
      client.release();
    }
  }

  function requireKind(req: FastifyRequest, ...kinds: Requester[]): void {
    if (!kinds.includes(req.principal.kind)) throw httpError(403, "not permitted for this role");
  }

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
          },
        },
      },
    },
    async (req, reply) => {
      const body = req.body as { action: string; targetId: string; params?: Record<string, string> };
      const p = req.principal;
      const params = body.params ?? {};
      if (!cleanText(body.targetId) || !cleanParams(params)) {
        throw httpError(400, "targetId and params must be plain text without control characters");
      }
      const out = await inClinic(req, async (c, clinic) => {
        // policyContext takes the per-clinic lock, so two concurrent requests
        // cannot both slip under a blast-radius limit.
        const ctx = await policyContext(c, clinic);

        let targetId = body.targetId;
        if (isActionType(body.action)) {
          const canonical = await resolveTarget(c, clinic.id, body.action, body.targetId);
          if (canonical === null) return { status: 404, body: { error: "target not found in this clinic" } };
          targetId = canonical;
        }

        const request: ActionRequest = {
          clinicId: clinic.id,
          action: body.action,
          targetId,
          requestedBy: p.kind,
          requesterId: p.id,
        };
        const decision = evaluate(request, ctx);
        const status = statusFor(decision);
        const confirmBy = decision.outcome === "execute_pending_confirmation" ? decision.confirmBy : null;

        const inserted = await c.query<{ id: string }>(
          `insert into action_requests
             (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, confirm_by, params, status)
           values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) returning id`,
          [
            clinic.id,
            body.action,
            targetId,
            p.kind,
            p.id,
            decision.outcome,
            decision.reason,
            confirmBy,
            JSON.stringify(params),
            status,
          ],
        );
        const id = inserted.rows[0]!.id;
        await audit(c, clinic.id, actorOf(p), "action.requested", {
          request_id: id,
          action: body.action,
          target_id: targetId,
          params,
          outcome: decision.outcome,
          reason: decision.reason,
        });
        if (status === "dispatched" && isActionType(body.action)) {
          await queueCommand(c, clinic.id, id, body.action, targetId, params);
        }
        return {
          status: 201,
          body: {
            id,
            outcome: decision.outcome,
            status,
            reason: decision.reason,
            tier: "tier" in decision ? decision.tier : null,
            confirmBy,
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
      const out = await inClinic(req, async (c, clinic) => {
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
        await c.query("update action_requests set status = 'dispatched' where id = $1", [actionId]);
        await queueCommand(c, clinic.id, actionId, row.action, row.target_id, row.params);
        await audit(c, clinic.id, actorOf(p), "action.approved", {
          request_id: actionId,
          action: row.action,
          target_id: row.target_id,
          params: row.params,
        });
        return { status: 200, body: { id: actionId, status: "dispatched" } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  app.get("/v1/clinics/:clinicId/actions", async (req, reply) => {
    const out = await inClinic(req, async (c, clinic) => {
      const r = await c.query(
        `select id, action, target_id, params, requested_by, requester_id, outcome, status, reason,
                confirm_by, created_at
         from action_requests where clinic_id = $1 order by created_at desc limit 100`,
        [clinic.id],
      );
      return { status: 200, body: { actions: r.rows } };
    });
    return reply.status(out.status).send(out.body);
  });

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
      return { status: 200, body: { devices: r.rows } };
    });
    return reply.status(out.status).send(out.body);
  });

  // Administration -----------------------------------------------------------
  // None of these are open to the AI operator: it cannot enrol devices, widen
  // its own autonomy or touch its own kill switch.

  app.post("/v1/clinics/:clinicId/enrolment-tokens", async (req, reply) => {
    requireKind(req, "technician", "manager");
    const p = req.principal;
    const out = await inClinic(req, async (c, clinic) => {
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
      const out = await inClinic(req, async (c, clinic) => {
        await c.query("update clinics set ai_kill_switch = $1 where id = $2", [on, clinic.id]);
        // Turning the switch on also withdraws AI commands not yet confirmed
        // delivered. This deliberately does not wait for the decision lock:
        // the switch must never queue behind the requests it exists to stop.
        // Anything that slips in afterwards is held back by the gateway.
        let cancelled: { id: string; was: string }[] = [];
        if (on) {
          const r = await c.query<{ id: string; was: string; action_request_id: string }>(
            `with pending as (
               select c.id, c.status as was, c.action_request_id from commands c
               join action_requests ar on ar.id = c.action_request_id
               where c.clinic_id = $1 and c.status in ('queued', 'sent')
                 and ar.requested_by = 'ai_operator'
               for update of c)
             update commands c set status = 'cancelled' from pending
             where c.id = pending.id
             returning c.id, pending.was, c.action_request_id`,
            [clinic.id],
          );
          cancelled = r.rows.map((x) => ({ id: x.id, was: x.was }));
          await c.query("update action_requests set status = 'cancelled' where id = any($1::uuid[])", [
            r.rows.map((x) => x.action_request_id),
          ]);
        }
        // "was: sent" means the device may already hold the command.
        await audit(c, clinic.id, actorOf(p), "clinic.ai_kill_switch", { on, cancelled_commands: cancelled });
        return { status: 200, body: { on, cancelledCommands: cancelled.length } };
      });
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
      const out = await inClinic(req, async (c, clinic) => {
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

  return app;
}
