/**
 * The AI operator's side of the API (ADR 0011).
 *
 * The operator is a separate process with an API token of kind ai_operator
 * and no other access. This file is everything that token can do beyond
 * reading: claim a piece of work, be handed its context, record what it was
 * refused, write one update for the clinic manager, finish. Together with
 * the ticket routes (a reply, an internal note, two status changes) and one
 * path to POST /actions (`operatorActionRequest`, below) that is the whole
 * of it.
 *
 * What the model wrote is handled here as text and nothing else. It is
 * checked for length and characters, stored in manager_updates.body, and
 * returned marked as model-written. No branch depends on it, it is never a
 * parameter of an action, and it never reaches a log line or the audit log:
 * audit entries here hold ids, fixed words and counts.
 *
 * Every write requires the clinic's switch to be on (`inClinic` answers 404
 * otherwise), no kill switch (409 "stopped"), and a running task of the
 * operator for the thing written to.
 */
import { withScope } from "@cyreva/db";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type pg from "pg";
import { ALERT_COLUMNS, alertJson, untrustedText, type AlertRow } from "./alerts.ts";
import type { Caller, Principal, RequestedAction } from "./app.ts";
import { TICKET_COLUMNS, messageJson, ticketBodyOk, ticketJson, type MessageRow, type TicketRow } from "./tickets.ts";

interface Reply {
  status: number;
  body: unknown;
}
type Clinic = { id: string; ai_kill_switch: boolean; operator_enabled: boolean };
type ClinicFn = (c: pg.PoolClient, clinic: Clinic) => Promise<Reply>;

export interface OperatorContext {
  pool: pg.Pool;
  checkout: (from: pg.Pool) => Promise<{ client: pg.PoolClient; done: () => void }>;
  inClinic: (req: Caller, fn: ClinicFn, from?: pg.Pool) => Promise<Reply>;
  audited: (req: Caller, fn: ClinicFn, opts?: { decisionLock?: boolean; from?: pg.Pool }) => Promise<Reply>;
  /** Per-clinic cap on the operator's writes in flight. */
  limited: <T>(req: FastifyRequest, fn: () => Promise<T>) => Promise<T>;
  administer: (req: FastifyRequest, fn: ClinicFn) => Promise<Reply>;
  requireKind: (req: FastifyRequest, ...kinds: Principal["kind"][]) => void;
  audit: (c: pg.ClientBase, clinicId: string, actor: string, event: string, detail: Record<string, unknown>) => Promise<void>;
  httpError: (statusCode: number, message: string) => Error;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** How long a claimed task is the claimer's without a sign of life. Every write of the task extends it. */
const LEASE_MS = 5 * 60 * 1000;
/** A task is claimed at most this often (after a stop or a lost lease) before it is left to a person. */
export const OPERATOR_MAX_ATTEMPTS = 3;
const ROW_LOCK_TIMEOUT_MS = 1000;
/** A refusal is written to the audit log this often per token, clinic and clock hour; after that it is only counted. */
export const REFUSAL_AUDIT_ROWS_PER_HOUR = 20;
const PRINCIPAL_ID = /^[A-Za-z0-9_.@-]{1,100}$/;
const STOPPED: Reply = { status: 409, body: { error: "stopped" } };
const TASK_NOT_FOUND: Reply = { status: 404, body: { error: "task not found" } };

/** Bounds on what the model may write. The database holds the same (operator_text_ok, migration 0011). */
export const OPERATOR_TEXT_LIMITS = {
  whatHappened: 600,
  managerShouldDo: 600,
  reply: 2000,
  note: 1000,
} as const;
/**
 * What reads as an address, looked for in the text after Unicode NFKC
 * folding, in lower case, and with the ideographic full stops (U+3002,
 * U+FF0E, U+FF61) read as a dot (so fullwidth and other compatibility forms
 * are caught): any "://", "mailto:" and "tel:", a UNC path, an e-mail
 * address, a host name (a letter or digit, a dot, two letters; a file name
 * such as "notes.docx" is refused with it), and a dot written "[.]". ASCII
 * classes only: the operator (tools.ts) and the database (operator_text_ok)
 * hold the same pattern.
 */
const ADDRESS = /:\/\/|(^|[^a-z])(mailto|tel):|\\\\[a-z0-9]|[a-z0-9]@[a-z0-9]|[a-z0-9]\.[a-z]{2}|\[\.\]/;
const APPROVAL = /approv/;
const folded = (text: string) => text.normalize("NFKC").toLowerCase().replace(/[\u3002\uff0e\uff61]/g, ".");
/**
 * Not text for a person: control characters other than line feed and tab,
 * and the characters that hide or reorder text (soft hyphen, zero-width
 * space and joiners, direction marks and overrides, word joiner, byte order
 * mark). The same set as the operator's (tools.ts NOT_TEXT) and the
 * database's (operator_text_ok): "a<U+200B>pprove" and "evil.<U+200B>example"
 * are refused at all three.
 */
const NOT_TEXT = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb]/;

/**
 * Text the model wrote, as far as it may go: the characters a ticket body
 * may hold less the text-hiding ones (NOT_TEXT), at most `max` characters,
 * and nothing that reads as an address.
 * A reply or a notice that sends staff or a manager to an address is the
 * cheapest harm a manipulated model could do. A phone number or an
 * instruction in plain words is not caught by this (ADR 0011, known limits).
 */
export function operatorTextOk(text: unknown, max: number): text is string {
  return typeof text === "string" && text.length > 0 && ticketBodyOk(text) && [...text].length <= max && !NOT_TEXT.test(text) && !ADDRESS.test(folded(text));
}

/** An incident notice does not ask for an approval in the model's words: what waits for one is in the platform's facts. */
export function operatorNoApprovalWords(text: string): boolean {
  return !APPROVAL.test(folded(text));
}

export const ASSESSMENTS = ["likely_malicious", "likely_benign", "unclear"] as const;
/** The tools of the operator, by name, for the record of a refused call. Anything else is "unknown". */
const TOOLS = [
  "request_allowed_action",
  "write_incident_notice",
  "reply_to_staff",
  "add_internal_note",
  "escalate_to_person",
  "unknown",
] as const;
const REFUSAL_CODES = [
  "unknown_tool",
  "wrong_task",
  "invalid_arguments",
  "repeat",
  "not_available",
  "after_final",
  "text_not_allowed",
  "rejected_by_api",
] as const;
const OUTCOMES = [
  "completed",
  "replied",
  "escalated",
  "fallback_model_error",
  "fallback_timeout",
  "fallback_budget",
  "fallback_refusals",
  "fallback_no_result",
  "stopped",
  "api_error",
  "superseded",
  "with_person",
] as const;
type Outcome = (typeof OUTCOMES)[number];
const FALLBACKS = ["fallback_model_error", "fallback_timeout", "fallback_budget", "fallback_refusals", "fallback_no_result"] as const;

/**
 * `stopped` (a kill switch) and `failed` (the API did not answer the
 * operator) are not final: the task is due again, the attempt is counted,
 * and when the attempts run out the claim gives it to a person itself. Nor
 * is `with_person` (a ticket task that wrote nothing because a person had
 * the ticket): it is due again only if that ticket is later open, unassigned
 * and without a public message after the task's trigger.
 */
function stateFor(outcome: Outcome): "done" | "handed_off" | "failed" | "stopped" | "with_person" {
  if (outcome === "completed" || outcome === "replied" || outcome === "superseded") return "done";
  if (outcome === "stopped") return "stopped";
  if (outcome === "api_error") return "failed";
  // A person had the ticket and the operator wrote nothing: not final either.
  // If the ticket is later open with nobody, the task is due again (operator_due).
  if (outcome === "with_person") return "with_person";
  return "handed_off";
}

/**
 * Counts one refusal for this token and clinic in the current clock hour and
 * says whether it is still written to the audit log: the first
 * REFUSAL_AUDIT_ROWS_PER_HOUR are, the rest are only counted
 * (operator_refusals), so a token that asks for refused things in a loop
 * cannot fill the audit log. The caller holds the clinic's audit lock.
 */
export async function countRefusal(c: pg.ClientBase, clinicId: string, tokenId: string): Promise<{ audit: boolean; last: boolean }> {
  // A token whose id cannot be recorded is not counted per hour; its refusals are all audited.
  if (!PRINCIPAL_ID.test(tokenId)) return { audit: true, last: false };
  const n = (
    await c.query<{ refused: number }>(
      `insert into operator_refusals (clinic_id, token_id, hour, refused) values ($1, $2, date_trunc('hour', now()), 1)
       on conflict (clinic_id, token_id, hour)
       do update set refused = least(operator_refusals.refused + 1, 1000000000)
       returning refused`,
      [clinicId, tokenId],
    )
  ).rows[0]!.refused;
  return { audit: n <= REFUSAL_AUDIT_ROWS_PER_HOUR, last: n === REFUSAL_AUDIT_ROWS_PER_HOUR };
}

/**
 * True when a kill switch, the clinic's or the global one, is on. Read
 * without a row lock, so that a write of the operator that is stuck behind
 * another row never makes the kill switch itself wait: a write already under
 * way when the switch is turned on may still complete (a message or a
 * record, never an action: a request for an action is decided by the policy
 * engine, which reads the switch under the clinic row's lock). Nothing that
 * starts after the switch is on gets past this.
 */
export async function operatorStopped(c: pg.ClientBase, clinicId: string): Promise<boolean> {
  const r = await c.query<{ stopped: boolean }>(
    `select c.ai_kill_switch or coalesce((select s.ai_kill_switch from platform_settings s), true) as stopped
     from clinics c where c.id = $1`,
    [clinicId],
  );
  return r.rows[0]?.stopped ?? true;
}

/** The operator's running task for this alert or ticket, if it has one. Extends its lease. */
export async function operatorRunningTask(
  c: pg.ClientBase,
  clinicId: string,
  kind: "alert" | "ticket",
  subjectId: string,
): Promise<string | null> {
  const r = await c.query<{ id: string }>(
    `update operator_tasks set lease_until = clock_timestamp() + $4 * interval '1 millisecond'
     where clinic_id = $1 and kind = $2 and subject_id = $3 and state = 'running'
     returning id`,
    [clinicId, kind, subjectId, LEASE_MS],
  );
  return r.rows[0]?.id ?? null;
}

/** What the operator's token wants to write to a ticket: a message, one of its two status changes, or the assignee. */
export type OperatorTicketWrite = "public" | "internal" | "waiting_on_staff" | "waiting_on_cyreva" | "assign";

/**
 * What the AI operator's token must pass before it writes to a ticket. Null
 * when it may go on. In this order:
 *
 *   - no kill switch (409 "stopped");
 *   - a running task of the operator for that ticket (403 no_task);
 *   - the ticket is not a person's (409 with_person): it is assigned to
 *     nobody or to this token itself, it is not resolved or closed, and no
 *     technician has written a public message after the one the task was
 *     claimed for. The operator does not write over or beside a technician
 *     who took, answered or resolved the ticket while the model was
 *     answering, and cannot unassign them;
 *   - for what staff would read as an answer (a public message, and the
 *     change to waiting_on_staff): not a security ticket, flagged or of
 *     category security (403 security_ticket: those go to a person, with an
 *     internal note at most); and no public message from the clinic newer
 *     than the one the task was claimed for (409 stale_task: the reply
 *     would answer a ticket that has moved on, and the new message is work
 *     of its own).
 *
 * The caller holds the clinic's audit lock, as every writer of a ticket
 * message does, so "the latest message" cannot change under this check. Row
 * order: the task, then the ticket.
 */
export async function operatorTicketGate(
  c: pg.ClientBase,
  clinicId: string,
  ticketId: string,
  actor: string,
  write: OperatorTicketWrite,
): Promise<Reply | null> {
  if (await operatorStopped(c, clinicId)) return STOPPED;
  const taskId = await operatorRunningTask(c, clinicId, "ticket", ticketId);
  if (taskId === null) {
    return { status: 403, body: { error: "the AI operator has no running task for this ticket", code: "no_task" } };
  }
  const t = (
    await c.query<{ id: string; assigned_to: string | null; status: string; security: boolean }>(
      `select id::text as id, assigned_to, status, (security_flag or category = 'security') as security
       from tickets where id = $1 and clinic_id = $2 for update`,
      [ticketId, clinicId],
    )
  ).rows[0];
  if (!t) return null; // the route answers 404
  // What the task was claimed for, the clinic's latest public message, and
  // whether a technician has answered since the task's trigger.
  const r = (
    await c.query<{ trigger_id: string; latest: string | null; answered: boolean }>(
      `select t.trigger_id,
              (select m.id::text from ticket_messages m
                where m.clinic_id = t.clinic_id and m.ticket_id = t.subject_id
                  and m.visibility = 'public' and m.author_kind in ('staff', 'manager')
                order by m.created_at desc, m.id desc limit 1) as latest,
              exists (select from ticket_messages m
                       where m.clinic_id = t.clinic_id and m.ticket_id = t.subject_id
                         and m.visibility = 'public' and m.author_kind = 'technician'
                         and m.created_at > coalesce(
                               (select x.created_at from ticket_messages x
                                 where x.clinic_id = t.clinic_id and x.ticket_id = t.subject_id and x.id::text = t.trigger_id),
                               (select k.created_at from tickets k where k.id = t.subject_id))) as answered
       from operator_tasks t where t.id = $1`,
      [taskId],
    )
  ).rows[0]!;
  if ((t.assigned_to !== null && t.assigned_to !== actor) || t.status === "resolved" || t.status === "closed" || r.answered) {
    return { status: 409, body: { error: "a person has taken, answered or resolved this ticket", code: "with_person" } };
  }
  if (write === "public" || write === "waiting_on_staff") {
    if (t.security) {
      return {
        status: 403,
        body: { error: "a security ticket is not answered by the AI operator; it goes to a person", code: "security_ticket" },
      };
    }
    if ((r.latest ?? t.id) !== r.trigger_id) {
      return { status: 409, body: { error: "the clinic has written since this task was claimed", code: "stale_task" } };
    }
  }
  return null;
}

// The one path of the AI operator to an action ---------------------------------------------------

type RequestRefusal =
  | "no_alert"
  | "params_not_allowed"
  | "alert_not_in_clinic"
  | "no_task"
  | "action_not_allowed"
  | "target_not_allowed";

interface ActionDeps {
  audit: OperatorContext["audit"];
  requestAction: (
    c: pg.ClientBase,
    clinic: { id: string; ai_kill_switch: boolean },
    who: { kind: Principal["kind"]; id: string },
    want: { action: string; targetId: string; params: Record<string, string> },
    also?: Record<string, string>,
    alertId?: string | null,
  ) => Promise<RequestedAction>;
}

/**
 * POST /actions as the AI operator. The caller holds the clinic's decision
 * lock and audit lock.
 *
 * The operator may ask for an action only while it works on an alert, and
 * then only for what the platform's own table gives for that alert:
 *
 *   - `alertId` names an alert of this clinic that is open, responding or
 *     contained, and the operator has a running task for it;
 *   - `action` is operator_alert_action(kind, severity);
 *   - `targetId` is the alert's own device, or the user its account is
 *     linked to; never an administrator's account, a removed or unlinked
 *     one, nor an isolation without the clinic's care-safe allow-list;
 *   - no parameters: an isolation's come from the clinic's allow-list.
 *
 * A request that breaks one of these is answered 403 and recorded in the
 * audit log as operator.request_refused, with a reason code and ids. The
 * target the caller sent is not recorded: it is the caller's text.
 *
 * It does not ask twice. Where detection's fixed rule applies to the alert,
 * detection's request is the request: the operator waits for it
 * (409 awaiting_detection) and then joins it, whatever the engine decided.
 * Otherwise it joins its own earlier request for the alert (unless that one
 * was never run: denied, only recommended or cancelled), or a request of
 * detection or its own for the same target that is under way or in effect;
 * only then is a new request made, through the same decision path as every
 * other (`requestAction`): policy engine, autonomy, blast radius, kill switch.
 */
export async function operatorActionRequest(
  deps: ActionDeps,
  c: pg.PoolClient,
  clinic: Clinic,
  p: Principal,
  body: { action: string; targetId: string; params?: Record<string, string>; alertId?: string },
): Promise<Reply> {
  const actor = `${p.kind}:${p.id}`;
  const alertId = body.alertId !== undefined && UUID.test(body.alertId) ? body.alertId.toLowerCase() : null;
  const refuse = async (reason: RequestRefusal): Promise<Reply> => {
    // Counted always; written to the audit log for the first twenty of an hour.
    const counted = await countRefusal(c, clinic.id, p.id);
    if (counted.audit) {
      await deps.audit(c, clinic.id, actor, "operator.request_refused", {
        reason,
        alert_id: alertId,
        action: body.action,
        ...(counted.last ? { audit_limit_reached: true } : {}),
      });
    }
    return { status: 403, body: { error: "not permitted for the AI operator", code: reason } };
  };
  if (alertId === null) return refuse("no_alert");
  if (body.params !== undefined && Object.keys(body.params).length > 0) return refuse("params_not_allowed");

  await c.query(`set local lock_timeout = '${ROW_LOCK_TIMEOUT_MS}ms'`);
  // Row order as everywhere: the clinic first, then the alert.
  await c.query("select 1 from clinics where id = $1 for share", [clinic.id]);
  const alert = (
    await c.query<{
      device_id: string | null;
      account_id: string | null;
      status: string;
      action_request_id: string | null;
      response_outcome: string | null;
      allowed: string | null;
      detection: string | null;
    }>(
      `select device_id::text as device_id, account_id::text as account_id, status, action_request_id::text as action_request_id,
              response_outcome, operator_alert_action(kind, severity) as allowed,
              alert_response_action(kind, severity) as detection
       from alerts where id = $1 and clinic_id = $2 for update`,
      [alertId, clinic.id],
    )
  ).rows[0];
  if (!alert) return refuse("alert_not_in_clinic");
  if (!["open", "responding", "contained"].includes(alert.status)) {
    return { status: 409, body: { error: "the alert has ended", code: "alert_ended" } };
  }
  const taskId = await operatorRunningTask(c, clinic.id, "alert", alertId);
  if (taskId === null) return refuse("no_task");
  if (alert.allowed === null || body.action !== alert.allowed) return refuse("action_not_allowed");

  // The target comes from the platform's rows; what the caller sent is only compared with it.
  let targetId: string;
  if (alert.device_id !== null) {
    targetId = alert.device_id;
  } else {
    const account = (
      await c.query<{ user_id: string | null; is_admin: boolean; removed: boolean }>(
        `select user_id::text as user_id, is_admin, removed_at is not null as removed
         from identity_accounts where id = $1 and clinic_id = $2`,
        [alert.account_id, clinic.id],
      )
    ).rows[0];
    if (!account || account.removed || account.is_admin || account.user_id === null) return refuse("target_not_allowed");
    targetId = account.user_id;
  }
  if (body.targetId.toLowerCase() !== targetId) return refuse("target_not_allowed");

  const joined = async (id: string): Promise<Reply> => {
    const r = (
      await c.query<{ outcome: string; status: string; requested_by: string }>(
        "select outcome, status, requested_by from action_requests where id = $1 and clinic_id = $2",
        [id, clinic.id],
      )
    ).rows[0]!;
    await c.query("update operator_tasks set action_request_id = $2 where id = $1", [taskId, id]);
    return { status: 200, body: { joined: true, id, outcome: r.outcome, status: r.status, requestedBy: r.requested_by } };
  };

  // Its own earlier request for this alert (a task taken up again), unless
  // that request was never run: denied (a kill switch was on), only
  // recommended, or cancelled. Then a new request goes through the engine,
  // which may decide differently now.
  const own = (
    await c.query<{ id: string }>(
      `select id from action_requests where clinic_id = $1 and alert_id = $2 and requested_by = 'ai_operator'
         and status in ('dispatched', 'completed', 'pending_approval')
       order by created_at desc, id desc limit 1`,
      [clinic.id, alertId],
    )
  ).rows[0];
  if (own) return joined(own.id);

  // Detection's rule applies: its answer is the answer.
  if (alert.response_outcome !== null) {
    if (alert.action_request_id !== null) return joined(alert.action_request_id);
    return { status: 409, body: { error: "detection made no request for this alert; it is left to a person", code: "detection_declined" } };
  }
  if (alert.detection !== null) {
    return { status: 409, body: { error: "detection has not answered this alert yet", code: "awaiting_detection" } };
  }

  // A request of detection or the operator for the same target that is under
  // way, or (an isolation) done and still in place. The condition is
  // detection's own (alerts.ts): a request under way is joined unless a
  // release was queued AFTER its command (that release would lift it); one
  // that is done is joined while the device is isolated and no release is on
  // its way at all. A release queued BEFORE the isolate is handed over first
  // and does not undo it, so it is no reason for a second isolate.
  const earlier = (
    await c.query<{
      id: string;
      status: string;
      command_status: string | null;
      result: string | null;
      isolated: boolean | null;
      release_pending: boolean;
      release_behind: boolean;
    }>(
      `select ar.id, ar.status, cmd.status as command_status, cmd.result_status as result,
              (select d.isolated from devices d where d.clinic_id = ar.clinic_id and d.id::text = ar.target_id) as isolated,
              exists (select from commands r
                       where r.clinic_id = ar.clinic_id and r.target_kind = 'device' and r.target_id = ar.target_id
                         and r.action = 'device.release'
                         and r.status in ('queued', 'sent', 'delivered') and r.result_status is null) as release_pending,
              exists (select from commands r
                       where r.clinic_id = ar.clinic_id and r.target_kind = 'device' and r.target_id = ar.target_id
                         and r.action = 'device.release'
                         and r.status in ('queued', 'sent', 'delivered') and r.result_status is null
                         and (cmd.created_at is null or (r.created_at, r.id) > (cmd.created_at, cmd.id))) as release_behind
       from action_requests ar
       left join lateral (
         select k.id, k.created_at, k.status, k.result_status from commands k
         where k.action_request_id = ar.id and k.clinic_id = ar.clinic_id
         order by k.created_at, k.id limit 1) cmd on true
       where ar.clinic_id = $1 and ar.requested_by in ('detection', 'ai_operator') and ar.action = $2
         and ar.target_id = $3 and ar.status in ('dispatched', 'completed')
       order by ar.created_at desc, ar.id desc limit 1`,
      [clinic.id, alert.allowed, targetId],
    )
  ).rows[0];
  if (earlier) {
    const underWay =
      earlier.status === "dispatched" &&
      earlier.result === null &&
      earlier.command_status !== null &&
      earlier.command_status !== "cancelled" &&
      !earlier.release_behind;
    const inPlace =
      alert.device_id !== null && earlier.status === "completed" && earlier.result === "succeeded" && earlier.isolated === true && !earlier.release_pending;
    if (underWay || inPlace) return joined(earlier.id);
  }

  let params: Record<string, string> = {};
  if (alert.device_id !== null) {
    // Care-safe or not at all, as for detection.
    const list = (
      await c.query<{ allow: string }>("select allow from clinic_isolation_allowlists where clinic_id = $1", [clinic.id])
    ).rows[0];
    if (!list) {
      return { status: 409, body: { error: "the clinic has no care-safe allow-list: no isolation is requested", code: "no_allow_list" } };
    }
    if (list.allow !== "") params = { allow: list.allow };
  }
  const r = await deps.requestAction(c, clinic, p, { action: alert.allowed, targetId, params }, { alert_id: alertId, task_id: taskId }, alertId);
  if (!r.found) throw new Error("the alert's target is not in its clinic");
  await c.query("update operator_tasks set action_request_id = $2 where id = $1", [taskId, r.id]);
  return {
    status: 201,
    body: {
      joined: false,
      id: r.id,
      outcome: r.decision.outcome,
      status: r.status,
      reason: r.decision.reason,
      tier: "tier" in r.decision ? r.decision.tier : null,
      confirmBy: r.confirmBy,
      requestedBy: "ai_operator",
    },
  };
}

// Context --------------------------------------------------------------------------------------
// What a task is handed to work with, gathered by the platform from the
// task's own subject and nothing else. Every value that a device, a tenant or
// a person wrote comes marked {untrusted: true, ...}, exactly as the other
// routes return it; everything else is an id, a fixed word, a number or a time.

const RECENT = 10;
const TICKET_MESSAGES = 20;

async function deviceContext(c: pg.ClientBase, clinicId: string, deviceId: string) {
  const d = (
    await c.query<{ id: string; hostname: string; platform: string; isolated: boolean; last_seen_at: Date | null; facts: Record<string, unknown> }>(
      `select d.id, d.hostname, d.platform, d.isolated, d.last_seen_at,
              coalesce((select jsonb_object_agg(f.key, f.value) from (
                 select distinct on (key) key, value from device_facts
                 where device_id = d.id order by key, observed_at desc, id desc) f), '{}'::jsonb) as facts
       from devices d where d.id = $1 and d.clinic_id = $2`,
      [deviceId, clinicId],
    )
  ).rows[0];
  if (!d) return null;
  return {
    id: d.id,
    platform: d.platform,
    isolated: d.isolated,
    lastSeenAt: d.last_seen_at,
    hostname: untrustedText(d.hostname),
    facts: Object.fromEntries(
      Object.entries(d.facts).map(([k, v]) => [k, untrustedText(typeof v === "string" ? v : JSON.stringify(v))]),
    ),
  };
}

async function alertContext(c: pg.ClientBase, clinicId: string, alertId: string) {
  const alert = (
    await c.query<AlertRow>(`select ${ALERT_COLUMNS} from alerts where id = $1 and clinic_id = $2`, [alertId, clinicId])
  ).rows[0];
  if (!alert) return null;
  const json = alertJson(alert);
  const recentAlerts = await c.query(
    `select id, kind, severity, status, report_count as "reportCount", created_at as "createdAt",
            response_outcome as "responseOutcome", response_result as "responseResult"
     from alerts
     where clinic_id = $1 and id <> $2
       and ((device_id is not null and device_id = $3) or (account_id is not null and account_id = $4))
     order by created_at desc, id limit ${RECENT}`,
    [clinicId, alertId, alert.device_id, alert.account_id],
  );
  const target = alert.device_id ?? json.operatorAction?.targetId ?? null;
  const recentActions =
    target === null
      ? []
      : (
          await c.query<{ resultDetail: string | null }>(
            `select ar.id, ar.action, ar.requested_by as "requestedBy", ar.outcome, ar.status, ar.created_at as "createdAt",
                    cmd.result_status as "resultStatus", cmd.result_detail as "resultDetail"
             from action_requests ar
             left join lateral (
               select k.result_status, k.result_detail from commands k
               where k.action_request_id = ar.id and k.clinic_id = ar.clinic_id
               order by k.created_at, k.id limit 1) cmd on true
             where ar.clinic_id = $1 and ar.target_id = $2
             order by ar.created_at desc, ar.id limit ${RECENT}`,
            [clinicId, target],
          )
        ).rows.map((r) => ({ ...r, resultDetail: untrustedText(r.resultDetail) }));
  return {
    kind: "alert" as const,
    alert: json,
    device: alert.device_id === null ? null : await deviceContext(c, clinicId, alert.device_id),
    recentAlerts: recentAlerts.rows,
    recentActions,
  };
}

async function ticketContext(c: pg.ClientBase, clinicId: string, ticketId: string, triggerId: string) {
  const ticket = (
    await c.query<TicketRow>(`select ${TICKET_COLUMNS} from tickets where id = $1 and clinic_id = $2`, [ticketId, clinicId])
  ).rows[0];
  if (!ticket) return null;
  // Public messages only, the latest twenty, oldest first. Internal notes are
  // Cyreva's own and are not sent to the model.
  const messages = await c.query<MessageRow & { total: number }>(
    `select * from (
       select id, author_kind, author_id, body, visibility, created_at, count(*) over ()::int as total
       from ticket_messages where ticket_id = $1 and clinic_id = $2 and visibility = 'public'
       order by created_at desc, id desc limit ${TICKET_MESSAGES}) m
     order by created_at, id`,
    [ticketId, clinicId],
  );
  // A hand-over this task began on an earlier attempt: one of the two lines
  // the operator's CODE writes as an internal note before it changes the
  // status, written after the task's trigger. The platform's own word (a
  // boolean); the notes themselves are not sent. The operator then only
  // finishes the status change (task.ts, resumed).
  const handOver = (
    await c.query<{ begun: boolean }>(
      `select exists (
         select from ticket_messages m
          where m.ticket_id = $1 and m.clinic_id = $2 and m.author_kind = 'ai_operator' and m.visibility = 'internal'
            and (m.body like 'Handed to a person by the AI operator. Reason: %'
                 or m.body like 'The AI operator did not answer this ticket (%')
            and m.created_at > coalesce(
                  (select x.created_at from ticket_messages x where x.ticket_id = $1 and x.clinic_id = $2 and x.id::text = $3),
                  (select k.created_at from tickets k where k.id = $1 and k.clinic_id = $2))) as begun`,
      [ticketId, clinicId, triggerId],
    )
  ).rows[0]!.begun;
  return {
    kind: "ticket" as const,
    handOverBegun: handOver,
    ticket: ticketJson(ticket),
    messages: messages.rows.map(messageJson),
    // Never silent about what was left out.
    omittedMessages: Math.max(0, (messages.rows[0]?.total ?? 0) - messages.rows.length),
    device: ticket.device_id === null ? null : await deviceContext(c, clinicId, ticket.device_id),
  };
}

/** The last 24 hours in numbers and fixed words. Nothing in it was written by a device, a tenant or a person. */
async function briefFacts(c: pg.ClientBase, clinicId: string) {
  const one = async <T extends pg.QueryResultRow>(sql: string) => (await c.query<T>(sql, [clinicId])).rows[0]!;
  const alerts = await one<{ raised: number; low: number; medium: number; high: number; critical: number; open_now: number }>(
    `select count(*) filter (where created_at > now() - interval '24 hours')::int as raised,
            count(*) filter (where created_at > now() - interval '24 hours' and severity = 'low')::int as low,
            count(*) filter (where created_at > now() - interval '24 hours' and severity = 'medium')::int as medium,
            count(*) filter (where created_at > now() - interval '24 hours' and severity = 'high')::int as high,
            count(*) filter (where created_at > now() - interval '24 hours' and severity = 'critical')::int as critical,
            count(*) filter (where status in ('open', 'responding'))::int as open_now
     from alerts where clinic_id = $1`,
  );
  const notable = await c.query(
    `select id, kind, severity, status from alerts
     where clinic_id = $1 and created_at > now() - interval '24 hours' and severity in ('high', 'critical')
     order by created_at desc, id limit 10`,
    [clinicId],
  );
  const tickets = await one<{ opened: number; resolved: number; open_now: number; waiting_on_cyreva: number; waiting_on_staff: number }>(
    `select count(*) filter (where created_at > now() - interval '24 hours')::int as opened,
            count(*) filter (where resolved_at > now() - interval '24 hours')::int as resolved,
            count(*) filter (where status = 'open')::int as open_now,
            count(*) filter (where status = 'waiting_on_cyreva')::int as waiting_on_cyreva,
            count(*) filter (where status = 'waiting_on_staff')::int as waiting_on_staff
     from tickets where clinic_id = $1`,
  );
  const actions = await one<{ requested: number; ran: number; shadow: number; refused: number; waiting_for_approval: number; waiting_for_confirmation: number }>(
    `select count(*) filter (where created_at > now() - interval '24 hours')::int as requested,
            count(*) filter (where created_at > now() - interval '24 hours'
                               and outcome in ('execute', 'execute_pending_confirmation'))::int as ran,
            count(*) filter (where created_at > now() - interval '24 hours' and outcome = 'shadow')::int as shadow,
            count(*) filter (where created_at > now() - interval '24 hours'
                               and outcome in ('deny', 'pause_and_escalate'))::int as refused,
            count(*) filter (where status = 'pending_approval')::int as waiting_for_approval,
            count(*) filter (where outcome = 'execute_pending_confirmation' and confirm_by > now())::int as waiting_for_confirmation
     from action_requests where clinic_id = $1`,
  );
  return {
    periodHours: 24,
    alerts: {
      raised: alerts.raised,
      bySeverity: { low: alerts.low, medium: alerts.medium, high: alerts.high, critical: alerts.critical },
      openNow: alerts.open_now,
      notable: notable.rows,
    },
    tickets: {
      opened: tickets.opened,
      resolved: tickets.resolved,
      openNow: tickets.open_now,
      waitingOnCyreva: tickets.waiting_on_cyreva,
      waitingOnStaff: tickets.waiting_on_staff,
    },
    actions: {
      requested: actions.requested,
      ran: actions.ran,
      recommendedOnly: actions.shadow,
      refused: actions.refused,
      waitingForManagerApproval: actions.waiting_for_approval,
      waitingForManagerConfirmation: actions.waiting_for_confirmation,
    },
  };
}

/**
 * The daily brief in words. Fixed sentences of this code around the
 * platform's own numbers: no model is asked and nothing a model, a device, a
 * tenant or a person wrote is in it.
 */
export function briefText(f: Awaited<ReturnType<typeof briefFacts>>): { summary: string[]; waitingOnManager: string[] } {
  const n = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;
  const s = f.alerts.bySeverity;
  const summary = [
    f.alerts.raised === 0
      ? "No security alerts were raised in the last 24 hours."
      : `${n(f.alerts.raised, "security alert was", "security alerts were")} raised in the last 24 hours: ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low.`,
    `${n(f.alerts.openNow, "alert is", "alerts are")} open now.`,
    `${n(f.tickets.opened, "support ticket was", "support tickets were")} opened and ${f.tickets.resolved} resolved. Now: ${f.tickets.openNow} open, ${f.tickets.waitingOnCyreva} waiting on Cyreva, ${f.tickets.waitingOnStaff} waiting on your staff.`,
    `${n(f.actions.requested, "action was", "actions were")} requested: ${f.actions.ran} carried out, ${f.actions.recommendedOnly} recommended only, ${f.actions.refused} refused.`,
  ];
  const waitingOnManager: string[] = [];
  if (f.actions.waitingForManagerApproval > 0) {
    waitingOnManager.push(`${n(f.actions.waitingForManagerApproval, "request is", "requests are")} waiting for your decision in the list of actions.`);
  }
  if (f.actions.waitingForManagerConfirmation > 0) {
    waitingOnManager.push(
      `${n(f.actions.waitingForManagerConfirmation, "action that was carried out is", "actions that were carried out are")} waiting for you to confirm.`,
    );
  }
  if (waitingOnManager.length === 0) waitingOnManager.push("Nothing is waiting on you.");
  return { summary, waitingOnManager };
}

interface TaskRow {
  id: string;
  kind: "alert" | "ticket" | "brief";
  subject_id: string;
  trigger_id: string;
  state: string;
  outcome: string | null;
  action_request_id: string | null;
  attempts: number;
  lease_until: Date;
  turns: number;
  input_tokens: number;
  output_tokens: number;
  refused_calls: number;
  model_id: string | null;
  created_at: Date;
  finished_at: Date | null;
}
const TASK_COLUMNS = `id, kind, subject_id, trigger_id, state, outcome, action_request_id, attempts, lease_until, turns,
  input_tokens, output_tokens, refused_calls, model_id, created_at, finished_at`;

function taskJson(t: TaskRow) {
  return {
    id: t.id,
    kind: t.kind,
    subjectId: t.subject_id,
    triggerId: t.trigger_id,
    state: t.state,
    outcome: t.outcome,
    actionRequestId: t.action_request_id,
    attempt: t.attempts,
    leaseUntil: t.lease_until,
    turns: t.turns,
    inputTokens: t.input_tokens,
    outputTokens: t.output_tokens,
    refusedCalls: t.refused_calls,
    modelId: t.model_id,
    createdAt: t.created_at,
    finishedAt: t.finished_at,
  };
}

/** A brief has no context: it is never handed to the operator (the claim writes it). */
async function contextFor(c: pg.ClientBase, clinicId: string, t: TaskRow) {
  if (t.kind === "alert") return alertContext(c, clinicId, t.subject_id);
  if (t.kind === "ticket") return ticketContext(c, clinicId, t.subject_id, t.trigger_id);
  return null;
}

/** What the platform says was done about an alert, from its own rows. */
async function incidentFacts(c: pg.ClientBase, clinicId: string, t: Pick<TaskRow, "subject_id" | "action_request_id">, fallback: string | null) {
  const alert = (
    await c.query<{ kind: string; severity: string; status: string; device_id: string | null; account_id: string | null }>(
      "select kind, severity, status, device_id, account_id from alerts where id = $1 and clinic_id = $2",
      [t.subject_id, clinicId],
    )
  ).rows[0]!;
  const request =
    t.action_request_id === null
      ? undefined
      : (
          await c.query<{ id: string; action: string; requested_by: string; outcome: string; status: string }>(
            "select id, action, requested_by, outcome, status from action_requests where id = $1 and clinic_id = $2",
            [t.action_request_id, clinicId],
          )
        ).rows[0];
  return {
    alertId: t.subject_id,
    kind: alert.kind,
    severity: alert.severity,
    alertStatus: alert.status,
    about: alert.device_id !== null ? "device" : "account",
    // Whether a model assessed the alert, or the platform wrote this notice alone and why.
    assessedByModel: fallback === null,
    ...(fallback === null ? {} : { notAssessedBecause: fallback }),
    // What was done, in the platform's words: the request and the engine's decision.
    action: request
      ? {
          requestId: request.id,
          action: request.action,
          requestedBy: request.requested_by,
          decision: request.outcome,
          status: request.status,
          // Shadow mode: recommended, and a person acts.
          waitingForAPerson: ["shadow", "require_approval", "pause_and_escalate", "deny"].includes(request.outcome),
        }
      : null,
  };
}

const taskParams = {
  type: "object",
  required: ["clinicId", "taskId"],
  properties: { clinicId: { type: "string" }, taskId: { type: "string" } },
} as const;
/** These routes carry ticket text, what a device reported, and what the model wrote: only an error's code is logged. */
const config = { ticketText: true, alertDetail: true };

export function registerOperatorRoutes(app: FastifyInstance, ctx: OperatorContext): void {
  const { inClinic, audited, limited, administer, requireKind, audit, httpError } = ctx;
  const actorOf = (p: Principal) => `${p.kind}:${p.id}`;

  function taskId(req: FastifyRequest): string {
    const { taskId: id } = req.params as { taskId: string };
    if (!UUID.test(id)) throw httpError(404, "task not found");
    return id;
  }

  /** An audited write of the operator, under its cap, with a short wait for rows. */
  const write = (req: FastifyRequest, fn: ClinicFn) =>
    limited(req, () =>
      audited(req, async (c, clinic) => {
        await c.query(`set local lock_timeout = '${ROW_LOCK_TIMEOUT_MS}ms'`);
        return fn(c, clinic);
      }),
    );

  async function loadTask(c: pg.ClientBase, clinicId: string, id: string, lock: boolean): Promise<TaskRow | undefined> {
    return (
      await c.query<TaskRow>(
        `select ${TASK_COLUMNS} from operator_tasks where id = $1 and clinic_id = $2 ${lock ? "for update" : ""}`,
        [id, clinicId],
      )
    ).rows[0];
  }
  /**
   * An update for the manager that the platform writes alone: no body, facts
   * only. For an alert a notice that says no model assessed it and why; for
   * a brief the day's figures and the sentences this code makes of them.
   * Nothing is written if the task already has its update.
   */
  async function platformUpdate(c: pg.ClientBase, clinicId: string, p: Principal, task: TaskRow, notAssessedBecause: string | null) {
    const have = (await c.query<{ id: string }>("select id from manager_updates where task_id = $1", [task.id])).rows[0];
    if (have) return { update_id: have.id, update_written: false };
    const kind = task.kind === "alert" ? "incident_notice" : "daily_brief";
    let facts: Record<string, unknown>;
    if (task.kind === "alert") {
      facts = await incidentFacts(c, clinicId, task, notAssessedBecause);
    } else {
      const figures = await briefFacts(c, clinicId);
      facts = {
        ...figures,
        date: task.trigger_id,
        writtenBy: "platform",
        text: briefText(figures),
        ...(notAssessedBecause === null ? {} : { notAssessedBecause }),
      };
    }
    const update = (
      await c.query<{ id: string }>(
        "insert into manager_updates (clinic_id, task_id, kind, body, facts) values ($1, $2, $3, null, $4) returning id",
        [clinicId, task.id, kind, JSON.stringify(facts)],
      )
    ).rows[0]!;
    await audit(c, clinicId, actorOf(p), "operator.manager_update", {
      update_id: update.id,
      task_id: task.id,
      kind,
      model_written: false,
      body_chars: 0,
      ...(notAssessedBecause === null ? {} : { fallback: notAssessedBecause }),
    });
    return { update_id: update.id, update_written: true };
  }

  /**
   * A ticket task that was given up: what the operator's own fallback would
   * have written, written by the API. An internal note in this code's words,
   * and the ticket to waiting_on_cyreva if it is open or waiting on staff.
   * A technician's assignment is left alone; the operator's own is removed.
   * The caller holds the audit lock and the task's row.
   */
  async function abandonTicket(c: pg.ClientBase, clinicId: string, p: Principal, task: TaskRow) {
    const t = (
      await c.query<{ status: string; assigned_to: string | null }>(
        "select status, assigned_to from tickets where id = $1 and clinic_id = $2 for update",
        [task.subject_id, clinicId],
      )
    ).rows[0];
    if (!t) return {};
    let messageId: string | null = null;
    if (PRINCIPAL_ID.test(p.id)) {
      const body = `The AI operator gave up on this ticket after ${task.attempts} attempts without finishing its work. It needs a person.`;
      messageId = (
        await c.query<{ id: string }>(
          `insert into ticket_messages (clinic_id, ticket_id, author_kind, author_id, body, visibility)
           values ($1, $2, 'ai_operator', $3, $4, 'internal') returning id`,
          [clinicId, task.subject_id, p.id, body],
        )
      ).rows[0]!.id;
      await audit(c, clinicId, actorOf(p), "ticket.message", {
        ticket_id: task.subject_id,
        message_id: messageId,
        author_kind: "ai_operator",
        visibility: "internal",
        body_bytes: Buffer.byteLength(body, "utf8"),
        first_response: false,
        cause: "operator_abandoned",
      });
    }
    const toCyreva = t.status === "open" || t.status === "waiting_on_staff";
    const unassign = t.assigned_to !== null && t.assigned_to.startsWith("ai_operator:");
    if (toCyreva || unassign) {
      await c.query("update tickets set status = $2, assigned_to = $3 where id = $1", [
        task.subject_id,
        toCyreva ? "waiting_on_cyreva" : t.status,
        unassign ? null : t.assigned_to,
      ]);
    }
    if (toCyreva) {
      await audit(c, clinicId, actorOf(p), "ticket.status_changed", {
        ticket_id: task.subject_id,
        from: t.status,
        to: "waiting_on_cyreva",
        cause: "operator_abandoned",
      });
    }
    if (unassign) {
      await audit(c, clinicId, actorOf(p), "ticket.assigned", { ticket_id: task.subject_id, from: t.assigned_to, to: null });
    }
    return { message_id: messageId, ticket_status: toCyreva ? "waiting_on_cyreva" : t.status };
  }

  const extendLease = (c: pg.ClientBase, id: string) =>
    c.query("update operator_tasks set lease_until = clock_timestamp() + $2 * interval '1 millisecond' where id = $1", [id, LEASE_MS]);

  // The per-clinic switch ----------------------------------------------------------------------
  // Off by default. Switching it on sends what the operator reads for this
  // clinic, ticket text included, to the model provider: that is Cyreva's to
  // answer for (the agreement with the provider, ADR 0011), so only a
  // technician switches it on. A manager or a technician switches it off.
  // The database stamps the moment it is switched on (operator_enabled_at),
  // and only alerts raised and ticket messages written after that moment
  // become the operator's work: what was there before the opt-in is not.

  app.get("/v1/clinics/:clinicId/ai-operator", async (req, reply) => {
    requireKind(req, "technician", "manager");
    const out = await inClinic(req, async (c, clinic) => {
      // Since when: only alerts raised and ticket messages written after this are the operator's.
      const at = (await c.query<{ at: Date | null }>("select operator_enabled_at as at from clinics where id = $1", [clinic.id])).rows[0]!.at;
      return { status: 200, body: { enabled: clinic.operator_enabled, enabledAt: clinic.operator_enabled ? at : null } };
    });
    return reply.status(out.status).send(out.body);
  });

  app.put(
    "/v1/clinics/:clinicId/ai-operator",
    {
      schema: {
        body: { type: "object", required: ["enabled"], additionalProperties: false, properties: { enabled: { type: "boolean" } } },
      },
    },
    async (req, reply) => {
      const { enabled } = req.body as { enabled: boolean };
      if (enabled) requireKind(req, "technician");
      else requireKind(req, "technician", "manager");
      const p = req.principal;
      const out = await administer(req, async (c, clinic) => {
        await c.query("select 1 from clinics where id = $1 for no key update", [clinic.id]);
        await c.query("update clinics set operator_enabled = $2 where id = $1", [clinic.id, enabled]);
        await audit(c, clinic.id, actorOf(p), "clinic.ai_operator", { enabled, was: clinic.operator_enabled });
        return { status: 200, body: { enabled } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Where there is work ----------------------------------------------------------------------------
  // Clinic ids only, of the operator's own provider, that have something due,
  // have the operator switched on and are under no kill switch. A clinic that
  // is off or stopped is not in the list, so the operator does not go there.
  // Clinics with an alert due come first, and `due` says per clinic what
  // kinds of work wait there (fixed words), so that the operator can start
  // on alerts before tickets and briefs of other clinics.

  app.get("/v1/operator/work", async (req, reply) => {
    requireKind(req, "ai_operator");
    const { client, done } = await ctx.checkout(ctx.pool);
    try {
      const clinics = await withScope(client, { providerId: req.principal.providerId! }, async (c) => {
        await c.query("set local statement_timeout = '5000ms'");
        const r = await c.query<{ id: string; kinds: string[] }>(
          `select c.id, d.kinds from clinics c
           cross join lateral (select array_agg(distinct x.kind order by x.kind) as kinds from operator_due(c.id) x) d
           where c.operator_enabled and not c.ai_kill_switch
             and not (select s.ai_kill_switch from platform_settings s)
             and d.kinds is not null
           order by ('alert' = any (d.kinds)) desc, c.id limit 200`,
        );
        return r.rows;
      });
      return reply.status(200).send({
        clinics: clinics.map((x) => x.id),
        due: Object.fromEntries(clinics.map((x) => [x.id, x.kinds])),
      });
    } finally {
      done();
    }
  });

  // Claim ----------------------------------------------------------------------------------------------
  // The platform picks what is next (operator_due, migration 0011): the
  // operator does not choose what it works on, and cannot claim what is not due.

  app.post("/v1/clinics/:clinicId/operator/tasks/claim", { config }, async (req, reply) => {
    requireKind(req, "ai_operator");
    const p = req.principal;
    // `{"only": "alert"}`: the claim takes an alert task or nothing. The
    // operator's worker that was started for a clinic's alert asks this way,
    // so that it never goes on to that clinic's tickets (loop.ts).
    const sent = (req.body ?? {}) as Record<string, unknown>;
    const keys = typeof sent === "object" && !Array.isArray(sent) ? Object.keys(sent) : ["?"];
    if (keys.length > 1 || (keys.length === 1 && (keys[0] !== "only" || sent.only !== "alert"))) {
      throw httpError(400, 'the body of a claim is empty or {"only": "alert"}');
    }
    const only = keys.length === 1;
    const out = await write(req, async (c, clinic) => {
      if (await operatorStopped(c, clinic.id)) return STOPPED;
      for (let i = 0; i < 5; i++) {
        const due = (
          await c.query<{ kind: TaskRow["kind"]; subject_id: string; trigger_id: string; task_id: string | null }>(
            `select kind, subject_id, trigger_id, task_id from operator_due($1) ${only ? "where kind = 'alert'" : ""} order by ord limit 1`,
            [clinic.id],
          )
        ).rows[0];
        if (!due) return { status: 200, body: { task: null } };
        let task: TaskRow;
        if (due.task_id !== null) {
          const before = (await loadTask(c, clinic.id, due.task_id, true))!;
          if (before.attempts >= OPERATOR_MAX_ATTEMPTS) {
            // Given up, whatever the cause (a kill switch each time, the API
            // not answering, an operator that died): it is a person's now,
            // and the platform says so itself, in this transaction.
            const told = before.kind === "ticket" ? await abandonTicket(c, clinic.id, p, before) : await platformUpdate(c, clinic.id, p, before, "abandoned");
            await c.query("update operator_tasks set state = 'handed_off', outcome = 'abandoned' where id = $1", [before.id]);
            await audit(c, clinic.id, actorOf(p), "operator.task_abandoned", {
              task_id: before.id,
              kind: before.kind,
              subject_id: before.subject_id,
              attempts: before.attempts,
              ...told,
            });
            continue;
          }
          task = (
            await c.query<TaskRow>(
              `update operator_tasks set state = 'running', outcome = null, attempts = attempts + 1,
                      lease_until = clock_timestamp() + $2 * interval '1 millisecond'
               where id = $1 returning ${TASK_COLUMNS}`,
              [before.id, LEASE_MS],
            )
          ).rows[0]!;
        } else {
          task = (
            await c.query<TaskRow>(
              `insert into operator_tasks (clinic_id, kind, subject_id, trigger_id, lease_until)
               values ($1, $2, $3, $4, clock_timestamp() + $5 * interval '1 millisecond') returning ${TASK_COLUMNS}`,
              [clinic.id, due.kind, due.subject_id, due.trigger_id, LEASE_MS],
            )
          ).rows[0]!;
          if (task.kind === "brief") {
            // THE DAILY BRIEF is the platform's from the first word to the
            // last: written here from its own figures, finished here, and
            // never handed to the operator. No model is asked.
            const told = await platformUpdate(c, clinic.id, p, task, null);
            await c.query("update operator_tasks set state = 'done', outcome = 'completed' where id = $1", [task.id]);
            await audit(c, clinic.id, actorOf(p), "operator.brief_written", { task_id: task.id, date: task.trigger_id, ...told });
            continue;
          }
        }
        const context = await contextFor(c, clinic.id, task);
        if (context === null) throw new Error("a due task has no subject");
        await audit(c, clinic.id, actorOf(p), "operator.task_claimed", {
          task_id: task.id,
          kind: task.kind,
          subject_id: task.subject_id,
          trigger_id: task.trigger_id,
          attempt: task.attempts,
        });
        return { status: 200, body: { task: taskJson(task), context } };
      }
      return { status: 200, body: { task: null } };
    });
    return reply.status(out.status).send(out.body);
  });

  app.get("/v1/clinics/:clinicId/operator/tasks/:taskId/context", { config, schema: { params: taskParams } }, async (req, reply) => {
    requireKind(req, "ai_operator");
    const id = taskId(req);
    const out = await inClinic(req, async (c, clinic) => {
      const task = await loadTask(c, clinic.id, id, false);
      if (!task) return TASK_NOT_FOUND;
      if (task.state !== "running") return { status: 409, body: { error: "task is not running" } };
      return { status: 200, body: { task: taskJson(task), context: await contextFor(c, clinic.id, task) } };
    });
    return reply.status(out.status).send(out.body);
  });

  // A sign of life, and the question "may I go on?" --------------------------------------------
  // Not audited and under no lock but the task's own row: the operator asks
  // every few seconds while a model call is in flight, and stops when the
  // answer is 409 (a kill switch) or 404 (the clinic's switch is off).

  app.post("/v1/clinics/:clinicId/operator/tasks/:taskId/heartbeat", { schema: { params: taskParams } }, async (req, reply) => {
    requireKind(req, "ai_operator");
    const id = taskId(req);
    const out = await inClinic(req, async (c, clinic) => {
      const global = (await c.query<{ ai_kill_switch: boolean }>("select ai_kill_switch from platform_settings")).rows[0];
      if (clinic.ai_kill_switch || !global || global.ai_kill_switch) return STOPPED;
      const r = await c.query(
        `update operator_tasks set lease_until = clock_timestamp() + $3 * interval '1 millisecond'
         where id = $1 and clinic_id = $2 and state = 'running'`,
        [id, clinic.id, LEASE_MS],
      );
      if (r.rowCount !== 1) return { status: 409, body: { error: "task is not running" } };
      return { status: 200, body: { ok: true } };
    });
    return reply.status(out.status).send(out.body);
  });

  // A refused tool call ------------------------------------------------------------------------------------
  // The operator's own code refused something the model asked for. Recorded
  // and counted: which tool (from the fixed list; anything else is
  // "unknown", so a name the model made up is not stored) and a reason code.

  app.post(
    "/v1/clinics/:clinicId/operator/tasks/:taskId/refusal",
    {
      schema: {
        params: taskParams,
        body: {
          type: "object",
          required: ["tool", "code"],
          additionalProperties: false,
          properties: { tool: { type: "string", enum: TOOLS }, code: { type: "string", enum: REFUSAL_CODES } },
        },
      },
    },
    async (req, reply) => {
      requireKind(req, "ai_operator");
      const id = taskId(req);
      const p = req.principal;
      const { tool, code } = req.body as { tool: string; code: string };
      const out = await write(req, async (c, clinic) => {
        if (await operatorStopped(c, clinic.id)) return STOPPED;
        const task = await loadTask(c, clinic.id, id, true);
        if (!task) return TASK_NOT_FOUND;
        if (task.state !== "running") return { status: 409, body: { error: "task is not running" } };
        const refused = Math.min(task.refused_calls + 1, 1000);
        await c.query("update operator_tasks set refused_calls = $2 where id = $1", [id, refused]);
        await extendLease(c, id);
        // The task's count and the hour's count always grow; the audit log
        // gets the first twenty of the hour.
        const counted = await countRefusal(c, clinic.id, p.id);
        if (counted.audit) {
          await audit(c, clinic.id, actorOf(p), "operator.call_refused", {
            task_id: id,
            kind: task.kind,
            subject_id: task.subject_id,
            tool,
            code,
            refused_calls: refused,
            ...(counted.last ? { audit_limit_reached: true } : {}),
          });
        }
        return { status: 201, body: { refusedCalls: refused } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // One update for the manager ----------------------------------------------------------------------------
  // For an alert task an incident notice. A ticket task has none (its reply
  // is on the ticket), and the daily brief is written by the platform at the
  // claim and takes nothing from the operator. Either what the model wrote
  // (`body`), checked field by field, or `fallback`: the model produced
  // nothing usable and the platform writes the notice from its own facts.
  // "What was done" is always the platform's (`facts`), never the model's.

  app.post(
    "/v1/clinics/:clinicId/operator/tasks/:taskId/update",
    {
      config,
      schema: {
        params: taskParams,
        body: {
          type: "object",
          additionalProperties: false,
          minProperties: 1,
          maxProperties: 1,
          properties: {
            body: { type: "object", maxProperties: 8 },
            fallback: { type: "string", enum: FALLBACKS },
          },
        },
      },
    },
    async (req, reply) => {
      requireKind(req, "ai_operator");
      const id = taskId(req);
      const p = req.principal;
      const sent = req.body as { body?: Record<string, unknown>; fallback?: string };
      const out = await write(req, async (c, clinic) => {
        if (await operatorStopped(c, clinic.id)) return STOPPED;
        const task = await loadTask(c, clinic.id, id, true);
        if (!task) return TASK_NOT_FOUND;
        if (task.state !== "running") return { status: 409, body: { error: "task is not running" } };
        if (task.kind !== "alert") return { status: 409, body: { error: "only an alert task takes an update from the operator" } };
        const kind = "incident_notice";
        let body: Record<string, unknown> | null = null;
        if (sent.body !== undefined) {
          const b = sent.body;
          const keys = Object.keys(b).sort().join(",");
          const ok =
            keys === "assessment,managerActionNeeded,managerShouldDo,whatHappened" &&
            (ASSESSMENTS as readonly unknown[]).includes(b.assessment) &&
            typeof b.managerActionNeeded === "boolean" &&
            operatorTextOk(b.whatHappened, OPERATOR_TEXT_LIMITS.whatHappened) &&
            operatorTextOk(b.managerShouldDo, OPERATOR_TEXT_LIMITS.managerShouldDo) &&
            // What waits for the manager's approval is in the platform's facts, never in the model's words.
            operatorNoApprovalWords(b.whatHappened) &&
            operatorNoApprovalWords(b.managerShouldDo);
          if (!ok) {
            return {
              status: 400,
              body: { error: "the update is not of the fixed shape, is too long, holds an address or a character that is not allowed, or asks for an approval" },
            };
          }
          body = b;
        }
        if ((await c.query("select 1 from manager_updates where task_id = $1", [id])).rowCount !== 0) {
          return { status: 409, body: { error: "this task already has its update" } };
        }
        const facts = await incidentFacts(c, clinic.id, task, sent.fallback ?? null);
        const update = (
          await c.query<{ id: string }>(
            "insert into manager_updates (clinic_id, task_id, kind, body, facts) values ($1, $2, $3, $4, $5) returning id",
            [clinic.id, id, kind, body === null ? null : JSON.stringify(body), JSON.stringify(facts)],
          )
        ).rows[0]!;
        await extendLease(c, id);
        // Sizes and ids: what the model wrote stays out of the audit log.
        await audit(c, clinic.id, actorOf(p), "operator.manager_update", {
          update_id: update.id,
          task_id: id,
          kind,
          model_written: body !== null,
          body_chars: body === null ? 0 : Object.values(body).reduce((n: number, v) => n + (typeof v === "string" ? [...v].length : 0), 0),
          ...(sent.fallback ? { fallback: sent.fallback } : {}),
        });
        return { status: 201, body: { id: update.id, kind } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Finish -------------------------------------------------------------------------------------------------
  // The outcome is a fixed word, the rest are counts and the model's id.
  // Allowed under a kill switch as well: a task that was stopped says so
  // ("stopped") and is taken up again when the switch is off.

  app.post(
    "/v1/clinics/:clinicId/operator/tasks/:taskId/finish",
    {
      schema: {
        params: taskParams,
        body: {
          type: "object",
          required: ["outcome", "turns", "inputTokens", "outputTokens"],
          additionalProperties: false,
          properties: {
            outcome: { type: "string", enum: OUTCOMES },
            turns: { type: "integer", minimum: 0, maximum: 1000 },
            inputTokens: { type: "integer", minimum: 0, maximum: 2_000_000_000 },
            outputTokens: { type: "integer", minimum: 0, maximum: 2_000_000_000 },
            modelId: { type: "string", pattern: "^[a-z0-9.-]{1,64}$" },
          },
        },
      },
    },
    async (req, reply) => {
      requireKind(req, "ai_operator");
      const id = taskId(req);
      const p = req.principal;
      const b = req.body as { outcome: Outcome; turns: number; inputTokens: number; outputTokens: number; modelId?: string };
      const out = await write(req, async (c, clinic) => {
        const task = await loadTask(c, clinic.id, id, true);
        if (!task) return TASK_NOT_FOUND;
        if (task.state !== "running") return { status: 409, body: { error: "task is not running" } };
        if (b.outcome === "with_person" && task.kind !== "ticket") {
          return { status: 409, body: { error: "only a ticket task ends as with a person" } };
        }
        const state = stateFor(b.outcome);
        await c.query(
          `update operator_tasks set state = $2, outcome = $3, turns = $4, input_tokens = $5, output_tokens = $6, model_id = $7
           where id = $1`,
          [id, state, b.outcome, b.turns, b.inputTokens, b.outputTokens, b.modelId ?? null],
        );
        await audit(c, clinic.id, actorOf(p), "operator.task_finished", {
          task_id: id,
          kind: task.kind,
          subject_id: task.subject_id,
          state,
          outcome: b.outcome,
          attempt: task.attempts,
          turns: b.turns,
          input_tokens: b.inputTokens,
          output_tokens: b.outputTokens,
          refused_calls: task.refused_calls,
          model_id: b.modelId ?? null,
          action_request_id: task.action_request_id,
        });
        return { status: 200, body: { task: taskJson((await loadTask(c, clinic.id, id, false))!) } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // What a person reads ---------------------------------------------------------------------------------

  // The operator's working record: ids, fixed words and counts. For Cyreva's staff.
  app.get("/v1/clinics/:clinicId/operator/tasks", async (req, reply) => {
    requireKind(req, "technician");
    const out = await inClinic(req, async (c, clinic) => {
      const r = await c.query<TaskRow>(
        `select ${TASK_COLUMNS} from operator_tasks where clinic_id = $1 order by created_at desc, id limit 100`,
        [clinic.id],
      );
      // Refusals of the last day per token and clock hour: beyond the first twenty of an hour they are counted here only.
      const refusals = await c.query<{ token_id: string; hour: Date; refused: number }>(
        `select token_id, hour, refused from operator_refusals
         where clinic_id = $1 and hour > now() - interval '24 hours' order by hour desc, token_id limit 100`,
        [clinic.id],
      );
      return {
        status: 200,
        body: {
          tasks: r.rows.map(taskJson),
          refusals: refusals.rows.map((x) => ({ tokenId: x.token_id, hour: x.hour, refused: x.refused })),
        },
      };
    });
    return reply.status(out.status).send(out.body);
  });

  // The notices and briefs, newest first. `body` is what the model wrote and
  // says so; `facts` is the platform's. Not open to the operator itself: it
  // has no use for its own earlier words, and they would be one more text
  // for it to be misled by.
  app.get("/v1/clinics/:clinicId/manager-updates", { config }, async (req, reply) => {
    requireKind(req, "manager", "technician");
    const out = await inClinic(req, async (c, clinic) => {
      const r = await c.query<{ id: string; task_id: string; kind: string; body: Record<string, unknown> | null; facts: unknown; created_at: Date }>(
        `select id, task_id, kind, body, facts, created_at from manager_updates
         where clinic_id = $1 order by created_at desc, id limit 50`,
        [clinic.id],
      );
      return {
        status: 200,
        body: {
          updates: r.rows.map((u) => ({
            id: u.id,
            taskId: u.task_id,
            kind: u.kind,
            createdAt: u.created_at,
            facts: u.facts,
            body: u.body === null ? null : { modelWritten: true as const, fields: u.body },
          })),
        },
      };
    });
    return reply.status(out.status).send(out.body);
  });
}
