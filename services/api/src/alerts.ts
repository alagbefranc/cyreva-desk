/**
 * Alerts: what a device reported (through the gateway) or the connector read
 * about a Microsoft 365 account, the routes to read, dismiss and close them,
 * the clinic's care-safe allow-list, and the responder that answers an alert
 * by the fixed rule.
 *
 * An alert's detail and dedup key are untrusted. A compromised device chooses
 * them; in an account alert they hold what the tenant, or whoever took an
 * account over, wrote: a rule's name, an application's name, a place. In this
 * file they are read from the database and returned, marked, and nothing
 * else: no branch depends on them, they are never a parameter of an action,
 * and they never reach a log line or the audit log. They may hold file paths
 * and user names.
 *
 * What an alert leads to is decided from its kind and severity alone
 * (alert_response_action, migrations 0009 and 0010). The action targets the
 * device that reported the alert, or the user the alert's account is linked
 * to, and no other, and the request goes through the same decision path as
 * every other action (`requestAction` in app.ts): policy engine, autonomy,
 * blast radius, kill switch. No route here creates, approves or changes an
 * action request.
 */
import { isIP } from "node:net";
import type { FastifyBaseLogger, FastifyInstance, FastifyRequest } from "fastify";
import type pg from "pg";
import type { Caller, Principal, RequestedAction } from "./app.ts";

interface Reply {
  status: number;
  body: unknown;
}

type ClinicFn = (c: pg.PoolClient, clinic: { id: string; ai_kill_switch: boolean }) => Promise<Reply>;

export interface AlertContext {
  inClinic: (req: Caller, fn: ClinicFn, from?: pg.Pool) => Promise<Reply>;
  /** See `audited` in app.ts: decision lock if asked, then the audit lock, then fn. */
  audited: (req: Caller, fn: ClinicFn, opts?: { decisionLock?: boolean; from?: pg.Pool }) => Promise<Reply>;
  /** Per-clinic cap on alert writes in flight. */
  limited: <T>(req: FastifyRequest, fn: () => Promise<T>) => Promise<T>;
  /** `audited` under the cap for administrative changes. */
  administer: (req: FastifyRequest, fn: ClinicFn) => Promise<Reply>;
  requireKind: (req: FastifyRequest, ...kinds: Principal["kind"][]) => void;
  audit: (c: pg.ClientBase, clinicId: string, actor: string, event: string, detail: Record<string, unknown>) => Promise<void>;
  httpError: (statusCode: number, message: string) => Error;
  /** The decision path every action takes. See app.ts. */
  requestAction: (
    c: pg.ClientBase,
    clinic: { id: string; ai_kill_switch: boolean },
    who: { kind: Principal["kind"]; id: string },
    want: { action: string; targetId: string; params: Record<string, string> },
    also?: Record<string, string>,
    alertId?: string | null,
  ) => Promise<RequestedAction>;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STATUSES = ["open", "responding", "contained", "dismissed", "closed"] as const;
const SEVERITIES = ["low", "medium", "high", "critical"] as const;
/** An id that can be recorded in resolved_by or set_by; the tables hold the same pattern. */
const PRINCIPAL_ID = /^[A-Za-z0-9_.@-]{1,100}$/;
export const ALERT_REASON_MAX_CHARS = 500;
/** As alert_reason_ok (migration 0009) and a ticket body: text, with tabs and line breaks. */
const REASON_FORBIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]|\r(?!\n)/u;
/** How long an alert write waits for a row once it holds the clinic's audit lock. As for tickets. */
const ROW_LOCK_TIMEOUT_MS = 1000;

/** The principal the responder acts as. Not a person, not the AI operator, and it holds no token. */
export const DETECTION: { kind: "detection"; id: string } = { kind: "detection", id: "decoy" };
/**
 * The principal the account takeover rules act as. The policy engine and the
 * database let it ask for account.revoke_sessions and nothing else.
 */
export const DETECTION_ACCOUNT: { kind: "detection"; id: string } = { kind: "detection", id: "account" };

/** Marks a route whose rows carry what a device reported; see the error handler in app.ts. */
const config = { alertDetail: true };

// The clinic's care-safe allow-list ---------------------------------------------------------

export const ALLOW_MAX_ENTRIES = 32;
export const ALLOW_MAX_BYTES = 1024;

function ipv4ToInt(a: string): number {
  return a.split(".").reduce((n, part) => n * 256 + Number(part), 0);
}

/** An IPv6 address as a number. The caller has checked it with isIP. */
function ipv6ToBigInt(a: string): bigint {
  let text = a;
  const dot = text.lastIndexOf(":");
  if (text.includes(".")) {
    const v4 = ipv4ToInt(text.slice(dot + 1));
    text = `${text.slice(0, dot + 1)}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const [head, tail] = text.split("::") as [string, string | undefined];
  const left = head === "" ? [] : head.split(":");
  const right = tail === undefined || tail === "" ? [] : tail.split(":");
  const groups = tail === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
  return groups.reduce((n, g) => (n << 16n) | BigInt(parseInt(g, 16)), 0n);
}

/** [network, prefix length] of the IPv6 ranges that carry IPv4 (NAT64, 6to4, Teredo). */
const V6_TRANSLATION: [bigint, number][] = [
  [ipv6ToBigInt("64:ff9b::"), 96],
  [ipv6ToBigInt("64:ff9b:1::"), 48],
  [ipv6ToBigInt("2002::"), 16],
  [ipv6ToBigInt("2001::"), 32],
];

/**
 * Why one allow-list entry is not acceptable, or null. The rules are the
 * agent's (agent/allowlist.go, ParseAllowList): a host name, an IPv4 or IPv6
 * address, or a network no wider than /8 (IPv4) or /32 (IPv6). The agent
 * checks again and refuses the whole command if it disagrees.
 */
export function allowEntryProblem(entry: string): string | null {
  if (entry === "") return "empty";
  if (!/^[A-Za-z0-9.:/-]+$/.test(entry)) return "not a host name, address or network";
  const slash = entry.indexOf("/");
  const address = slash === -1 ? entry : entry.slice(0, slash);
  const family = isIP(address);
  if (slash !== -1 || family !== 0) {
    if (family === 0) return "not a valid network";
    const width = family === 4 ? 32 : 128;
    let bits = width;
    if (slash !== -1) {
      const given = entry.slice(slash + 1);
      if (!/^(0|[1-9][0-9]{0,2})$/.test(given) || Number(given) > width) return "not a valid network";
      bits = Number(given);
    }
    if (bits < (family === 4 ? 8 : 32)) return `network wider than /${family === 4 ? 8 : 32}`;
    if (family === 4) {
      const n = ipv4ToInt(address);
      if (bits < 32 && n % 2 ** (32 - bits) !== 0) return "network has host bits set";
      if (n === 0 || n >= 0xe0000000) return "unspecified, multicast, reserved or broadcast address";
      return null;
    }
    if (address.includes(".")) return "IPv4-mapped IPv6 address";
    const n = ipv6ToBigInt(address);
    if (bits < 128 && n % (1n << BigInt(128 - bits)) !== 0n) return "network has host bits set";
    if (n === 0n || n >> 120n === 0xffn) return "unspecified or multicast address";
    if (n >> 32n === 0xffffn) return "IPv4-mapped IPv6 address";
    for (const [net, len] of V6_TRANSLATION) {
      const shared = BigInt(128 - Math.min(len, bits));
      if (n >> shared === net >> shared) return "IPv4 translation prefix";
    }
    return null;
  }
  // RFC 1123 host name; the last label is not a number.
  if (entry.length > 253) return "not a host name, address or network";
  const labels = entry.split(".");
  for (const l of labels) {
    if (!/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(l)) return "not a host name, address or network";
  }
  if (/^[0-9]+$/.test(labels[labels.length - 1]!)) return "not a host name, address or network";
  return null;
}

// Rows and their JSON --------------------------------------------------------------------------

export interface AlertRow {
  id: string;
  device_id: string | null;
  account_id: string | null;
  signal_at: Date | null;
  escalation: string | null;
  correlated_alert_id: string | null;
  account_upn: string | null;
  account_name: string | null;
  account_is_admin: boolean | null;
  kind: string;
  severity: string;
  detail: Record<string, string>;
  last_detail: Record<string, string> | null;
  dedup_key: string;
  report_count: number;
  last_reported_at: Date;
  status: string;
  action_request_id: string | null;
  response_outcome: string | null;
  response_reason: string | null;
  responded_at: Date | null;
  response_result: string | null;
  response_result_at: Date | null;
  resolution_reason: string | null;
  resolved_by: string | null;
  resolved_at: Date | null;
  created_at: Date;
  updated_at: Date;
  device_isolated: boolean | null;
  operator_action: string | null;
  operator_target: string | null;
}

/**
 * device_isolated is the platform's isolation flag for the alert's device as
 * it is now. `contained` records that the device once reported its isolation
 * done; a person may have released it since.
 */
export const ALERT_COLUMNS = `id, device_id, account_id, signal_at, escalation, correlated_alert_id, kind, severity, detail, last_detail, dedup_key, report_count, last_reported_at, status,
  action_request_id, response_outcome, response_reason, responded_at, response_result, response_result_at,
  resolution_reason, resolved_by, resolved_at, created_at, updated_at,
  (select d.isolated from devices d where d.id = alerts.device_id and d.clinic_id = alerts.clinic_id) as device_isolated,
  (select a.user_principal_name from identity_accounts a where a.id = alerts.account_id and a.clinic_id = alerts.clinic_id) as account_upn,
  (select a.display_name from identity_accounts a where a.id = alerts.account_id and a.clinic_id = alerts.clinic_id) as account_name,
  (select a.is_admin from identity_accounts a where a.id = alerts.account_id and a.clinic_id = alerts.clinic_id) as account_is_admin,
  operator_alert_action(kind, severity) as operator_action,
  case when device_id is not null
       then (select alerts.device_id::text from clinic_isolation_allowlists l where l.clinic_id = alerts.clinic_id)
       else (select a.user_id::text from identity_accounts a
              where a.id = alerts.account_id and a.clinic_id = alerts.clinic_id
                and a.removed_at is null and not a.is_admin) end as operator_target`;

/**
 * An alert as the API returns it. Three members hold what the device chose
 * and are marked: `detail` (the first report's), `lastDetail` (the latest
 * repeat's; null when the alert was reported once) and `dedupKey`. So is the reason a person typed when
 * dismissing or closing. Everything else (ids, kind, severity, status, the
 * response) is set by the platform or validated against a fixed list. The
 * kind and the severity are still the device's claim: they pick the fixed
 * rule and nothing more.
 *
 * An alert is about a device (deviceId, deviceIsolated) or about a Microsoft
 * 365 account (accountId, account, isAdmin, signalAt, escalation); the other
 * group is null. `account` holds the account's sign-in name and display name
 * as the tenant's directory gave them: tenant-written text, so marked.
 * `escalation` says why an account alert was left to a person with nothing
 * requested (administrator_account, no_linked_user, account_removed).
 * `correlatedAlertId` is the other alert of the same account, of a different
 * kind, that raised this one to high (ADR 0010, "Correlation"); null otherwise.
 *
 * `operatorAction` is the one action the AI operator may request while it
 * works on this alert, with its target, or null when there is none: the
 * table gives none for this kind and severity, the alert has ended, the
 * clinic has no care-safe allow-list, or the account is an administrator's,
 * gone, or linked to no user. The platform computes it from its own rows
 * (operator_alert_action, migration 0011); nothing the device or the tenant
 * wrote is read for it. It says what may be ASKED: the request is still
 * decided by the policy engine.
 */
export function alertJson(a: AlertRow) {
  return {
    id: a.id,
    deviceId: a.device_id,
    accountId: a.account_id,
    account:
      a.account_id === null
        ? null
        : { untrusted: true as const, fields: { userPrincipalName: a.account_upn ?? "", displayName: a.account_name ?? "" } },
    isAdmin: a.account_id === null ? null : a.account_is_admin,
    signalAt: a.signal_at,
    escalation: a.escalation,
    correlatedAlertId: a.correlated_alert_id,
    operatorAction:
      a.operator_action !== null && a.operator_target !== null && ["open", "responding", "contained"].includes(a.status)
        ? { action: a.operator_action, targetId: a.operator_target }
        : null,
    kind: a.kind,
    severity: a.severity,
    status: a.status,
    deviceIsolated: a.device_isolated,
    reportCount: a.report_count,
    lastReportedAt: a.last_reported_at,
    createdAt: a.created_at,
    updatedAt: a.updated_at,
    dedupKey: { untrusted: true as const, text: a.dedup_key },
    detail: { untrusted: true as const, fields: a.detail },
    lastDetail: a.last_detail === null ? null : { untrusted: true as const, fields: a.last_detail },
    response:
      a.response_outcome === null
        ? null
        : {
            outcome: a.response_outcome,
            reason: a.response_reason,
            actionRequestId: a.action_request_id,
            respondedAt: a.responded_at,
            result: a.response_result,
            resultAt: a.response_result_at,
          },
    resolution:
      a.resolved_at === null
        ? null
        : {
            by: a.resolved_by,
            at: a.resolved_at,
            reason: { untrusted: true as const, text: a.resolution_reason ?? "" },
          },
  };
}

/** Text a device wrote, as the API returns it: marked, or null when there is none. */
export function untrustedText(text: string | null): { untrusted: true; text: string } | null {
  return text === null ? null : { untrusted: true, text };
}

/** Sorts critical first: the place of an alert's severity, for the row called `row` in the query. */
const severityRank = (row: string) => `array_position(array['critical', 'high', 'medium', 'low'], ${row}.severity)`;

const alertParams = {
  type: "object",
  required: ["clinicId", "alertId"],
  properties: { clinicId: { type: "string" }, alertId: { type: "string" } },
} as const;

export function registerAlertRoutes(app: FastifyInstance, ctx: AlertContext): void {
  const { inClinic, audited, limited, administer, requireKind, audit, httpError } = ctx;
  const actorOf = (p: Principal) => `${p.kind}:${p.id}`;
  const NOT_FOUND: Reply = { status: 404, body: { error: "alert not found" } };

  function alertId(req: FastifyRequest): string {
    const { alertId: id } = req.params as { alertId: string };
    if (!UUID.test(id)) throw httpError(404, "alert not found");
    return id;
  }

  function requireRecordable(p: Principal): void {
    if (!PRINCIPAL_ID.test(p.id)) throw httpError(403, "this token's principal id cannot be recorded");
  }

  // List ------------------------------------------------------------------------------
  // Filters are fixed values and ids. There is no search over what a device
  // reported, so none of it can end up in a URL or an access log.

  app.get(
    "/v1/clinics/:clinicId/alerts",
    {
      config,
      schema: {
        querystring: {
          type: "object",
          additionalProperties: false,
          properties: {
            status: { type: "string", enum: STATUSES },
            severity: { type: "string", enum: SEVERITIES },
            kind: { type: "string", pattern: "^[a-z][a-z0-9_.]{0,63}$" },
            deviceId: { type: "string", maxLength: 36 },
            accountId: { type: "string", maxLength: 36 },
            limit: { type: "string", pattern: "^[0-9]{1,3}$" },
            after: { type: "string", maxLength: 36 },
          },
        },
      },
    },
    async (req, reply) => {
      const f = req.query as Record<string, string | undefined>;
      if (f.after !== undefined && !UUID.test(f.after)) throw httpError(400, "after must be an alert id");
      if (f.deviceId !== undefined && !UUID.test(f.deviceId)) throw httpError(400, "deviceId must be a device id");
      if (f.accountId !== undefined && !UUID.test(f.accountId)) throw httpError(400, "accountId must be an identity account id");
      const limit = Math.min(Math.max(Number(f.limit ?? 50), 1), 100);
      const out = await inClinic(req, async (c, clinic) => {
        const where = ["clinic_id = $1"];
        const params: unknown[] = [clinic.id];
        const add = (sql: string, value: unknown) => {
          params.push(value);
          where.push(sql.replace("?", `$${params.length}`));
        };
        if (f.status) add("status = ?", f.status);
        if (f.severity) add("severity = ?", f.severity);
        if (f.kind) add("kind = ?", f.kind);
        if (f.deviceId) add("device_id = ?", f.deviceId);
        if (f.accountId) add("account_id = ?", f.accountId);
        if (f.after !== undefined) {
          const known = await c.query("select 1 from alerts where id = $1 and clinic_id = $2", [f.after, clinic.id]);
          if (known.rowCount === 0) return { status: 400, body: { error: "after is not an alert of this clinic" } };
        }
        const total = (
          await c.query<{ n: number }>(`select count(*)::int as n from alerts where ${where.join(" and ")}`, params)
        ).rows[0]!.n;
        // The most severe first, and within a severity the newest first: when
        // a list is longer than a page, what is left for the next page is the
        // oldest of the least severe, never a critical alert behind a hundred
        // low ones. The page starts after the cursor's own row as it stands
        // now, compared inside the database (its time has more digits than a
        // client could send back).
        let page = "";
        if (f.after !== undefined) {
          params.push(f.after);
          page = `and (select ${severityRank("x")} < ${severityRank("alerts")}
                         or (x.severity = alerts.severity
                             and (alerts.created_at < x.created_at
                                  or (alerts.created_at = x.created_at and alerts.id > x.id)))
                       from alerts x where x.id = $${params.length} and x.clinic_id = $1)`;
        }
        params.push(limit + 1);
        const r = await c.query<AlertRow>(
          `select ${ALERT_COLUMNS} from alerts where ${where.join(" and ")} ${page}
           order by ${severityRank("alerts")}, created_at desc, id limit $${params.length}`,
          params,
        );
        const hasMore = r.rows.length > limit;
        const rows = r.rows.slice(0, limit);
        return {
          status: 200,
          body: {
            alerts: rows.map(alertJson),
            // How many alerts match the filters in all, on every page.
            total,
            hasMore,
            // What to send as `after` for the page that follows, or null.
            nextAfter: hasMore ? rows[rows.length - 1]!.id : null,
          },
        };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Read one, with the action it led to -------------------------------------------------

  app.get("/v1/clinics/:clinicId/alerts/:alertId", { config, schema: { params: alertParams } }, async (req, reply) => {
    const id = alertId(req);
    const out = await inClinic(req, async (c, clinic) => {
      const alert = (
        await c.query<AlertRow>(`select ${ALERT_COLUMNS} from alerts where id = $1 and clinic_id = $2`, [id, clinic.id])
      ).rows[0];
      if (!alert) return NOT_FOUND;
      let action: unknown = null;
      if (alert.action_request_id) {
        // The same columns GET /actions gives for a request. resultDetail is
        // text the device wrote about its own command: marked, like the
        // alert's detail.
        const row =
          (
            await c.query<{ resultDetail: string | null }>(
              `select ar.id, ar.action, ar.target_id as "targetId", ar.requested_by as "requestedBy",
                      ar.requester_id as "requesterId", ar.outcome, ar.status, ar.reason,
                      ar.confirm_by as "confirmBy", ar.created_at as "createdAt",
                      cmd.status as "commandStatus", cmd.result_status as "resultStatus",
                      cmd.result_detail as "resultDetail", cmd.result_at as "resultAt"
               from action_requests ar
               left join lateral (
                 select k.status, k.result_status, k.result_detail, k.result_at from commands k
                 where k.action_request_id = ar.id and k.clinic_id = ar.clinic_id
                 order by k.created_at, k.id limit 1) cmd on true
               where ar.id = $1 and ar.clinic_id = $2`,
              [alert.action_request_id, clinic.id],
            )
          ).rows[0] ?? null;
        action = row && { ...row, resultDetail: untrustedText(row.resultDetail) };
      }
      return { status: 200, body: { alert: alertJson(alert), action } };
    });
    return reply.status(out.status).send(out.body);
  });

  // Dismiss or close, with a reason --------------------------------------------------------
  // A person's decision: a manager or a technician. The AI operator may read
  // alerts and may not end them. It reads their detail, which is text an
  // attacker can write, and ending an alert is what that attacker would ask for.
  // Ending an alert does not withdraw an isolation that is already queued.

  for (const [verb, to, event] of [
    ["dismiss", "dismissed", "alert.dismissed"],
    ["close", "closed", "alert.closed"],
  ] as const) {
    app.post(
      `/v1/clinics/:clinicId/alerts/:alertId/${verb}`,
      {
        config,
        schema: {
          params: alertParams,
          body: {
            type: "object",
            required: ["reason"],
            additionalProperties: false,
            properties: { reason: { type: "string", minLength: 1, maxLength: ALERT_REASON_MAX_CHARS * 2 } },
          },
        },
      },
      async (req, reply) => {
        requireKind(req, "manager", "technician");
        const id = alertId(req);
        const p = req.principal;
        requireRecordable(p);
        const { reason } = req.body as { reason: string };
        if (!reason.isWellFormed() || REASON_FORBIDDEN.test(reason) || [...reason].length > ALERT_REASON_MAX_CHARS) {
          throw httpError(400, `reason must be at most ${ALERT_REASON_MAX_CHARS} characters of text without control characters`);
        }
        const run = () =>
          limited(req, () =>
            audited(req, async (c, clinic) => {
              await c.query(`set local lock_timeout = '${ROW_LOCK_TIMEOUT_MS}ms'`);
              const before = (
                await c.query<AlertRow>(
                  `select ${ALERT_COLUMNS} from alerts where id = $1 and clinic_id = $2 for update`,
                  [id, clinic.id],
                )
              ).rows[0];
              if (!before) return NOT_FOUND;
              const ok = (
                await c.query<{ ok: boolean }>("select alert_transition_allowed($1, $2) as ok", [before.status, to])
              ).rows[0]!.ok;
              if (!ok) {
                return { status: 409, body: { error: `an alert that is ${before.status} cannot be ${to}` } };
              }
              const after = (
                await c.query<AlertRow>(
                  `update alerts set status = $2, resolution_reason = $3, resolved_by = $4 where id = $1
                   returning ${ALERT_COLUMNS}`,
                  [id, to, reason, actorOf(p)],
                )
              ).rows[0]!;
              // The reason is a person's text: its length, not its words.
              await audit(c, clinic.id, actorOf(p), event, {
                alert_id: id,
                ...(before.account_id === null ? { device_id: before.device_id } : { account_id: before.account_id }),
                kind: before.kind,
                severity: before.severity,
                from: before.status,
                to,
                reason_chars: [...reason].length,
                action_request_id: before.action_request_id,
              });
              return { status: 200, body: { alert: alertJson(after) } };
            }),
          );
        let out: Reply;
        try {
          out = await run();
        } catch (err) {
          const code = (err as { code?: string }).code;
          if (code === "CY020") throw httpError(409, "status change not allowed");
          if (code === "CY024") throw httpError(403, "this token's principal cannot dismiss or close an alert");
          throw err;
        }
        return reply.status(out.status).send(out.body);
      },
    );
  }

  // Where the reading of the clinic's Microsoft 365 tenant stands ---------------------------------
  // States and times only: which of the four readings can be made, when each
  // was last made and is due again, how far sign-ins are read, and what was
  // NOT read (a stretch of sign-ins skipped after a long outage, mailboxes
  // whose rule list is longer than a reading). Nothing that was read.

  app.get("/v1/clinics/:clinicId/account-detection", async (req, reply) => {
    const out = await inClinic(req, async (c, clinic) => {
      const row = (
        await c.query<{
          signins_state: string;
          risk_state: string;
          rules_state: string;
          grants_state: string;
          signins_failures: number;
          risk_failures: number;
          rules_failures: number;
          grants_failures: number;
          signins_next_at: Date;
          risk_next_at: Date;
          rules_next_at: Date;
          grants_next_at: Date;
          signins_error: string | null;
          risk_error: string | null;
          rules_error: string | null;
          grants_error: string | null;
          signins_start: Date;
          signins_after: Date;
          signins_caught_up: boolean;
          signins_gap_from: Date | null;
          signins_gap_to: Date | null;
          signins_gap_at: Date | null;
          rules_partial: number;
          grants_baselined_at: Date | null;
          last_poll_at: Date | null;
          next_poll_at: Date;
          failures: number;
          last_error: string | null;
        }>(
          `select k.signins_state, k.risk_state, k.rules_state, k.grants_state,
                  k.signins_failures, k.risk_failures, k.rules_failures, k.grants_failures,
                  k.signins_next_at, k.risk_next_at, k.rules_next_at, k.grants_next_at,
                  k.signins_error, k.risk_error, k.rules_error, k.grants_error,
                  k.signins_start, k.signins_after, k.signins_caught_up,
                  k.signins_gap_from, k.signins_gap_to, k.signins_gap_at, k.rules_partial,
                  k.grants_baselined_at, k.last_poll_at, k.next_poll_at, k.failures, k.last_error
           from account_signal_cursors k
           join integrations i on i.id = k.integration_id and i.clinic_id = k.clinic_id
           where k.clinic_id = $1 and i.kind = 'microsoft365' and i.status in ('connected', 'error')
             and i.tenant_id = k.tenant_id`,
          [clinic.id],
        )
      ).rows[0];
      if (!row) return { status: 200, body: { monitored: false } };
      // Each reading's own schedule. The errors are written by the connector's
      // own code: a status and Graph's short error code.
      const reading = (failures: number, nextAt: Date, error: string | null) => ({ failures, nextAt, lastError: error });
      return {
        status: 200,
        body: {
          monitored: true,
          signals: {
            signIns: row.signins_state,
            signInRisk: row.risk_state,
            inboxRules: row.rules_state,
            appConsents: row.grants_state,
          },
          readings: {
            signIns: reading(row.signins_failures, row.signins_next_at, row.signins_error),
            signInRisk: reading(row.risk_failures, row.risk_next_at, row.risk_error),
            inboxRules: reading(row.rules_failures, row.rules_next_at, row.rules_error),
            appConsents: reading(row.grants_failures, row.grants_next_at, row.grants_error),
          },
          monitoredSince: row.signins_start,
          signInsReadTo: row.signins_after,
          signInsCaughtUp: row.signins_caught_up,
          // The last stretch of sign-ins that was never read (an outage longer than is read back), or null.
          signInsGap:
            row.signins_gap_from === null
              ? null
              : { from: row.signins_gap_from, to: row.signins_gap_to, recordedAt: row.signins_gap_at },
          // Mailboxes with more rules than one reading gets through: their later rules are not looked at.
          inboxRulesPartialMailboxes: row.rules_partial,
          appConsentsBaselinedAt: row.grants_baselined_at,
          lastPollAt: row.last_poll_at,
          nextPollAt: row.next_poll_at,
          // A poll that could store nothing at all (no token, the administrators unreadable).
          failures: row.failures,
          lastError: row.last_error,
        },
      };
    });
    return reply.status(out.status).send(out.body);
  });

  // The clinic's care-safe allow-list ---------------------------------------------------------
  // What an isolated device of this clinic may still reach. The responder
  // sends it as the "allow" parameter of the isolation it requests, and makes
  // no request at all for a clinic where nobody has set one.

  app.get("/v1/clinics/:clinicId/isolation-allow-list", async (req, reply) => {
    const out = await inClinic(req, async (c, clinic) => {
      const row = (
        await c.query<{ allow: string; set_by: string; set_at: Date; version: number }>(
          "select allow, set_by, set_at, version from clinic_isolation_allowlists where clinic_id = $1",
          [clinic.id],
        )
      ).rows[0];
      // `version` counts the changes: 0 while nobody has set a list, 1 for
      // the first, one more for each after it. A save sends it back as
      // `basedOnVersion`.
      if (!row) return { status: 200, body: { set: false, allow: [], setBy: null, setAt: null, version: 0 } };
      return {
        status: 200,
        body: {
          set: true,
          allow: row.allow === "" ? [] : row.allow.split(","),
          setBy: row.set_by,
          setAt: row.set_at,
          version: row.version,
        },
      };
    });
    return reply.status(out.status).send(out.body);
  });

  app.put(
    "/v1/clinics/:clinicId/isolation-allow-list",
    {
      schema: {
        body: {
          type: "object",
          required: ["allow"],
          additionalProperties: false,
          properties: {
            allow: { type: "array", maxItems: ALLOW_MAX_ENTRIES, items: { type: "string", maxLength: 253 } },
            // The `version` the edit started from (GET). With it, a save is
            // refused when the list has changed since; without it the save
            // replaces whatever is there.
            basedOnVersion: { type: "integer", minimum: 0 },
          },
        },
      },
    },
    async (req, reply) => {
      // Like autonomy and the kill switch, not open to the AI operator: it
      // would be choosing what its own isolations leave reachable.
      requireKind(req, "technician", "manager");
      const p = req.principal;
      requireRecordable(p);
      const { basedOnVersion } = req.body as { basedOnVersion?: number };
      const entries = (req.body as { allow: string[] }).allow.map((e) => e.trim().toLowerCase());
      entries.forEach((entry, i) => {
        const problem = allowEntryProblem(entry);
        // The entry itself is not echoed.
        if (problem) throw httpError(400, `allow entry ${i + 1}: ${problem}`);
      });
      const allow = [...new Set(entries)].join(",");
      if (Buffer.byteLength(allow) > ALLOW_MAX_BYTES) throw httpError(400, `the list must fit in ${ALLOW_MAX_BYTES} bytes`);
      const out = await administer(req, async (c, clinic) => {
        // Under the clinic's audit lock (administer), which every change of
        // the list holds: the version read here is the one this save
        // replaces. The row lock is the one the update takes anyway.
        const current =
          (
            await c.query<{ version: number }>(
              "select version from clinic_isolation_allowlists where clinic_id = $1 for update",
              [clinic.id],
            )
          ).rows[0]?.version ?? 0;
        if (basedOnVersion !== undefined && basedOnVersion !== current) {
          // Someone else saved in between. Nothing is written; the caller
          // reads the list again and shows what changed.
          return {
            status: 409,
            body: { error: "the allow-list has changed since it was read", code: "allow_list_changed", version: current },
          };
        }
        // The database counts the version (migration 0013).
        const saved = (
          await c.query<{ version: number; set_by: string; set_at: Date }>(
            `insert into clinic_isolation_allowlists (clinic_id, allow, set_by) values ($1, $2, $3)
             on conflict (clinic_id) do update set allow = excluded.allow, set_by = excluded.set_by, set_at = now()
             returning version, set_by, set_at`,
            [clinic.id, allow, actorOf(p)],
          )
        ).rows[0]!;
        await audit(c, clinic.id, actorOf(p), "isolation_allowlist.changed", {
          entries: allow === "" ? 0 : allow.split(",").length,
          allow,
          version: saved.version,
        });
        return {
          status: 200,
          body: {
            set: true,
            allow: allow === "" ? [] : allow.split(","),
            setBy: saved.set_by,
            setAt: saved.set_at,
            version: saved.version,
          },
        };
      });
      return reply.status(out.status).send(out.body);
    },
  );
}

// The responder ---------------------------------------------------------------------------------

export interface ResponderOptions {
  /**
   * Connections for the responder's own work, apart from the handler pool, so
   * that requests and responses do not wait for each other. Without it the
   * responder uses the handler pool and takes its clinic's turn there.
   * It should hold maxClinics + 1 connections.
   */
  pool?: pg.Pool;
  /** Pause between two passes of `start`. Default 1000 ms. */
  intervalMs?: number;
  /** How many clinics are answered at the same time. Default 4. */
  maxClinics?: number;
  /** How many alerts of one clinic are answered in one pass. Default 20. */
  alertsPerClinic?: number;
  /** How long a clinic is left alone after a failed attempt; doubles up to a minute. Default 2000 ms. */
  backoffMs?: number;
}

/** What one alert's turn came to. Ids and fixed words only. */
export interface AlertResponse {
  clinicId: string;
  alertId: string;
  /** The recorded outcome, or "skipped": another responder got there first, or nothing was due. */
  outcome: string;
  actionRequestId: string | null;
  /** True when this turn queued an isolate command. */
  queued: boolean;
}

export interface ResponderPass {
  /** Clinics that had an alert waiting. */
  clinics: string[];
  responses: AlertResponse[];
  /** Clinics whose turn failed (busy, lock wait) and will be tried again after a pause. */
  failed: { clinicId: string; code: string }[];
  /** Clinics not started in this pass: still running from an earlier one, backing off, or over maxClinics. */
  deferred: string[];
}

export interface AlertResponder {
  /** One pass, awaited to its end: every clinic it started has finished. */
  runOnce(): Promise<ResponderPass>;
  /** Passes every intervalMs until `stop`. A pass does not wait for a clinic that is stuck. */
  start(): void;
  stop(): void;
}

interface ResponderDeps {
  log: FastifyBaseLogger;
  /** Where the list of clinics is read. */
  listPool: pg.Pool;
  checkout: (from: pg.Pool) => Promise<{ client: pg.PoolClient; done: () => void }>;
  options: ResponderOptions;
}

const JOINED_UNDER_WAY = "this device is already being isolated for an earlier alert";
const JOINED_ISOLATED = "this device is already isolated for an earlier alert";
const NO_ALLOW_LIST = "the clinic has no care-safe allow-list on record: no isolation was requested";
const REVOKE_UNDER_WAY = "this account's sessions are already being revoked for an earlier alert";
const REVOKE_DONE = "this account's sessions were revoked for an earlier alert, after this alert's signal";
const ESCALATED = {
  administrator_account:
    "the account holds a privileged directory role: nothing is done to an administrator's account automatically",
  no_linked_user: "the account is not linked to a user of the clinic: no action can be requested for it",
  account_removed: "the account is no longer in the clinic's directory: no action was requested",
} as const;

/**
 * Answers open alerts by the fixed rule.
 *
 * At most once per alert. An alert's turn is one transaction under its
 * clinic's decision lock and audit lock. It locks the alert row, checks that
 * the alert is still open and has no response, decides, and writes the
 * response to the alert in that same transaction. A second responder (another
 * API process, or one restarted in the middle) waits for the lock and then
 * finds the response there. The database refuses a second response on its
 * own as well (CY021), which would roll back the request and its command.
 *
 * At most one isolation in place per device. While an isolation requested
 * for an earlier alert of the same device is under way, or done with the
 * device still isolated, a further alert joins it instead of asking again,
 * provided that isolation will stay in place. If a release of the device is
 * on its way (a person asked for it), the alert does not join: it gets a
 * fresh request, decided like any other, whose command the device receives
 * after the release. And the blast radius counts devices, not requests. So a
 * device that sends alert after alert takes one of its clinic's five places
 * an hour, its own.
 *
 * One clinic cannot hold up the others. Clinics are answered side by side,
 * each in its own transactions with the API's lock and statement timeouts. A
 * clinic whose audit lock is stuck fails its turn after the lock timeout and
 * is left alone for a growing pause; meanwhile it takes one of maxClinics
 * places for as long as one lock wait.
 */
export function createAlertResponder(ctx: AlertContext, deps: ResponderDeps): AlertResponder {
  const { inClinic, audited, audit, requestAction } = ctx;
  const { log, options } = deps;
  const intervalMs = options.intervalMs ?? 1000;
  const maxClinics = Math.max(1, options.maxClinics ?? 4);
  const alertsPerClinic = Math.max(1, options.alertsPerClinic ?? 20);
  const backoffMs = options.backoffMs ?? 2000;
  const inFlight = new Set<string>();
  const backoff = new Map<string, { until: number; failures: number }>();
  let timer: NodeJS.Timeout | undefined;
  let passing = false;

  /** The responder is its own caller: detection, in one clinic. */
  const callerFor = (clinicId: string): Caller =>
    ({
      principal: { kind: DETECTION.kind, id: DETECTION.id, providerId: null, clinicId },
      params: { clinicId },
      log,
    }) as Caller;

  async function waitingClinics(): Promise<string[]> {
    const { client, done } = await deps.checkout(deps.listPool);
    try {
      await client.query("begin; set local role cyreva_app; set local statement_timeout = '5000ms'");
      const r = await client.query<{ clinic_id: string }>("select clinic_id from alert_response_clinics($1)", [200]);
      await client.query("commit");
      return r.rows.map((x) => x.clinic_id);
    } catch (err) {
      await client.query("rollback").catch(() => {});
      throw err;
    } finally {
      done();
    }
  }

  /** One alert's turn. */
  async function respond(clinicId: string, id: string): Promise<AlertResponse> {
    const skipped: AlertResponse = { clinicId, alertId: id, outcome: "skipped", actionRequestId: null, queued: false };
    let result = skipped;
    await audited(
      callerFor(clinicId),
      async (c, clinic) => {
        result = skipped; // the transaction may be run again after a deadlock
        // Row order as everywhere: the clinic row first (a decision reads it FOR SHARE anyway).
        await c.query("select 1 from clinics where id = $1 for share", [clinic.id]);
        const alert = (
          await c.query<{
            device_id: string | null;
            account_id: string | null;
            kind: string;
            severity: string;
            status: string;
            response_outcome: string | null;
            action: string | null;
          }>(
            `select device_id::text as device_id, account_id::text as account_id, kind, severity, status, response_outcome,
                    alert_response_action(kind, severity) as action
             from alerts where id = $1 and clinic_id = $2 for update`,
            [id, clinic.id],
          )
        ).rows[0];
        // Answered meanwhile, ended by a person, or nothing is due: leave it.
        if (!alert || alert.status !== "open" || alert.response_outcome !== null || alert.action === null) {
          return { status: 200, body: null };
        }
        const who = alert.account_id === null ? DETECTION : DETECTION_ACCOUNT;

        const record = async (
          outcome: string,
          reason: string,
          actionRequestId: string | null,
          status: "open" | "responding" | "contained",
          queued: boolean,
          escalation: keyof typeof ESCALATED | null = null,
        ) => {
          await c.query(
            `update alerts set action_request_id = $2, response_outcome = $3, response_reason = $4, status = $5
             where id = $1`,
            [id, actionRequestId, outcome, reason, status],
          );
          await audit(c, clinic.id, `${who.kind}:${who.id}`, "alert.response", {
            alert_id: id,
            ...(alert.account_id === null ? { device_id: alert.device_id } : { account_id: alert.account_id }),
            kind: alert.kind,
            severity: alert.severity,
            outcome,
            reason,
            action_request_id: actionRequestId,
            status,
            queued,
            ...(escalation === null ? {} : { escalation }),
          });
          result = { clinicId, alertId: id, outcome, actionRequestId, queued };
        };

        if (alert.account_id !== null) {
          // The rule names one action for an account alert, and this is the
          // only place that asks for it.
          if (alert.action !== "account.revoke_sessions") return { status: 200, body: null };
          await respondAccount(c, clinic, id, alert.account_id, record);
          return { status: 200, body: null };
        }
        if (alert.action !== "device.isolate" || alert.device_id === null) return { status: 200, body: null };
        // The target is the device that reported the alert. It is read from
        // the alert's own row, never from anything the device wrote.
        const deviceId = alert.device_id;

        // A release of this device that is on its way (queued, sent or
        // delivered, no result yet) lifts whatever isolation comes before it
        // in the queue. The gateway hands commands over oldest first, by
        // created_at, which the API sets from the clock while the decision
        // holds this clinic's decision lock (queueCommand). This turn holds
        // that lock now, so every release it can see is stamped earlier than
        // the isolate it may queue below, and one it cannot see yet (its
        // transaction is waiting for the lock) will be stamped later and is
        // a decision made after this one.
        const releases = (
          await c.query<{ pending: boolean; not_before_us: boolean }>(
            `select count(*) > 0 as pending, coalesce(max(k.created_at) >= clock_timestamp(), false) as not_before_us
             from commands k
             where k.clinic_id = $1 and k.target_kind = 'device' and k.target_id = $2
               and k.action = 'device.release'
               and k.status in ('queued', 'sent', 'delivered') and k.result_status is null`,
            [clinic.id, deviceId],
          )
        ).rows[0]!;
        if (releases.not_before_us) {
          // A release stamped ahead of the clock: the lock order above
          // rules it out, so the clock was set back or the row was not
          // written by this API. An isolate queued now would be handed over
          // BEFORE it and then lifted by it. Nothing is written: the alert
          // stays as it is and a later pass takes it.
          return { status: 200, body: null };
        }

        // One isolation per device: is one under way, or done and still in
        // place, requested by detection or by the AI operator (which may
        // have answered this alert, or another of this device, at medium)?
        // An alert joins only an isolation that will stay in place:
        //   - one under way, if no release waits behind it in the queue;
        //   - one that is done, if the device is isolated and no release is
        //     on its way at all.
        // Otherwise it gets a fresh request below, through the same decision
        // path, whose command is queued behind the release.
        const earlier = (
          await c.query<{
            id: string;
            status: string;
            command_status: string | null;
            result: string | null;
            isolated: boolean;
            release_behind: boolean;
          }>(
            `select ar.id, ar.status, cmd.status as command_status, cmd.result_status as result, d.isolated,
                    exists (
                      select from commands r
                      where r.clinic_id = ar.clinic_id and r.target_kind = 'device' and r.target_id = ar.target_id
                        and r.action = 'device.release'
                        and r.status in ('queued', 'sent', 'delivered') and r.result_status is null
                        and (cmd.created_at is null or (r.created_at, r.id) > (cmd.created_at, cmd.id))
                    ) as release_behind
             from action_requests ar
             join devices d on d.clinic_id = ar.clinic_id and d.id::text = ar.target_id
             left join lateral (
               select k.id, k.created_at, k.status, k.result_status from commands k
               where k.action_request_id = ar.id and k.clinic_id = ar.clinic_id
               order by k.created_at, k.id limit 1) cmd on true
             where ar.clinic_id = $1 and ar.requested_by in ('detection', 'ai_operator') and ar.action = 'device.isolate'
               and ar.target_id = $2 and ar.status in ('dispatched', 'completed')
             order by ar.created_at desc, ar.id desc limit 1`,
            [clinic.id, deviceId],
          )
        ).rows[0];
        if (
          earlier &&
          earlier.status === "dispatched" &&
          earlier.result === null &&
          earlier.command_status !== "cancelled" &&
          !earlier.release_behind
        ) {
          await record("joined", JOINED_UNDER_WAY, earlier.id, "responding", false);
          return { status: 200, body: null };
        }
        if (
          earlier &&
          earlier.status === "completed" &&
          earlier.result === "succeeded" &&
          earlier.isolated &&
          !releases.pending
        ) {
          await record("joined", JOINED_ISOLATED, earlier.id, "contained", false);
          return { status: 200, body: null };
        }

        // Care-safe or not at all: without the clinic's allow-list an
        // isolation would cut the device off from the EHR as well.
        const list = (
          await c.query<{ allow: string }>("select allow from clinic_isolation_allowlists where clinic_id = $1", [clinic.id])
        ).rows[0];
        if (!list) {
          await record("not_requested", NO_ALLOW_LIST, null, "open", false);
          return { status: 200, body: null };
        }

        // The same path as POST /actions, as "detection".
        const r = await requestAction(
          c,
          clinic,
          DETECTION,
          { action: "device.isolate", targetId: deviceId, params: list.allow === "" ? {} : { allow: list.allow } },
          { alert_id: id },
        );
        if (!r.found) throw new Error("the alert's device is not in its clinic");
        const queued = r.status === "dispatched";
        await record(r.decision.outcome, r.decision.reason, r.id, queued ? "responding" : "open", queued);
        return { status: 200, body: null };
      },
      { decisionLock: true, ...(options.pool ? { from: options.pool } : {}) },
    );
    return result;
  }

  /**
   * An account alert's turn, inside `respond`'s transaction and locks.
   *
   * The target is the clinic user the alert's account is linked to, read
   * from the platform's own rows (the alert's account_id, the sync's link),
   * never from anything in the alert's detail. The one action asked for is
   * account.revoke_sessions; an account is never locked from here.
   *
   * Never an administrator's account: the alert is recorded as escalated,
   * stays open for a person, and no request is made, so an alert, true or
   * forged, cannot be used to work against the people who could repair the
   * clinic's tenant. The same holds for an account no user is linked to (an
   * account action targets a user) and for one that has left the directory.
   * The database refuses to tie an alert to a revocation of such an account
   * as well (alerts_before_update, migration 0010).
   *
   * One revocation per incident: while a revocation requested for an
   * earlier alert of the same account (by detection, or by the AI operator
   * for any alert of the account) is queued and not yet started, or was
   * started (or done) late enough after this alert's signal to cover it
   * (account_revocation_covers), this alert joins it. A revocation is a
   * moment, not a state: a sign-in after it is not covered, and gets a fresh
   * request.
   */
  async function respondAccount(
    c: pg.PoolClient,
    clinic: { id: string; ai_kill_switch: boolean },
    id: string,
    accountId: string,
    record: (
      outcome: string,
      reason: string,
      actionRequestId: string | null,
      status: "open" | "responding" | "contained",
      queued: boolean,
      escalation?: keyof typeof ESCALATED | null,
    ) => Promise<void>,
  ): Promise<void> {
    const account = (
      await c.query<{ user_id: string | null; is_admin: boolean; removed: boolean }>(
        `select user_id::text as user_id, is_admin, removed_at is not null as removed
         from identity_accounts where id = $1 and clinic_id = $2`,
        [accountId, clinic.id],
      )
    ).rows[0];
    const escalation: keyof typeof ESCALATED | null =
      !account || account.removed
        ? "account_removed"
        : account.is_admin
          ? "administrator_account"
          : account.user_id === null
            ? "no_linked_user"
            : null;
    if (escalation !== null) {
      await record("not_requested", ESCALATED[escalation], null, "open", false, escalation);
      return;
    }
    const userId = account!.user_id!;

    const earlier = (
      await c.query<{ id: string; status: string; command_status: string | null; result: string | null; covers: boolean }>(
        `select ar.id, ar.status, cmd.status as command_status, cmd.result_status as result,
                case when cmd.started_at is null then cmd.result_status is null
                     else account_revocation_covers(this.signal_at, cmd.started_at) end as covers
         from alerts this
         join action_requests ar on ar.clinic_id = this.clinic_id
         left join lateral (
           select k.status, k.result_status, k.started_at from commands k
           where k.action_request_id = ar.id and k.clinic_id = ar.clinic_id and k.target_kind = 'account'
           order by k.created_at, k.id limit 1) cmd on true
         where this.id = $1 and this.clinic_id = $2
           and ar.action = 'account.revoke_sessions'
           and ar.target_id = $3 and ar.status in ('dispatched', 'completed')
           -- Detection's own, for an earlier alert of this account; or the AI
           -- operator's, for any alert of this account, this one included
           -- (it answered at medium, and the alert has risen since).
           and ((ar.requested_by = 'detection' and exists (
                   select from alerts a2
                   where a2.clinic_id = this.clinic_id and a2.account_id = this.account_id and a2.id <> this.id
                     and a2.action_request_id = ar.id))
                or (ar.requested_by = 'ai_operator' and exists (
                   select from alerts a3
                   where a3.clinic_id = this.clinic_id and a3.id = ar.alert_id and a3.account_id = this.account_id)))
         order by ar.created_at desc, ar.id desc limit 1`,
        [id, clinic.id, userId],
      )
    ).rows[0];
    if (earlier && earlier.covers && earlier.status === "dispatched" && earlier.result === null && earlier.command_status !== null && earlier.command_status !== "cancelled") {
      await record("joined", REVOKE_UNDER_WAY, earlier.id, "responding", false);
      return;
    }
    if (earlier && earlier.covers && earlier.status === "completed" && earlier.result === "succeeded") {
      await record("joined", REVOKE_DONE, earlier.id, "contained", false);
      return;
    }

    // The same path as POST /actions, as "detection:account".
    const r = await requestAction(
      c,
      clinic,
      DETECTION_ACCOUNT,
      { action: "account.revoke_sessions", targetId: userId, params: {} },
      { alert_id: id },
    );
    if (!r.found) throw new Error("the alert's account is not linked to a user of its clinic");
    const queued = r.status === "dispatched";
    await record(r.decision.outcome, r.decision.reason, r.id, queued ? "responding" : "open", queued);
  }

  async function respondClinic(clinicId: string): Promise<AlertResponse[]> {
    let ids: string[] = [];
    await inClinic(
      callerFor(clinicId),
      async (c, clinic) => {
        const r = await c.query<{ id: string }>(
          `select id from alerts
           where clinic_id = $1 and status = 'open' and response_outcome is null
             and alert_response_action(kind, severity) is not null
           order by created_at, id limit $2`,
          [clinic.id, alertsPerClinic],
        );
        ids = r.rows.map((x) => x.id);
        return { status: 200, body: null };
      },
      options.pool,
    );
    const out: AlertResponse[] = [];
    for (const id of ids) out.push(await respond(clinicId, id));
    return out;
  }

  /** Starts the clinics that are due and returns without waiting for them. */
  async function pass(): Promise<{ summary: ResponderPass; running: Promise<void>[] }> {
    const summary: ResponderPass = { clinics: [], responses: [], failed: [], deferred: [] };
    const running: Promise<void>[] = [];
    summary.clinics = await waitingClinics();
    const now = Date.now();
    for (const clinicId of summary.clinics) {
      const b = backoff.get(clinicId);
      if (inFlight.has(clinicId) || (b && b.until > now) || inFlight.size >= maxClinics) {
        summary.deferred.push(clinicId);
        continue;
      }
      inFlight.add(clinicId);
      running.push(
        respondClinic(clinicId)
          .then((responses) => {
            backoff.delete(clinicId);
            summary.responses.push(...responses);
            for (const r of responses) {
              if (r.outcome !== "skipped") {
                // Ids and the fixed outcome. Never anything the device wrote.
                log.info(
                  { clinicId, alertId: r.alertId, outcome: r.outcome, actionRequestId: r.actionRequestId, queued: r.queued },
                  "alert answered",
                );
              }
            }
          })
          .catch((err: { code?: string; statusCode?: number; name?: string }) => {
            const failures = (backoff.get(clinicId)?.failures ?? 0) + 1;
            backoff.set(clinicId, { until: Date.now() + Math.min(60_000, backoffMs * 2 ** (failures - 1)), failures });
            const code = err.code ?? (err.statusCode ? String(err.statusCode) : (err.name ?? "error"));
            summary.failed.push({ clinicId, code });
            // The error's code only: a database error can quote the row it failed on.
            log.warn({ clinicId, code, failures }, "alert response failed; the clinic is tried again after a pause");
          })
          .finally(() => inFlight.delete(clinicId)),
      );
    }
    return { summary, running };
  }

  return {
    async runOnce() {
      const { summary, running } = await pass();
      await Promise.all(running);
      return summary;
    },
    start() {
      if (timer) return;
      timer = setInterval(() => {
        if (passing) return;
        passing = true;
        pass()
          .catch((err: { code?: string; name?: string }) => {
            log.warn({ code: err.code ?? err.name ?? "error" }, "alert responder could not read its list");
          })
          .finally(() => {
            passing = false;
          });
      }, intervalMs);
      timer.unref();
    },
    stop() {
      if (timer) clearInterval(timer);
      timer = undefined;
    },
  };
}
