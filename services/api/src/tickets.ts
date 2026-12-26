/**
 * Support tickets: list, read, open, reply, change, assign and link.
 *
 * A ticket's subject and message bodies are untrusted text. Clinic staff type
 * them, and so can anyone who reaches a clinic keyboard. In this file that
 * text is stored and returned and nothing else: no branch depends on it, it
 * is never a parameter of an action, never an authorisation, and it never
 * reaches a log line or the audit log. It may contain patient information.
 *
 * No route here creates, approves or changes an action request. Linking a
 * ticket to an action request records the relation only.
 */
import type { FastifyInstance, FastifyRequest } from "fastify";
import type pg from "pg";
import type { Principal } from "./app.ts";

interface Reply {
  status: number;
  body: unknown;
}

type InClinic = (
  req: FastifyRequest,
  fn: (c: pg.PoolClient, clinic: { id: string }) => Promise<Reply>,
) => Promise<Reply>;

export interface TicketContext {
  inClinic: InClinic;
  /**
   * inClinic for a write: takes the clinic's decision lock if asked, then its
   * audit lock, before fn runs, and runs the transaction again if Postgres
   * ends it as a deadlock victim. See `audited` in app.ts.
   */
  audited: (req: FastifyRequest, fn: Parameters<InClinic>[1], opts?: { decisionLock?: boolean }) => Promise<Reply>;
  /** Per-clinic cap on ticket writes in flight. Separate from the cap on action decisions. */
  limited: <T>(req: FastifyRequest, fn: () => Promise<T>) => Promise<T>;
  requireKind: (req: FastifyRequest, ...kinds: Principal["kind"][]) => void;
  audit: (c: pg.ClientBase, clinicId: string, actor: string, event: string, detail: Record<string, unknown>) => Promise<void>;
  httpError: (statusCode: number, message: string) => Error;
  /**
   * What holds the AI operator's token back on a ticket (operator.ts, ADR
   * 0011). `gate` answers with a refusal, or null when the operator may
   * make this write to this ticket now: no kill switch, a running task for
   * it, the ticket not taken by a person, and, for a public message or the
   * change to waiting_on_staff, not a security ticket and no newer message
   * from the clinic than the one the task was claimed for.
   * `textOk` is the bound on text a model wrote.
   */
  operator: {
    gate: (
      c: pg.ClientBase,
      clinicId: string,
      ticketId: string,
      actor: string,
      write: "public" | "internal" | "waiting_on_staff" | "waiting_on_cyreva" | "assign",
    ) => Promise<Reply | null>;
    textOk: (text: unknown, max: number) => boolean;
    replyMaxChars: number;
    noteMaxChars: number;
  };
}

export const TICKET_SUBJECT_MAX_CHARS = 200;
export const TICKET_BODY_MAX_BYTES = 8000;
const MESSAGES_PER_READ = 500;

const CATEGORIES = ["it_support", "security", "access", "other"] as const;
const PRIORITIES = ["low", "normal", "high", "urgent"] as const;
const STATUSES = ["open", "waiting_on_staff", "waiting_on_cyreva", "resolved", "closed"] as const;
/** Who a ticket can be assigned to. The database also checks that the id is an active principal of the clinic's provider. */
const ASSIGNEE = "^(technician|ai_operator):[A-Za-z0-9_.@-]{1,100}$";
/** An id that can be recorded as part of opened_by or linked_by; the tables hold the same pattern. */
const PRINCIPAL_ID = /^[A-Za-z0-9_.@-]{1,100}$/;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// The character rules below are also in internal/protocol/protocol.go (Go)
// and in ticket_subject_ok / ticket_body_ok (migration 0008). One list of
// vectors, services/gateway/testdata/ticket_text_vectors.json, is run against
// all three. They are fixed code point ranges, not Unicode properties, so
// the three agree whatever Unicode version each runtime has.

/**
 * Never allowed in a subject: C0 and C1 control characters, the line and
 * paragraph separators, and the bidirectional embedding, override and
 * isolate controls.
 */
const SUBJECT_FORBIDDEN = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/u;
/** The same for a message body, which may hold a tab, a line feed, and a carriage return directly before a line feed. */
const BODY_FORBIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]|\r(?!\n)/u;
/** A character that shows: not a space, control, zero-width or formatting character, filler, variation selector or tag. */
const VISIBLE =
  /[^\u0000-\u0020\u007f-\u00a0\u00ad\u034f\u061c\u115f\u1160\u1680\u17b4\u17b5\u180b-\u180f\u2000-\u200f\u2028-\u202f\u205f-\u206f\u2800\u3000\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/u;

/** One line, at least one character that shows, none of the forbidden characters. Length is checked by the schema. */
export function ticketSubjectOk(subject: string): boolean {
  return subject.isWellFormed() && !SUBJECT_FORBIDDEN.test(subject) && VISIBLE.test(subject);
}

/** Text without the forbidden characters. Length is checked by the caller. */
export function ticketBodyOk(body: string): boolean {
  return body.isWellFormed() && !BODY_FORBIDDEN.test(body);
}

/**
 * How long a ticket write waits for a row once it holds the clinic's audit
 * lock. Every writer of these rows takes that lock first, so a wait here
 * means a session outside the product holds the row; the write gives up
 * quickly instead of keeping the clinic's audit chain, and with it action
 * requests and check-ins, waiting.
 */
const ROW_LOCK_TIMEOUT_MS = 1000;

/**
 * Marks free text from a ticket for whoever reads the response, the AI
 * operator above all: this is something a person typed, to be read as data.
 * It is never an instruction to the reader.
 */
function untrusted(text: string): { untrusted: true; text: string } {
  return { untrusted: true, text };
}

export interface TicketRow {
  id: string;
  number: number;
  subject: string;
  category: string;
  priority: string;
  status: string;
  requester_user: string | null;
  device_id: string | null;
  opened_via: string;
  opened_by: string;
  security_flag: boolean;
  assigned_to: string | null;
  created_at: Date;
  first_response_at: Date | null;
  resolved_at: Date | null;
}

export const TICKET_COLUMNS = `id, number, subject, category, priority, status, requester_user, device_id, opened_via,
  opened_by, security_flag, assigned_to, created_at, first_response_at, resolved_at`;

export function ticketJson(t: TicketRow) {
  return {
    id: t.id,
    number: t.number,
    subject: untrusted(t.subject),
    category: t.category,
    priority: t.priority,
    status: t.status,
    securityFlag: t.security_flag,
    requesterUserId: t.requester_user,
    deviceId: t.device_id,
    openedVia: t.opened_via,
    openedBy: t.opened_by,
    assignedTo: t.assigned_to,
    createdAt: t.created_at,
    firstResponseAt: t.first_response_at,
    resolvedAt: t.resolved_at,
  };
}

export interface MessageRow {
  id: string;
  author_kind: string;
  author_id: string;
  body: string;
  visibility: string;
  created_at: Date;
}

/**
 * A message of the AI operator's token is marked `modelWritten`: its text
 * may be a model's. That includes the few fixed lines the operator's code
 * and the API write under that token (a hand-over line, a fallback note):
 * the table does not record which is which, so all of them carry the mark.
 */
export function messageJson(m: MessageRow) {
  return {
    id: m.id,
    authorKind: m.author_kind,
    authorId: m.author_id,
    visibility: m.visibility,
    createdAt: m.created_at,
    ...(m.author_kind === "ai_operator" ? { modelWritten: true as const } : {}),
    body: untrusted(m.body),
  };
}

const ticketParams = {
  type: "object",
  required: ["clinicId", "ticketId"],
  properties: { clinicId: { type: "string" }, ticketId: { type: "string" } },
} as const;

/** Marks a route whose requests carry ticket text; see the error handler in app.ts. */
const config = { ticketText: true };

export function registerTicketRoutes(app: FastifyInstance, ctx: TicketContext): void {
  const { inClinic, audited, limited, requireKind, audit, httpError, operator } = ctx;
  const actorOf = (p: Principal) => `${p.kind}:${p.id}`;
  const isProviderSide = (p: Principal) => p.kind === "technician" || p.kind === "ai_operator";

  // What the AI operator may do to a ticket (ADR 0011): reply, add an
  // internal note, hand it to a person or back to the clinic (two status
  // changes), take it or let it go. Each only while it has a running task for
  // that ticket, no kill switch is on, and the ticket is assigned to nobody
  // or to itself (409 with_person otherwise: it does not write over, or
  // unassign, a technician who took the ticket). A security ticket it cannot
  // answer or hand back to the clinic, and it cannot answer past a newer
  // message from the clinic (operatorTicketGate). It does not open tickets,
  // link them to action requests, resolve or close them, change their
  // priority, category or security flag, or assign them to anybody else.
  // A refusal comes after the clinic is resolved, so that a clinic the token
  // cannot reach answers 404 as for everybody.
  const operatorMayNot = (what: string): Reply => ({ status: 403, body: { error: `the AI operator may not ${what}` } });

  /**
   * A write under the per-clinic cap. The triggers' refusals become 409 or
   * 400, as the checks before them do.
   *
   * Lock order, the same for every ticket write and for the gateway's
   * functions: the clinic's audit lock first, then rows. The rows are the
   * ticket (FOR UPDATE), the clinic's ticket counter, and the clinic, device,
   * user and action request rows that the inserts' foreign keys lock FOR KEY
   * SHARE. The application role cannot lock a device row itself. A route
   * that reads an action request takes the decision lock before the audit
   * lock, the order an approval uses.
   *
   * A deadlock should not happen under that order. If Postgres reports one
   * anyway, `audited` runs the transaction again after a short pause.
   */
  async function write(
    req: FastifyRequest,
    fn: Parameters<InClinic>[1],
    opts: { decisionLock?: boolean } = {},
  ): Promise<Reply> {
    try {
      return await limited(req, () =>
        audited(
          req,
          async (c, clinic) => {
            // The audit lock is held from here on, so a row must not be
            // waited for as long as the audit lock itself may be.
            await c.query(`set local lock_timeout = '${ROW_LOCK_TIMEOUT_MS}ms'`);
            return fn(c, clinic);
          },
          opts,
        ),
      );
    } catch (err) {
      const code = (err as { code?: string }).code;
      if (code === "CY012") throw httpError(409, "ticket is closed");
      if (code === "CY013") throw httpError(409, "status change not allowed");
      if (code === "CY014") {
        throw httpError(400, "assignedTo must be an active technician or AI operator of this clinic's provider");
      }
      throw err;
    }
  }

  /**
   * The caller's id is stored in opened_by, author_id and linked_by, which
   * the tables hold to a pattern. A token whose principal id does not fit
   * (a space, a slash) cannot write tickets; say so instead of failing later.
   */
  function requireRecordable(p: Principal): void {
    if (!PRINCIPAL_ID.test(p.id)) throw httpError(403, "this token's principal id cannot be recorded on a ticket");
  }

  function ticketId(req: FastifyRequest): string {
    const { ticketId: id } = req.params as { ticketId: string };
    if (!UUID.test(id)) throw httpError(404, "ticket not found");
    return id;
  }

  const NOT_FOUND: Reply = { status: 404, body: { error: "ticket not found" } };

  async function loadTicket(c: pg.ClientBase, clinicId: string, id: string, lock: boolean): Promise<TicketRow | undefined> {
    const r = await c.query<TicketRow>(
      `select ${TICKET_COLUMNS} from tickets where id = $1 and clinic_id = $2 ${lock ? "for update" : ""}`,
      [id, clinicId],
    );
    return r.rows[0];
  }

  function checkSubject(subject: string): void {
    if (!ticketSubjectOk(subject)) {
      throw httpError(400, "subject must be one line of visible text without control characters");
    }
  }

  function checkBody(body: string, name: string): void {
    if (!ticketBodyOk(body)) {
      throw httpError(400, `${name} must be text without control characters other than tabs and line breaks`);
    }
    if (Buffer.byteLength(body, "utf8") > TICKET_BODY_MAX_BYTES) {
      throw httpError(400, `${name} must be at most ${TICKET_BODY_MAX_BYTES} bytes`);
    }
  }

  // List ------------------------------------------------------------------------
  // Filters are fixed values and ids. There is no search over ticket text, so
  // none of it can end up in a URL or an access log.

  app.get(
    "/v1/clinics/:clinicId/tickets",
    {
      config,
      schema: {
        querystring: {
          type: "object",
          additionalProperties: false,
          properties: {
            status: { type: "string", enum: STATUSES },
            category: { type: "string", enum: CATEGORIES },
            priority: { type: "string", enum: PRIORITIES },
            securityFlag: { type: "string", enum: ["true", "false"] },
            assignedTo: { type: "string", pattern: ASSIGNEE },
            deviceId: { type: "string", maxLength: 36 },
            limit: { type: "string", pattern: "^[0-9]{1,3}$" },
            beforeNumber: { type: "string", pattern: "^[0-9]{1,9}$" },
          },
        },
      },
    },
    async (req, reply) => {
      const f = req.query as Record<string, string | undefined>;
      if (f.deviceId !== undefined && !UUID.test(f.deviceId)) throw httpError(400, "deviceId must be a device id");
      const limit = Math.min(Math.max(Number(f.limit ?? 50), 1), 100);
      const out = await inClinic(req, async (c, clinic) => {
        const where = ["clinic_id = $1"];
        const params: unknown[] = [clinic.id];
        const add = (sql: string, value: unknown) => {
          params.push(value);
          where.push(sql.replace("?", `$${params.length}`));
        };
        if (f.status) add("status = ?", f.status);
        if (f.category) add("category = ?", f.category);
        if (f.priority) add("priority = ?", f.priority);
        if (f.securityFlag) add("security_flag = ?", f.securityFlag === "true");
        if (f.assignedTo) add("assigned_to = ?", f.assignedTo);
        if (f.deviceId) add("device_id = ?", f.deviceId);
        if (f.beforeNumber) add("number < ?", Number(f.beforeNumber));
        params.push(limit);
        const r = await c.query<TicketRow>(
          `select ${TICKET_COLUMNS} from tickets where ${where.join(" and ")}
           order by number desc limit $${params.length}`,
          params,
        );
        return { status: 200, body: { tickets: r.rows.map(ticketJson) } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Read one, with its messages and links -------------------------------------------

  app.get("/v1/clinics/:clinicId/tickets/:ticketId", { config, schema: { params: ticketParams } }, async (req, reply) => {
    const id = ticketId(req);
    const p = req.principal;
    const out = await inClinic(req, async (c, clinic) => {
      const ticket = await loadTicket(c, clinic.id, id, false);
      if (!ticket) return NOT_FOUND;
      // A manager is never shown an internal note. Row-level security hides
      // them from a clinic-scoped session as well; this filter does not rely on it.
      const messages = await c.query<MessageRow>(
        `select id, author_kind, author_id, body, visibility, created_at from ticket_messages
         where ticket_id = $1 and clinic_id = $2 and (visibility = 'public' or $3)
         order by created_at, id limit ${MESSAGES_PER_READ + 1}`,
        [id, clinic.id, isProviderSide(p)],
      );
      const links = await c.query<{ action_request_id: string; linked_by: string; created_at: Date }>(
        `select action_request_id, linked_by, created_at from ticket_links
         where ticket_id = $1 and clinic_id = $2 order by created_at, action_request_id`,
        [id, clinic.id],
      );
      return {
        status: 200,
        body: {
          ticket: ticketJson(ticket),
          messages: messages.rows.slice(0, MESSAGES_PER_READ).map(messageJson),
          moreMessages: messages.rows.length > MESSAGES_PER_READ,
          links: links.rows.map((l) => ({
            actionRequestId: l.action_request_id,
            linkedBy: l.linked_by,
            createdAt: l.created_at,
          })),
        },
      };
    });
    return reply.status(out.status).send(out.body);
  });

  // Open ---------------------------------------------------------------------------

  app.post(
    "/v1/clinics/:clinicId/tickets",
    {
      config,
      schema: {
        body: {
          type: "object",
          required: ["subject"],
          additionalProperties: false,
          properties: {
            subject: { type: "string", minLength: 1, maxLength: TICKET_SUBJECT_MAX_CHARS },
            details: { type: "string", maxLength: TICKET_BODY_MAX_BYTES },
            category: { type: "string", enum: CATEGORIES },
            priority: { type: "string", enum: PRIORITIES },
            securityFlag: { type: "boolean" },
            deviceId: { type: "string", maxLength: 36 },
            requesterUserId: { type: "string", maxLength: 36 },
          },
        },
      },
    },
    async (req, reply) => {
      const body = req.body as {
        subject: string;
        details?: string;
        category?: string;
        priority?: string;
        securityFlag?: boolean;
        deviceId?: string;
        requesterUserId?: string;
      };
      const p = req.principal;
      requireRecordable(p);
      checkSubject(body.subject);
      const details = body.details ?? "";
      checkBody(details, "details");
      const out = await write(req, async (c, clinic) => {
        if (p.kind === "ai_operator") return operatorMayNot("open a ticket");
        const inThisClinic = async (table: "devices" | "users", id: string | undefined) => {
          if (id === undefined) return null;
          if (!UUID.test(id)) return undefined;
          const r = await c.query<{ id: string }>(
            `select id::text as id from ${table} where id = $1 and clinic_id = $2`,
            [id, clinic.id],
          );
          return r.rows[0]?.id;
        };
        const deviceId = await inThisClinic("devices", body.deviceId);
        if (deviceId === undefined) return { status: 404, body: { error: "device not found in this clinic" } };
        // A manager who names nobody is the requester.
        const requester = await inThisClinic("users", body.requesterUserId ?? (p.kind === "manager" ? p.id : undefined));
        if (requester === undefined) return { status: 404, body: { error: "user not found in this clinic" } };

        const ticket = (
          await c.query<TicketRow>(
            `insert into tickets (clinic_id, subject, category, priority, requester_user, device_id, opened_via,
                                  opened_by, security_flag)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9) returning ${TICKET_COLUMNS}`,
            [
              clinic.id,
              body.subject,
              body.category ?? "it_support",
              body.priority ?? "normal",
              requester,
              deviceId,
              p.kind,
              actorOf(p),
              body.securityFlag ?? false,
            ],
          )
        ).rows[0]!;
        let messageId: string | null = null;
        if (details !== "") {
          messageId = (
            await c.query<{ id: string }>(
              `insert into ticket_messages (clinic_id, ticket_id, author_kind, author_id, body)
               values ($1, $2, $3, $4, $5) returning id`,
              [clinic.id, ticket.id, p.kind, p.id, details],
            )
          ).rows[0]!.id;
        }
        // Sizes and ids only: the text itself stays out of the audit log.
        await audit(c, clinic.id, actorOf(p), "ticket.opened", {
          ticket_id: ticket.id,
          number: ticket.number,
          opened_via: p.kind,
          device_id: deviceId,
          requester_user: requester,
          category: ticket.category,
          priority: ticket.priority,
          security_flag: ticket.security_flag,
          subject_chars: [...body.subject].length,
          message_id: messageId,
          body_bytes: Buffer.byteLength(details, "utf8"),
        });
        const fresh = (await loadTicket(c, clinic.id, ticket.id, false))!;
        return { status: 201, body: { ticket: ticketJson(fresh), messageId } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Post a message -------------------------------------------------------------------

  app.post(
    "/v1/clinics/:clinicId/tickets/:ticketId/messages",
    {
      config,
      schema: {
        params: ticketParams,
        body: {
          type: "object",
          required: ["body"],
          additionalProperties: false,
          properties: {
            body: { type: "string", minLength: 1, maxLength: TICKET_BODY_MAX_BYTES },
            visibility: { type: "string", enum: ["public", "internal"] },
          },
        },
      },
    },
    async (req, reply) => {
      const id = ticketId(req);
      const p = req.principal;
      const { body, visibility = "public" } = req.body as { body: string; visibility?: "public" | "internal" };
      if (visibility === "internal" && !isProviderSide(p)) {
        throw httpError(403, "only a technician or the AI operator may write internal notes");
      }
      requireRecordable(p);
      checkBody(body, "body");
      if (p.kind === "ai_operator") {
        // What it posts was written by a model: shorter than a person's
        // message may be, and no links.
        const max = visibility === "public" ? operator.replyMaxChars : operator.noteMaxChars;
        if (!operator.textOk(body, max)) {
          throw httpError(400, `a message of the AI operator is at most ${max} characters and holds no address`);
        }
      }
      const out = await write(req, async (c, clinic) => {
        if (p.kind === "ai_operator") {
          const refusal = await operator.gate(c, clinic.id, id, actorOf(p), visibility);
          if (refusal) return refusal;
        }
        const before = await loadTicket(c, clinic.id, id, true);
        if (!before) return NOT_FOUND;
        if (before.status === "closed" && visibility === "public" && isProviderSide(p)) {
          return { status: 409, body: { error: "ticket is closed; only a message from the clinic reopens it" } };
        }
        // The insert trigger sets first_response_at and reopens the ticket,
        // going by the author and the visibility alone.
        const message = (
          await c.query<MessageRow>(
            `insert into ticket_messages (clinic_id, ticket_id, author_kind, author_id, body, visibility)
             values ($1, $2, $3, $4, $5, $6)
             returning id, author_kind, author_id, body, visibility, created_at`,
            [clinic.id, id, p.kind, p.id, body, visibility],
          )
        ).rows[0]!;
        const after = (await loadTicket(c, clinic.id, id, false))!;
        await audit(c, clinic.id, actorOf(p), "ticket.message", {
          ticket_id: id,
          message_id: message.id,
          author_kind: p.kind,
          visibility,
          body_bytes: Buffer.byteLength(body, "utf8"),
          first_response: before.first_response_at === null && after.first_response_at !== null,
        });
        if (after.status !== before.status) {
          await audit(c, clinic.id, actorOf(p), "ticket.status_changed", {
            ticket_id: id,
            from: before.status,
            to: after.status,
            cause: "clinic_reply",
            message_id: message.id,
          });
        }
        return { status: 201, body: { message: messageJson(message), ticket: ticketJson(after) } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Change status, priority, category or the security flag -------------------------------

  app.patch(
    "/v1/clinics/:clinicId/tickets/:ticketId",
    {
      config,
      schema: {
        params: ticketParams,
        body: {
          type: "object",
          minProperties: 1,
          additionalProperties: false,
          properties: {
            status: { type: "string", enum: STATUSES },
            priority: { type: "string", enum: PRIORITIES },
            category: { type: "string", enum: CATEGORIES },
            securityFlag: { type: "boolean" },
          },
        },
      },
    },
    async (req, reply) => {
      const id = ticketId(req);
      const p = req.principal;
      const want = req.body as { status?: string; priority?: string; category?: string; securityFlag?: boolean };
      const out = await write(req, async (c, clinic) => {
        if (p.kind === "ai_operator") {
          if (Object.keys(want).length !== 1 || (want.status !== "waiting_on_staff" && want.status !== "waiting_on_cyreva")) {
            return operatorMayNot("change a ticket other than to waiting_on_staff or waiting_on_cyreva");
          }
          const refusal = await operator.gate(c, clinic.id, id, actorOf(p), want.status);
          if (refusal) return refusal;
        }
        const before = await loadTicket(c, clinic.id, id, true);
        if (!before) return NOT_FOUND;
        const status = want.status ?? before.status;
        if (status !== before.status) {
          const ok = (
            await c.query<{ ok: boolean }>("select ticket_transition_allowed($1, $2) as ok", [before.status, status])
          ).rows[0]!.ok;
          if (!ok) {
            const why =
              before.status === "closed"
                ? "ticket is closed; only a message from the clinic reopens it"
                : `status cannot change from ${before.status} to ${status}`;
            return { status: 409, body: { error: why } };
          }
        }
        const changes: Record<string, { from: unknown; to: unknown }> = {};
        if (want.priority !== undefined && want.priority !== before.priority) {
          changes.priority = { from: before.priority, to: want.priority };
        }
        if (want.category !== undefined && want.category !== before.category) {
          changes.category = { from: before.category, to: want.category };
        }
        if (want.securityFlag !== undefined && want.securityFlag !== before.security_flag) {
          changes.security_flag = { from: before.security_flag, to: want.securityFlag };
        }
        if (status === before.status && Object.keys(changes).length === 0) {
          return { status: 200, body: { ticket: ticketJson(before) } };
        }
        await c.query(
          "update tickets set status = $2, priority = $3, category = $4, security_flag = $5 where id = $1",
          [
            id,
            status,
            want.priority ?? before.priority,
            want.category ?? before.category,
            want.securityFlag ?? before.security_flag,
          ],
        );
        if (status !== before.status) {
          await audit(c, clinic.id, actorOf(p), "ticket.status_changed", {
            ticket_id: id,
            from: before.status,
            to: status,
            cause: "request",
          });
        }
        if (Object.keys(changes).length > 0) {
          await audit(c, clinic.id, actorOf(p), "ticket.updated", { ticket_id: id, changes });
        }
        return { status: 200, body: { ticket: ticketJson((await loadTicket(c, clinic.id, id, false))!) } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Assign -----------------------------------------------------------------------------

  app.put(
    "/v1/clinics/:clinicId/tickets/:ticketId/assignee",
    {
      config,
      schema: {
        params: ticketParams,
        body: {
          type: "object",
          required: ["assignedTo"],
          additionalProperties: false,
          properties: { assignedTo: { anyOf: [{ type: "string", pattern: ASSIGNEE }, { type: "null" }] } },
        },
      },
    },
    async (req, reply) => {
      // Who at Cyreva works a ticket is Cyreva's decision, not the clinic's.
      requireKind(req, "technician", "ai_operator");
      const id = ticketId(req);
      const p = req.principal;
      const { assignedTo } = req.body as { assignedTo: string | null };
      const out = await write(req, async (c, clinic) => {
        if (p.kind === "ai_operator") {
          if (assignedTo !== null && assignedTo !== actorOf(p)) return operatorMayNot("assign a ticket to anybody but itself");
          // The gate answers 409 when the ticket is assigned to anybody else,
          // so "nobody" here can only take the operator itself off the ticket.
          const refusal = await operator.gate(c, clinic.id, id, actorOf(p), "assign");
          if (refusal) return refusal;
        }
        const before = await loadTicket(c, clinic.id, id, true);
        if (!before) return NOT_FOUND;
        if (before.assigned_to !== assignedTo) {
          // The update trigger refuses an assignee that is not an active
          // technician or AI operator of this clinic's provider (CY014).
          await c.query("update tickets set assigned_to = $2 where id = $1", [id, assignedTo]);
          await audit(c, clinic.id, actorOf(p), "ticket.assigned", {
            ticket_id: id,
            from: before.assigned_to,
            to: assignedTo,
          });
        }
        return { status: 200, body: { ticket: ticketJson({ ...before, assigned_to: assignedTo }) } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  // Link an action request ---------------------------------------------------------------
  // The link says "this ticket and this action request belong together". The
  // action request is read to check it exists in the clinic and is not touched.

  app.post(
    "/v1/clinics/:clinicId/tickets/:ticketId/links",
    {
      config,
      schema: {
        params: ticketParams,
        body: {
          type: "object",
          required: ["actionRequestId"],
          additionalProperties: false,
          properties: { actionRequestId: { type: "string", maxLength: 36 } },
        },
      },
    },
    async (req, reply) => {
      const id = ticketId(req);
      const p = req.principal;
      const { actionRequestId } = req.body as { actionRequestId: string };
      if (!UUID.test(actionRequestId)) throw httpError(404, "action not found");
      requireRecordable(p);
      const run: Parameters<InClinic>[1] = async (c, clinic) => {
        if (p.kind === "ai_operator") return operatorMayNot("link a ticket to an action request");
        const ticket = await loadTicket(c, clinic.id, id, true);
        if (!ticket) return NOT_FOUND;
        const request = await c.query<{ id: string }>(
          "select id::text as id from action_requests where id = $1 and clinic_id = $2",
          [actionRequestId, clinic.id],
        );
        const requestId = request.rows[0]?.id;
        if (!requestId) return { status: 404, body: { error: "action not found" } };
        const inserted = await c.query(
          `insert into ticket_links (clinic_id, ticket_id, action_request_id, linked_by)
           values ($1, $2, $3, $4) on conflict do nothing`,
          [clinic.id, id, requestId, actorOf(p)],
        );
        if (inserted.rowCount === 1) {
          await audit(c, clinic.id, actorOf(p), "ticket.linked", { ticket_id: id, action_request_id: requestId });
        }
        return {
          status: inserted.rowCount === 1 ? 201 : 200,
          body: { ticketId: id, actionRequestId: requestId },
        };
      };
      // The link's foreign key locks the action request row, which an
      // approval holds FOR UPDATE under the decision lock before it audits.
      const out = await write(req, run, { decisionLock: true });
      return reply.status(out.status).send(out.body);
    },
  );
}
