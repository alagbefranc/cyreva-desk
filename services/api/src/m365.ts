/**
 * Microsoft 365 connection routes. Connecting takes three steps; the first
 * two end at the same callback route:
 *   1. admin consent: an administrator of some tenant lets the app in. The
 *      callback that reports it is not signed, so the tenant it names is a
 *      claim by whoever holds the state. It is recorded as unverified and
 *      nothing else happens: nothing is read from Microsoft, synced or
 *      acted on, and the answer never depends on the tenant.
 *   2. sign-in: a Global Administrator of that same tenant signs in (OpenID
 *      Connect, authorization code with PKCE). That still connects nothing.
 *      The administrator is shown the clinic and provider the sign-in was
 *      started for, and a one-time confirmation code.
 *   3. confirmation: the clinic's manager, signed in to this API, submits
 *      that code. Only then is the clinic connected and the tenant reserved.
 * Also here: status, disconnect, releasing a tenant reservation, and the
 * lists of what the connector has synced. The API holds no Microsoft data of
 * its own; it stores the link and reads the tables the connector fills.
 */
import { createHash, randomBytes, randomInt } from "node:crypto";
import { hashToken, newToken, withScope } from "@cyreva/db";
import { SignInError, adminConsentUrl, isGuid, newPkce, signInUrl } from "@cyreva/m365";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type pg from "pg";
import type { Principal } from "./app.ts";

export interface M365Options {
  /** Application (client) ID of Cyreva's multi-tenant app registration. */
  clientId: string;
  /** Where Microsoft sends the administrator back: this API's callback route, as registered on the app. */
  redirectUri: string;
  /**
   * Reads the tenant's organisation record with an app-only token. It can
   * only succeed if the app has been consented to in that tenant. Called
   * only after a Global Administrator of that tenant has signed in, never
   * for a tenant that a callback merely names.
   */
  verifyTenant: (tenantId: string) => Promise<{ id: string; displayName: string }>;
  /**
   * Redeems the authorization code of an administrator's sign-in at the
   * tenant's own token endpoint and validates the ID token: signature,
   * issuer, audience, expiry, nonce, tenant, and the Global Administrator
   * role. Throws SignInError with the reason when any of that fails.
   */
  verifySignIn: (
    tenantId: string,
    proof: { code: string; codeVerifier: string; nonceSha256: Buffer },
  ) => Promise<{ objectId: string | null }>;
  /**
   * Callback requests admitted per window, per client address and in total.
   * A request that is turned away does not count towards the total.
   */
  callbackLimit?: { perAddress: number; total: number; windowMs: number };
}

interface Reply {
  status: number;
  body: unknown;
}

export interface M365Context {
  pool: pg.Pool;
  m365: M365Options | undefined;
  inClinic: (
    req: FastifyRequest,
    fn: (c: pg.PoolClient, clinic: { id: string }) => Promise<Reply>,
  ) => Promise<Reply>;
  requireKind: (req: FastifyRequest, ...kinds: Principal["kind"][]) => void;
  checkout: (from: pg.Pool) => Promise<{ client: pg.PoolClient; done: () => void }>;
  audit: (c: pg.ClientBase, clinicId: string, actor: string, event: string, detail: Record<string, unknown>) => Promise<void>;
}

const KIND = "microsoft365";
// "m365_" starts an admin-consent state, "m365v_" a sign-in state.
const STATE = /^m365(v?)_[A-Za-z0-9_-]{32}$/;
const MAX_TRACKED_ADDRESSES = 50_000;
const DEFAULT_CALLBACK_LIMIT = { perAddress: 20, total: 300, windowMs: 60_000 };
const NOT_CONFIGURED = { status: 503, body: { error: "the Microsoft 365 connection is not configured on this server" } };

// The callback answers a browser, not an API client. Three pages are fixed
// text. The fourth, shown after an administrator's sign-in, also carries the
// names of the clinic and its provider (from our database, HTML-escaped) and
// the confirmation code made here. Nothing from the request, and nothing
// about the Microsoft tenant, is ever written into a page.
const page = (title: string, body: string) =>
  `<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>${title}</title></head>` +
  `<body><h1>${title}</h1>${body}</body></html>\n`;
const PAGE_CONSENT = page(
  "One more step",
  "<p>The answer was received. Microsoft 365 is not connected. Go back to Cyreva Desk and continue: " +
    "a Global Administrator of the organisation has to sign in, and the clinic's manager then confirms the connection.</p>",
);

export function escapeHtml(text: string): string {
  return text.replace(/[&<>"'`]/g, (ch) => `&#${ch.charCodeAt(0)};`);
}

// No 0, 1, I, L or O: the code is read out or typed by hand.
const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const CODE_LENGTH = 8;

/** A one-time confirmation code: eight characters, about 39 bits, drawn without bias. */
export function newConfirmationCode(): string {
  let code = "";
  for (let i = 0; i < CODE_LENGTH; i++) code += CODE_ALPHABET[randomInt(CODE_ALPHABET.length)];
  return code;
}

/** The code as typed: letter case, spaces and hyphens do not matter. */
export function normaliseConfirmationCode(typed: string): string {
  return typed.replace(/[\s-]/g, "").toUpperCase();
}

/** What is stored for a code: its SHA-256, salted with the clinic it is for. */
const codeHash = (clinicId: string, code: string) =>
  createHash("sha256").update(`m365-confirmation:${clinicId.toLowerCase()}:${code}`).digest();

/**
 * The page for the administrator who just signed in. It says whom the
 * sign-in was started for, so that an administrator who was sent the link by
 * somebody else can see it, and gives the code that the clinic's manager has
 * to enter. It names nothing of the Microsoft tenant.
 */
function confirmationPage(clinicName: string, providerName: string, code: string): string {
  const shown = `${code.slice(0, 4)}-${code.slice(4)}`;
  return page(
    "Confirm this connection in Cyreva Desk",
    "<p>Microsoft 365 is <strong>not connected yet</strong>. This sign-in was started in Cyreva Desk for:</p>" +
      `<dl><dt>Clinic</dt><dd id="clinic">${escapeHtml(clinicName)}</dd>` +
      `<dt>IT provider</dt><dd id="provider">${escapeHtml(providerName)}</dd></dl>` +
      "<p>If that is not your clinic and your provider, close this window and give the code below to nobody: " +
      "whoever sent you here would get access to your organisation's accounts.</p>" +
      `<p>Confirmation code: <code id="code">${shown}</code></p>` +
      "<p>The clinic's manager enters this code in Cyreva Desk within 10 minutes. It works once.</p>",
  );
}
const PAGE_FAILED = page(
  "Microsoft 365 was not connected",
  "<p>The connection could not be completed. Start it again from Cyreva Desk; a connection link works once and for 15 minutes.</p>",
);
const PAGE_BUSY = page("Too many requests", "<p>Please wait a minute and try again.</p>");

function sendPage(reply: FastifyReply, status: number, html: string): FastifyReply {
  return reply
    .status(status)
    .header("content-type", "text/html; charset=utf-8")
    .header("cache-control", "no-store")
    .header("content-security-policy", "default-src 'none'; frame-ancestors 'none'")
    .header("x-content-type-options", "nosniff")
    .header("x-frame-options", "DENY")
    .header("referrer-policy", "no-referrer")
    .send(html);
}

/**
 * Fixed-window limiter per key, and one for everybody. In this process only.
 * Only admitted requests count towards the total, so one address that keeps
 * asking after it has been turned away cannot use up everyone's allowance.
 */
export function windowLimiter(limit: { perAddress: number; total: number; windowMs: number }) {
  let start = 0;
  let total = 0;
  const perKey = new Map<string, number>();
  return (key: string, now: number): boolean => {
    if (now - start >= limit.windowMs) {
      start = now;
      total = 0;
      perKey.clear();
    }
    const seen = perKey.get(key);
    // The table of addresses is bounded; beyond it, new addresses wait for the next window.
    if (seen === undefined && perKey.size >= MAX_TRACKED_ADDRESSES) return false;
    const n = (seen ?? 0) + 1;
    perKey.set(key, n);
    if (n > limit.perAddress) return false;
    if (total >= limit.total) return false;
    total++;
    return true;
  };
}

/** A query parameter given exactly once, as a string. */
function single(query: Record<string, unknown>, name: string): string | undefined {
  const v = query[name];
  return typeof v === "string" ? v : undefined;
}

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

/**
 * The ID of the API session this request was authenticated with: a state is
 * good only while that very session is. Null if it ended a moment ago.
 */
async function sessionOf(c: pg.ClientBase, req: FastifyRequest): Promise<string | null> {
  const header = req.headers.authorization ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const r = await c.query<{ id: string | null }>("select integration_starter_token($1) as id", [hashToken(token)]);
  return r.rows[0]?.id ?? null;
}
const SESSION_ENDED = { status: 401, body: { error: "not authenticated" } };

export function registerM365Routes(app: FastifyInstance, ctx: M365Context): void {
  const { pool, m365, inClinic, requireKind, checkout, audit } = ctx;
  const allowed = windowLimiter(m365?.callbackLimit ?? DEFAULT_CALLBACK_LIMIT);

  // Start --------------------------------------------------------------------

  app.post("/v1/clinics/:clinicId/integrations/microsoft365/connect", async (req, reply) => {
    requireKind(req, "technician", "manager");
    if (!m365) return reply.status(NOT_CONFIGURED.status).send(NOT_CONFIGURED.body);
    const p = req.principal;
    const out = await inClinic(req, async (c, clinic) => {
      // The clinic's audit lock first, before any row, as everywhere.
      await c.query("select pg_advisory_xact_lock(hashtextextended($1::text, 0))", [clinic.id]);
      const session = await sessionOf(c, req);
      if (session === null) return SESSION_ENDED;
      // Random, single use, 15 minutes, and tied to this clinic, this caller
      // and the API session this request came with. Only its hash is stored.
      const state = newToken("m365_");
      // now() is the transaction's start, the same instant the row's created_at gets.
      const expiresAt = (await c.query<{ at: Date }>("select now() + interval '15 minutes' as at")).rows[0]!.at;
      await c.query(
        `insert into integration_consent_states (state_hash, clinic_id, kind, started_by_kind, started_by_id, expires_at, started_with)
         values ($1, $2, $3, $4, $5, $6, $7)`,
        [hashToken(state), clinic.id, KIND, p.kind, p.id, expiresAt, session],
      );
      // A live link stays as it is until another tenant has been verified.
      await c.query("select integration_begin($1, $2)", [clinic.id, KIND]);
      await audit(c, clinic.id, `${p.kind}:${p.id}`, "integration.connect_started", {
        kind: KIND,
        expires_at: expiresAt,
      });
      return {
        status: 201,
        body: { consentUrl: adminConsentUrl(m365.clientId, m365.redirectUri, state), expiresAt },
      };
    });
    return reply.status(out.status).send(out.body);
  });

  // Step two: the sign-in that proves who consented ---------------------------

  app.post("/v1/clinics/:clinicId/integrations/microsoft365/verify", async (req, reply) => {
    requireKind(req, "technician", "manager");
    if (!m365) return reply.status(NOT_CONFIGURED.status).send(NOT_CONFIGURED.body);
    const p = req.principal;
    const out = await inClinic(req, async (c, clinic) => {
      // The clinic's audit lock first: the waiting tenant cannot change under this request.
      await c.query("select pg_advisory_xact_lock(hashtextextended($1::text, 0))", [clinic.id]);
      const r = await c.query<{ tenant: string | null; consent: Buffer | null }>(
        `select unverified_tenant_id as tenant, unverified_state_hash as consent
         from integrations where clinic_id = $1 and kind = $2`,
        [clinic.id, KIND],
      );
      const tenantId = r.rows[0]?.tenant ?? null;
      const consent = r.rows[0]?.consent ?? null;
      if (tenantId === null || consent === null) {
        return { status: 409, body: { error: "no Microsoft 365 consent is waiting to be verified for this clinic" } };
      }
      const session = await sessionOf(c, req);
      if (session === null) return SESSION_ENDED;
      // The state ties Microsoft's redirect to this clinic, this caller and
      // the consent that is waiting now (its tenant and its own state). The
      // nonce comes back inside the signed ID token; only its hash is kept.
      // The PKCE verifier has to be kept until the code is redeemed, and is
      // erased the moment the state is used, expires or is cancelled.
      const state = newToken("m365v_");
      const nonce = randomBytes(24).toString("base64url");
      const pkce = newPkce();
      const expiresAt = (await c.query<{ at: Date }>("select now() + interval '15 minutes' as at")).rows[0]!.at;
      await c.query(
        `insert into integration_consent_states
           (state_hash, clinic_id, kind, started_by_kind, started_by_id, expires_at, purpose, tenant_id, code_verifier, nonce_hash,
            started_with, consent_state_hash)
         values ($1, $2, $3, $4, $5, $6, 'verify', $7, $8, $9, $10, $11)`,
        [
          hashToken(state),
          clinic.id,
          KIND,
          p.kind,
          p.id,
          expiresAt,
          tenantId,
          pkce.verifier,
          createHash("sha256").update(nonce).digest(),
          session,
          consent,
        ],
      );
      await audit(c, clinic.id, `${p.kind}:${p.id}`, "integration.verify_started", {
        kind: KIND,
        tenant_id: tenantId,
        expires_at: expiresAt,
      });
      return {
        status: 201,
        body: {
          signInUrl: signInUrl({
            clientId: m365.clientId,
            tenantId,
            redirectUri: m365.redirectUri,
            state,
            nonce,
            codeChallenge: pkce.challenge,
          }),
          tenantId,
          expiresAt,
        },
      };
    });
    return reply.status(out.status).send(out.body);
  });

  // Callback -----------------------------------------------------------------
  // Microsoft redirects the administrator's browser here, after the consent
  // and again after the sign-in. There is no bearer token: the state is the
  // only thing that ties the request to a clinic, which is why nothing that
  // arrives here connects a clinic by itself. The route never redirects
  // anywhere.

  interface Started {
    clinic_id: string;
    started_by_kind: string;
    started_by_id: string;
  }
  interface StartedSignIn extends Started {
    tenant_id: string;
    code_verifier: string;
    nonce_hash: Buffer;
  }

  /** Consumes a state. Runs as the application role with no clinic scope. */
  async function consume<T extends Started>(sql: string, state: string): Promise<T | undefined> {
    const { client, done } = await checkout(pool);
    try {
      await client.query("begin");
      await client.query("set local role cyreva_app");
      const r = await client.query<T>(sql, [hashToken(state)]);
      await client.query("commit");
      return r.rows[0];
    } catch (err) {
      await client.query("rollback").catch(() => {});
      throw err;
    } finally {
      done();
    }
  }

  async function inStateClinic<T>(clinicId: string, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
    const { client, done } = await checkout(pool);
    try {
      return await withScope(client, { clinicId }, async (c) => {
        await c.query("set local lock_timeout = '5s'");
        await c.query("set local statement_timeout = '15s'");
        return fn(c);
      });
    } finally {
      done();
    }
  }

  /** Microsoft's error code if it looks like one; never its description. */
  const errorCode = (error: string | undefined) =>
    error !== undefined && /^[a-z_]{1,40}$/.test(error) ? error : "unrecognised";

  /** Step one. Records what the callback claims; asks Microsoft nothing and connects nothing. */
  async function consentCallback(req: FastifyRequest, reply: FastifyReply, state: string) {
    const query = (req.query ?? {}) as Record<string, unknown>;
    // Spent here, whatever happens next: a state is good for one attempt.
    const started = await consume<Started>(
      "select clinic_id, started_by_kind, started_by_id from integration_consent_consume($1)",
      state,
    );
    if (!started) return sendPage(reply, 400, PAGE_FAILED);
    const actor = `${started.started_by_kind}:${started.started_by_id}`;
    const refuse = async (status: number, detail: Record<string, unknown>) => {
      await inStateClinic(started.clinic_id, (c) =>
        audit(c, started.clinic_id, actor, "integration.connect_refused", { kind: KIND, ...detail }),
      );
      return sendPage(reply, status, PAGE_FAILED);
    };

    const error = single(query, "error");
    if (error !== undefined || "error" in query) {
      return refuse(400, { reason: "consent_not_granted", error: errorCode(error) });
    }
    const tenant = single(query, "tenant");
    const consent = single(query, "admin_consent");
    if (!isGuid(tenant) || consent === undefined || consent.toLowerCase() !== "true") {
      return refuse(400, { reason: "malformed_callback" });
    }
    const tenantId = tenant.toLowerCase();

    // The tenant in the URL is only a claim: this request is not signed by
    // Microsoft, and whoever holds the state can send it with any tenant ID.
    // So nothing is asked of Microsoft about that tenant here, and the
    // answer is the same whether the tenant exists, has consented to the
    // app, or is linked to another clinic. The claim is recorded; whether it
    // is true is settled by the sign-in and the confirmation that follow.
    const outcome = await inStateClinic(started.clinic_id, async (c) => {
      const r = await c.query<{ result: string | null }>(
        "select integration_consent_received($1, $2, $3, $4) as result",
        [started.clinic_id, KIND, tenantId, hashToken(state)],
      );
      const result = r.rows[0]!.result;
      if (result === "recorded") {
        await audit(c, started.clinic_id, actor, "integration.consent_received", {
          kind: KIND,
          tenant_id: tenantId,
          verified: false,
        });
      }
      return result;
    });
    // Neither refusal depends on the tenant: both are about the state.
    if (outcome !== "recorded") return refuse(409, { reason: "not_permitted" });
    return sendPage(reply, 200, PAGE_CONSENT);
  }

  /**
   * Step two. If a Global Administrator of the claimed tenant signed in, and
   * the app can read that tenant, a confirmation is left waiting and its code
   * is shown to that administrator. Nothing is connected here.
   */
  async function signInCallback(req: FastifyRequest, reply: FastifyReply, cfg: M365Options, state: string) {
    const query = (req.query ?? {}) as Record<string, unknown>;
    const started = await consume<StartedSignIn>(
      `select clinic_id, started_by_kind, started_by_id, tenant_id, code_verifier, nonce_hash
       from integration_verify_consume($1)`,
      state,
    );
    if (!started) return sendPage(reply, 400, PAGE_FAILED);
    const actor = `${started.started_by_kind}:${started.started_by_id}`;
    const tenantId = started.tenant_id;
    const refuse = async (status: number, detail: Record<string, unknown>) => {
      await inStateClinic(started.clinic_id, (c) =>
        audit(c, started.clinic_id, actor, "integration.verify_refused", { kind: KIND, tenant_id: tenantId, ...detail }),
      );
      return sendPage(reply, status, PAGE_FAILED);
    };

    const error = single(query, "error");
    if (error !== undefined || "error" in query) {
      return refuse(400, { reason: "sign_in_not_completed", error: errorCode(error) });
    }
    const code = single(query, "code");
    if (code === undefined || code.length === 0 || code.length > 4096 || CONTROL_CHARS.test(code)) {
      return refuse(400, { reason: "malformed_callback" });
    }

    let administrator: string | null;
    try {
      const who = await cfg.verifySignIn(tenantId, {
        code,
        codeVerifier: started.code_verifier,
        nonceSha256: started.nonce_hash,
      });
      administrator = isGuid(who.objectId) ? who.objectId.toLowerCase() : null;
    } catch (err) {
      if (err instanceof SignInError) {
        // The reason is one of a fixed list; nothing from the token is kept.
        return refuse(403, { reason: err.reason });
      }
      req.log.warn({ status: (err as { status?: number }).status }, "Microsoft 365 sign-in could not be verified");
      return refuse(502, { reason: "verification_failed" });
    }

    // Only now, after an administrator of that tenant has signed in, is the
    // tenant itself asked anything: an app-only read of its organisation
    // record, which works only if the app was given admin consent there.
    let tenantName: string | null;
    try {
      const org = await cfg.verifyTenant(tenantId);
      if (org.id.toLowerCase() !== tenantId) throw new Error("tenant mismatch");
      const name = org.displayName.slice(0, 256);
      tenantName = name !== "" && name.isWellFormed() && !CONTROL_CHARS.test(name) ? name : null;
    } catch (err) {
      req.log.warn({ status: (err as { status?: number }).status }, "Microsoft 365 tenant could not be read");
      return refuse(502, { reason: "tenant_not_readable" });
    }

    // The code exists in this request only: its hash is stored, and the code
    // itself goes into the page and nowhere else.
    const confirmationCode = newConfirmationCode();
    const outcome = await inStateClinic(started.clinic_id, async (c) => {
      const r = await c.query<{
        result: { result: string; clinic_name?: string; provider_name?: string; expires_at?: string } | null;
      }>("select integration_sign_in_verified($1, $2, $3, $4, $5, $6) as result", [
        started.clinic_id,
        KIND,
        hashToken(state),
        codeHash(started.clinic_id, confirmationCode),
        administrator,
        tenantName,
      ]);
      const result = r.rows[0]!.result;
      if (result?.result === "pending") {
        await audit(c, started.clinic_id, actor, "integration.sign_in_verified", {
          kind: KIND,
          tenant_id: tenantId,
          administrator_object_id: administrator,
          confirmation_expires_at: result.expires_at ?? null,
          connected: false,
        });
      }
      return result;
    });
    if (outcome?.result === "tenant_reserved") return refuse(409, { reason: "tenant_linked_to_another_clinic" });
    if (outcome?.result !== "pending") return refuse(409, { reason: "consent_no_longer_waiting" });
    return sendPage(reply, 200, confirmationPage(outcome.clinic_name ?? "", outcome.provider_name ?? "", confirmationCode));
  }

  // Step three: the clinic's manager confirms ----------------------------------
  // The code was shown to the administrator who signed in, next to the name
  // of this clinic. Only a manager of the clinic can submit it, with their
  // own API session; a technician or the AI operator cannot. Every
  // submission counts as an attempt, whatever its shape.

  app.post(
    "/v1/clinics/:clinicId/integrations/microsoft365/confirm",
    {
      schema: {
        body: {
          type: "object",
          required: ["code"],
          additionalProperties: false,
          properties: { code: { type: "string", minLength: 1, maxLength: 64 } },
        },
      },
    },
    async (req, reply) => {
      requireKind(req, "manager");
      const p = req.principal;
      const typed = normaliseConfirmationCode((req.body as { code: string }).code);
      const out = await inClinic(req, async (c, clinic) => {
        // The clinic's audit lock first, as everywhere.
        await c.query("select pg_advisory_xact_lock(hashtextextended($1::text, 0))", [clinic.id]);
        const r = await c.query<{ result: Record<string, unknown> | null }>(
          "select integration_confirm($1, $2, $3) as result",
          [clinic.id, KIND, codeHash(clinic.id, typed)],
        );
        const result = r.rows[0]!.result;
        const actor = `${p.kind}:${p.id}`;
        if (result === null) return { status: 403, body: { error: "not permitted for this role" } };
        const tenantId = (result.tenant_id as string | undefined) ?? null;
        if (result.result === "connected") {
          await audit(c, clinic.id, actor, "integration.connected", {
            kind: KIND,
            tenant_id: tenantId,
            previous_tenant_id: result.previous_tenant_id ?? null,
            via: "administrator_sign_in_and_manager_confirmation",
            administrator_object_id: result.administrator_object_id ?? null,
            sign_in_started_by: result.sign_in_started_by ?? null,
          });
          return { status: 200, body: { status: "connected", tenantId } };
        }
        // The refusal commits with the request: the attempt is counted and audited.
        const reason = typeof result.result === "string" ? result.result : "refused";
        const attemptsLeft = typeof result.attempts_left === "number" ? result.attempts_left : reason === "discarded" ? 0 : null;
        await audit(c, clinic.id, actor, "integration.confirm_refused", {
          kind: KIND,
          reason: reason === "tenant_reserved" ? "tenant_linked_to_another_clinic" : reason,
          ...(tenantId === null ? {} : { tenant_id: tenantId }),
          ...(attemptsLeft === null ? {} : { attempts_left: attemptsLeft }),
        });
        if (reason === "wrong_code") {
          return { status: 403, body: { error: "the confirmation code is not correct", attemptsLeft } };
        }
        if (reason === "discarded") {
          return {
            status: 403,
            body: {
              error: "the confirmation code is not correct; too many attempts, the administrator has to sign in again",
              attemptsLeft: 0,
            },
          };
        }
        if (reason === "expired") {
          return { status: 409, body: { error: "the confirmation code has expired; the administrator has to sign in again" } };
        }
        if (reason === "tenant_reserved") {
          return { status: 409, body: { error: "this Microsoft 365 organisation is linked to another clinic" } };
        }
        return { status: 409, body: { error: "no Microsoft 365 sign-in is waiting to be confirmed for this clinic" } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  app.get(
    "/v1/integrations/microsoft365/callback",
    // No HEAD twin: a link checker's HEAD request must not spend the state.
    { config: { public: true }, exposeHeadRoute: false },
    async (req, reply) => {
      // The shape of the state is checked first: it costs nothing, and a
      // request that cannot be a callback of ours uses up nobody's allowance.
      const state = single((req.query ?? {}) as Record<string, unknown>, "state");
      const shape = state === undefined ? null : STATE.exec(state);
      if (state === undefined || shape === null) return sendPage(reply, 400, PAGE_FAILED);
      if (!allowed(req.ip, Date.now())) {
        void reply.header("retry-after", "60");
        return sendPage(reply, 429, PAGE_BUSY);
      }
      if (!m365) return sendPage(reply, 503, PAGE_FAILED);
      return shape[1] === "v" ? signInCallback(req, reply, m365, state) : consentCallback(req, reply, state);
    },
  );

  // Status, disconnect and lists ----------------------------------------------

  app.get("/v1/clinics/:clinicId/integrations/microsoft365", async (req, reply) => {
    const out = await inClinic(req, async (c, clinic) => {
      const r = await c.query(
        `select kind, status, tenant_id as "tenantId", tenant_name as "tenantName",
                consented_at as "consentedAt", verified_at as "verifiedAt",
                unverified_tenant_id as "pendingTenantId",
                last_sync_at as "lastSyncAt", last_error as "lastError",
                (select jsonb_build_object('expiresAt', x.f->'expires_at', 'attemptsLeft', x.f->'attempts_left')
                 from (select integration_confirmation(clinic_id, kind) as f) x where x.f is not null) as "confirmation"
         from integrations where clinic_id = $1 and kind = $2`,
        [clinic.id, KIND],
      );
      return { status: 200, body: { configured: m365 !== undefined, integration: r.rows[0] ?? null } };
    });
    return reply.status(out.status).send(out.body);
  });

  app.delete("/v1/clinics/:clinicId/integrations/microsoft365", async (req, reply) => {
    requireKind(req, "technician", "manager");
    const p = req.principal;
    const out = await inClinic(req, async (c, clinic) => {
      const r = await c.query<{ result: Record<string, unknown> | null }>(
        "select integration_disconnect($1, $2) as result",
        [clinic.id, KIND],
      );
      const result = r.rows[0]!.result;
      if (result === null) return { status: 409, body: { error: "Microsoft 365 is not connected for this clinic" } };
      await audit(c, clinic.id, `${p.kind}:${p.id}`, "integration.disconnected", { kind: KIND, ...result });
      return {
        status: 200,
        body: { status: "disconnected", accountsRemoved: result.accounts_removed, devicesRemoved: result.devices_removed },
      };
    });
    return reply.status(out.status).send(out.body);
  });

  // Tenant reservations ------------------------------------------------------
  // A tenant that was once verified for a clinic stays reserved for it, also
  // after a disconnect or a move to another tenant. Only a technician of the
  // clinic's provider can give a reservation up.

  app.get("/v1/clinics/:clinicId/integrations/microsoft365/tenant-reservations", async (req, reply) => {
    requireKind(req, "technician", "manager");
    const out = await inClinic(req, async (c, clinic) => {
      const r = await c.query(
        `select tenant_id as "tenantId", reserved_at as "reservedAt" from integration_tenants
         where clinic_id = $1 and kind = $2 order by reserved_at, tenant_id`,
        [clinic.id, KIND],
      );
      return { status: 200, body: { reservations: r.rows } };
    });
    return reply.status(out.status).send(out.body);
  });

  app.delete(
    "/v1/clinics/:clinicId/integrations/microsoft365/tenant-reservations/:tenantId",
    async (req, reply) => {
      requireKind(req, "technician");
      const p = req.principal;
      const { tenantId: raw } = req.params as { tenantId: string };
      if (!isGuid(raw)) return reply.status(404).send({ error: "no such tenant reservation" });
      const tenantId = raw.toLowerCase();
      const out = await inClinic(req, async (c, clinic) => {
        const r = await c.query<{ result: string | null }>(
          "select integration_release_tenant($1, $2, $3) as result",
          [clinic.id, KIND, tenantId],
        );
        const result = r.rows[0]!.result;
        if (result === "in_use") {
          return { status: 409, body: { error: "the clinic is connected to this tenant; disconnect it first" } };
        }
        if (result !== "released") return { status: 404, body: { error: "no such tenant reservation" } };
        await audit(c, clinic.id, `${p.kind}:${p.id}`, "integration.tenant_released", { kind: KIND, tenant_id: tenantId });
        return { status: 200, body: { status: "released", tenantId } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  const listQuery = {
    type: "object",
    additionalProperties: false,
    properties: { removed: { type: "string", enum: ["include"] } },
  } as const;

  app.get("/v1/clinics/:clinicId/identity-accounts", { schema: { querystring: listQuery } }, async (req, reply) => {
    const withRemoved = (req.query as { removed?: string }).removed === "include";
    const out = await inClinic(req, async (c, clinic) => {
      const r = await c.query(
        `select id, provider, external_id as "externalId", user_principal_name as "userPrincipalName",
                display_name as "displayName", enabled, user_type as "userType", is_admin as "isAdmin",
                mfa_registered as "mfaRegistered", last_sign_in_at as "lastSignInAt",
                synced_at as "syncedAt", removed_at as "removedAt", user_id as "userId"
         from identity_accounts
         where clinic_id = $1 and ($2 or removed_at is null)
         order by lower(user_principal_name), id limit 2000`,
        [clinic.id, withRemoved],
      );
      return { status: 200, body: { accounts: r.rows } };
    });
    return reply.status(out.status).send(out.body);
  });

  app.get("/v1/clinics/:clinicId/managed-devices", { schema: { querystring: listQuery } }, async (req, reply) => {
    const withRemoved = (req.query as { removed?: string }).removed === "include";
    const out = await inClinic(req, async (c, clinic) => {
      const r = await c.query(
        `select id, provider, external_id as "externalId", name, serial, os, os_version as "osVersion",
                compliance_state as "complianceState", encrypted, last_contact_at as "lastContactAt",
                synced_at as "syncedAt", removed_at as "removedAt", device_id as "deviceId"
         from managed_devices
         where clinic_id = $1 and ($2 or removed_at is null)
         order by lower(name), id limit 2000`,
        [clinic.id, withRemoved],
      );
      return { status: 200, body: { devices: r.rows } };
    });
    return reply.status(out.status).send(out.body);
  });
}
