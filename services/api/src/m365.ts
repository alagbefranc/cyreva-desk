/**
 * Microsoft 365 connection routes. Connecting takes three steps:
 *   1. admin consent: an administrator of some tenant lets the app in. The
 *      callback that reports it is not signed, so the tenant it names is a
 *      claim by whoever holds the state. It is recorded as unverified and
 *      nothing else happens: nothing is read from Microsoft, synced or
 *      acted on, and the answer never depends on the tenant.
 *   2. sign-in: a Global Administrator of that same tenant signs in (OpenID
 *      Connect, authorization code with PKCE). The sign-in starts on a page
 *      of ours, which names the clinic and its provider and sets a cookie in
 *      that browser; Microsoft's answer counts only when it is presented by
 *      the browser that holds the cookie. That still connects nothing. The
 *      administrator is shown the clinic and provider again, and a one-time
 *      confirmation code.
 *   3. confirmation: the clinic's manager, signed in to this API, submits
 *      that code. Only then is the clinic connected and the tenant reserved.
 * Also here: status, disconnect, releasing a tenant reservation, and the
 * lists of what the connector has synced. The API holds no Microsoft data of
 * its own; it stores the link and reads the tables the connector fills.
 */
import { createHash, randomBytes, randomInt } from "node:crypto";
import { hashToken, newToken, withScope } from "@cyreva/db";
import { LOGIN_ORIGIN, SignInError, adminConsentUrl, isGuid, newPkce, signInUrl } from "@cyreva/m365";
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
   * Requests to the callback and the sign-in page admitted per window
   * without a look at the database, per client address and in total. Beyond
   * it, a request is turned away unless the state or start token it carries
   * is a live one. A request that is turned away does not count towards the
   * total.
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
// The one-time token in the address of our own sign-in page. Never a state.
const START = /^m365s_[A-Za-z0-9_-]{32}$/;
const MAX_TRACKED_ADDRESSES = 50_000;
const DEFAULT_CALLBACK_LIMIT = { perAddress: 20, total: 300, windowMs: 60_000 };
const NOT_CONFIGURED = { status: 503, body: { error: "the Microsoft 365 connection is not configured on this server" } };
const ROUTES = "/v1/integrations/microsoft365";
/** How long a sign-in may take from "continue" on our page to Microsoft's answer; the database refuses more. */
export const SIGN_IN_SECONDS = 300;

// These routes answer a browser, not an API client. Every page is fixed
// text. Two of them also carry the names of the clinic and its provider
// (from our database, cleaned and HTML-escaped), and one of those the
// confirmation code made here. Nothing from the request, and nothing about
// the Microsoft tenant, is ever written into a page.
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

export const DISPLAY_NAME_MAX = 80;
/**
 * A clinic's or provider's name as it may be shown to somebody deciding
 * whom to trust: one line of at most 80 characters. Control characters and
 * line separators become spaces; every Unicode format character (the
 * bidirectional marks, embeddings, overrides and isolates, zero-width
 * characters), lone surrogates, private-use and unassigned characters are
 * removed. The database refuses most of this at the door (migration 0007);
 * this is the second look, and the only one for the Unicode categories.
 */
export function displayName(name: string): string {
  const line = name
    .replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, " ")
    .replace(/[\p{Cf}\p{Cs}\p{Co}\p{Cn}]/gu, "")
    .replace(/ +/g, " ")
    .trim();
  const cut = Array.from(line).slice(0, DISPLAY_NAME_MAX).join("").trim();
  return cut === "" ? "(no name)" : cut;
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

const NOT_TO_ANYONE =
  "<p><strong>Do not send the address of this page, or of the page before it, to anyone, whoever asks.</strong> " +
  "Nobody at Cyreva or at your IT provider needs it, and a person who has it may be able to finish the connection in your place.</p>";

const names = (clinicName: string, providerName: string) =>
  `<dl><dt>Clinic</dt><dd id="clinic">${escapeHtml(displayName(clinicName))}</dd>` +
  `<dt>IT provider</dt><dd id="provider">${escapeHtml(displayName(providerName))}</dd></dl>`;

/**
 * The page a sign-in link opens, before anything is sent to Microsoft. It
 * says whom the link was made for and what continuing does. The form posts
 * back to the address the page was opened with, so the start token is not
 * written into the page.
 */
function startPage(clinicName: string, providerName: string): string {
  return page(
    "Connect Microsoft 365 to Cyreva Desk?",
    "<p>This link was made in Cyreva Desk for:</p>" +
      names(clinicName, providerName) +
      "<p>If you continue, you are asked to sign in to Microsoft as a Global Administrator of your organisation. " +
      "You are then shown a code. When this clinic's manager enters that code in Cyreva Desk, Cyreva Desk and this IT provider " +
      "can read your organisation's accounts and managed devices, and can lock, unlock and sign out accounts.</p>" +
      "<p>If that is not your clinic and your IT provider, close this window: whoever sent you the link is trying to get " +
      "access to your organisation's accounts.</p>" +
      "<p>Continue in this browser, on this computer, and finish the sign-in within 5 minutes. The answer is accepted from this browser only.</p>" +
      '<form method="post"><button id="continue" type="submit">Continue to the Microsoft sign-in</button></form>' +
      NOT_TO_ANYONE,
  );
}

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
      names(clinicName, providerName) +
      "<p>If that is not your clinic and your provider, close this window and give the code below to nobody: " +
      "whoever sent you here would get access to your organisation's accounts.</p>" +
      `<p>Confirmation code: <code id="code">${shown}</code></p>` +
      "<p>The clinic's manager enters this code in Cyreva Desk within 10 minutes. It works once.</p>",
  );
}
const PAGE_FAILED = page(
  "Microsoft 365 was not connected",
  "<p>The connection could not be completed. Start it again from Cyreva Desk; a connection link works once and for a few minutes only.</p>" +
    NOT_TO_ANYONE,
);
const PAGE_BUSY = page("Too many requests", "<p>Please wait a minute and start the connection again from Cyreva Desk.</p>" + NOT_TO_ANYONE);

/**
 * The script of the page below, and the only script this API ever serves.
 * Microsoft's answer is accepted in the query string only. If it arrived in
 * the fragment (somebody changed response_mode in the sign-in address), the
 * server never sees it: this script takes the state out of the fragment,
 * removes the fragment from the address bar and the history entry, and hands
 * the state in to be spent. It never reads or sends the code. It is fixed
 * text; the page's Content-Security-Policy allows it by its SHA-256.
 */
export const FRAGMENT_SCRIPT =
  "(function(){" +
  'var h=location.hash||"";' +
  "if(h.length<2)return;" +
  'var s=null;try{s=new URLSearchParams(h.slice(1)).get("state")}catch(e){}' +
  'try{history.replaceState(null,"",location.pathname)}catch(e){}' +
  "if(!s||!/^m365v?_[A-Za-z0-9_-]{32}$/.test(s))return;" +
  `try{fetch("${ROUTES}/callback/spend",{method:"POST",` +
  'headers:{"content-type":"application/x-www-form-urlencoded"},body:"state="+encodeURIComponent(s),' +
  'credentials:"omit",cache:"no-store",keepalive:true}).catch(function(){})}catch(e){}' +
  "})();";
const FRAGMENT_SCRIPT_HASH = createHash("sha256").update(FRAGMENT_SCRIPT).digest("base64");
// Served when the callback is requested with no state in its query: a wrong
// address, or an answer that Microsoft put into the fragment.
const PAGE_FRAGMENT = PAGE_FAILED.replace("</body>", `<script>${FRAGMENT_SCRIPT}</script></body>`);

const CSP_PLAIN = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
// The start page's form posts to this API, which answers with a redirect to Microsoft's sign-in.
const CSP_START = `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' ${LOGIN_ORIGIN}`;
const CSP_FRAGMENT =
  `default-src 'none'; script-src 'sha256-${FRAGMENT_SCRIPT_HASH}'; connect-src 'self'; ` +
  "frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

function sendPage(reply: FastifyReply, status: number, html: string, csp = CSP_PLAIN): FastifyReply {
  return reply
    .status(status)
    .header("content-type", "text/html; charset=utf-8")
    .header("cache-control", "no-store")
    .header("content-security-policy", csp)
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
 * The browser-binding cookie of a sign-in, if the request carries exactly
 * one of the right shape. Its name starts with "__Secure-" wherever the API
 * is reached over HTTPS, so that a page served over plain HTTP cannot set it.
 */
const BROWSER_COOKIE_VALUE = /^[A-Za-z0-9_-]{43}$/;
function cookieValue(req: FastifyRequest, name: string): string | undefined {
  const header = req.headers.cookie;
  if (typeof header !== "string" || header.length > 8192) return undefined;
  const found: string[] = [];
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq !== -1 && part.slice(0, eq).trim() === name) found.push(part.slice(eq + 1).trim());
  }
  return found.length === 1 && BROWSER_COOKIE_VALUE.test(found[0]!) ? found[0] : undefined;
}

/** At most `width` of these run at once; at most `waiting` more wait. Beyond that the answer is undefined. */
export function gate(width: number, waiting: number) {
  let running = 0;
  const queue: (() => void)[] = [];
  return async <T>(fn: () => Promise<T>): Promise<T | undefined> => {
    if (running >= width) {
      if (queue.length >= waiting) return undefined;
      // The one that finishes hands its place over.
      await new Promise<void>((resolve) => queue.push(resolve));
    } else {
      running++;
    }
    try {
      return await fn();
    } finally {
      const next = queue.shift();
      if (next) next();
      else running--;
    }
  };
}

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
  // Where our own sign-in page lives: next to the callback, on the public address.
  const publicRoutes = m365 ? m365.redirectUri.replace(/\/callback$/, "") : "";
  // Over plain HTTP (local use only; server.ts refuses it elsewhere) a Secure cookie would never come back.
  const secure = !m365?.redirectUri.startsWith("http://");
  const BROWSER_COOKIE = secure ? "__Secure-cyreva-m365-sign-in" : "cyreva-m365-sign-in";
  const cookie = (value: string, maxAge: number) =>
    `${BROWSER_COOKIE}=${value}; Path=${ROUTES}; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;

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
      // What is made here is not a state and opens nothing at Microsoft: it
      // is a one-time token for our own page, tied to this clinic, this
      // caller, this session and the consent that is waiting now (its tenant
      // and its own state). Only its hash is stored. The state, the nonce
      // and the PKCE verifier are made when somebody presses "continue" on
      // that page, in the browser that will sign in.
      const start = newToken("m365s_");
      const expiresAt = (await c.query<{ at: Date }>("select now() + interval '15 minutes' as at")).rows[0]!.at;
      await c.query(
        `insert into integration_consent_states
           (state_hash, clinic_id, kind, started_by_kind, started_by_id, expires_at, purpose, tenant_id,
            started_with, consent_state_hash)
         values ($1, $2, $3, $4, $5, $6, 'verify', $7, $8, $9)`,
        [hashToken(start), clinic.id, KIND, p.kind, p.id, expiresAt, tenantId, session, consent],
      );
      await audit(c, clinic.id, `${p.kind}:${p.id}`, "integration.verify_started", {
        kind: KIND,
        tenant_id: tenantId,
        expires_at: expiresAt,
      });
      return {
        status: 201,
        body: {
          // An address of this API, never Microsoft's: the page there names
          // the clinic and its provider before anybody is sent to sign in.
          signInUrl: `${publicRoutes}/sign-in?t=${start}`,
          tenantId,
          expiresAt,
          signInSeconds: SIGN_IN_SECONDS,
        },
      };
    });
    return reply.status(out.status).send(out.body);
  });

  // Browser routes -----------------------------------------------------------
  // The sign-in page is opened by the administrator, and Microsoft redirects
  // the administrator's browser to the callback, after the consent and again
  // after the sign-in. There is no bearer token on any of them: a start
  // token or a state is the only thing that ties the request to a clinic,
  // which is why nothing that arrives here connects a clinic by itself.

  interface Started {
    clinic_id: string;
    started_by_kind: string;
    started_by_id: string;
  }
  interface StartedSignIn extends Started {
    tenant_id: string;
    code_verifier: string | null;
    nonce_hash: Buffer | null;
    outcome: "ok" | "wrong_browser";
  }

  /** One statement as the application role with no clinic scope: this is how a route learns which clinic a state belongs to. */
  async function unscoped<T extends pg.QueryResultRow>(sql: string, params: unknown[]): Promise<T | undefined> {
    const { client, done } = await checkout(pool);
    try {
      await client.query("begin");
      await client.query("set local role cyreva_app");
      await client.query("set local lock_timeout = '5s'");
      await client.query("set local statement_timeout = '15s'");
      const r = await client.query<T>(sql, params);
      await client.query("commit");
      return r.rows[0];
    } catch (err) {
      await client.query("rollback").catch(() => {});
      throw err;
    } finally {
      done();
    }
  }
  /** As unscoped, but every row of the answer. */
  async function unscopedRows<T extends pg.QueryResultRow>(sql: string, params: unknown[]): Promise<T[]> {
    const { client, done } = await checkout(pool);
    try {
      await client.query("begin");
      await client.query("set local role cyreva_app");
      await client.query("set local lock_timeout = '5s'");
      await client.query("set local statement_timeout = '15s'");
      const r = await client.query<T>(sql, params);
      await client.query("commit");
      return r.rows;
    } catch (err) {
      await client.query("rollback").catch(() => {});
      throw err;
    } finally {
      done();
    }
  }
  /** Consumes a state. */
  const consume = <T extends Started>(sql: string, state: string, ...more: unknown[]) =>
    unscoped<T>(sql, [hashToken(state), ...more]);

  // Requests beyond the rate limit, and answers that arrive by a way the API
  // does not accept, each cost one short statement. Two connections at most
  // are used for them, so a flood cannot take the pool from the rest of the API.
  const overLimit = gate(2, 5000);

  /**
   * The rate limit. Within it, a request goes ahead. Beyond it, the request
   * is turned away with 429 unless the state or start token it carries is a
   * live one: somebody else's made-up states, however many, do not keep a
   * real answer from arriving and being used up.
   */
  async function admitted(req: FastifyRequest, token: string): Promise<boolean> {
    if (allowed(req.ip, Date.now())) return true;
    try {
      const live = await overLimit(() =>
        unscoped<{ live: boolean }>("select integration_state_live($1) as live", [hashToken(token)]),
      );
      return live?.live === true;
    } catch (err) {
      req.log.warn({ code: (err as { code?: string }).code }, "could not look a state up for a request beyond the rate limit");
      return false;
    }
  }
  const busy = (reply: FastifyReply) => {
    void reply.header("retry-after", "60");
    return sendPage(reply, 429, PAGE_BUSY);
  };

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
   *
   * The state is spent by being presented, whatever comes with it. The code
   * is looked at only when the request also carries the cookie that was set
   * in the browser that pressed "continue" on our page: an address that was
   * copied out of one browser is worth nothing in another.
   */
  async function signInCallback(req: FastifyRequest, reply: FastifyReply, cfg: M365Options, state: string) {
    const query = (req.query ?? {}) as Record<string, unknown>;
    const browser = cookieValue(req, BROWSER_COOKIE);
    // The cookie has done its work, or was never this sign-in's.
    void reply.header("set-cookie", cookie("", 0));
    const started = await consume<StartedSignIn>(
      `select clinic_id, started_by_kind, started_by_id, tenant_id, code_verifier, nonce_hash, outcome
       from integration_verify_consume($1, $2)`,
      state,
      browser === undefined ? null : hashToken(browser),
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
    if (started.outcome !== "ok" || started.code_verifier === null || started.nonce_hash === null) {
      return refuse(400, { reason: "not_the_browser_that_started" });
    }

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
  // own API session; a technician or the AI operator cannot. A body that is
  // not exactly {"code": <a string of 1 to 64 characters>} is refused with
  // 400 and counts as nothing. Every string of that length submitted by the
  // clinic's manager while a confirmation is waiting counts as an attempt,
  // also one that is only spaces and hyphens.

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
        if (reason === "starter_session_ended") {
          return {
            status: 409,
            body: {
              error:
                "the session this sign-in was started in has ended, and the confirmation with it; start the sign-in again",
            },
          };
        }
        return { status: 409, body: { error: "no Microsoft 365 sign-in is waiting to be confirmed for this clinic" } };
      });
      return reply.status(out.status).send(out.body);
    },
  );

  /** The tenant's sign-in address for a start token, once, with the cookie that binds the answer to this browser. */
  async function beginSignIn(req: FastifyRequest, reply: FastifyReply, cfg: M365Options, start: string) {
    // The state ties Microsoft's redirect to this clinic and this sign-in.
    // The nonce comes back inside the signed ID token; only its hash is
    // kept. The PKCE verifier has to be kept until the code is redeemed, and
    // is erased the moment the state is used, expires or is cancelled. The
    // cookie's value is random and says nothing; only its hash is kept.
    const state = newToken("m365v_");
    const nonce = randomBytes(24).toString("base64url");
    const pkce = newPkce();
    const browser = randomBytes(32).toString("base64url");
    const begun = await unscoped<Started & { tenant_id: string; expires_at: Date }>(
      `select clinic_id, started_by_kind, started_by_id, tenant_id, expires_at
       from integration_sign_in_begin($1, $2, $3, $4, $5)`,
      [hashToken(start), hashToken(state), createHash("sha256").update(nonce).digest(), pkce.verifier, hashToken(browser)],
    );
    if (!begun) return sendPage(reply, 400, PAGE_FAILED);
    await inStateClinic(begun.clinic_id, (c) =>
      audit(c, begun.clinic_id, `${begun.started_by_kind}:${begun.started_by_id}`, "integration.sign_in_begun", {
        kind: KIND,
        tenant_id: begun.tenant_id,
        expires_at: begun.expires_at,
      }),
    );
    const location = signInUrl({
      clientId: cfg.clientId,
      tenantId: begun.tenant_id,
      redirectUri: cfg.redirectUri,
      state,
      nonce,
      codeChallenge: pkce.challenge,
    });
    return reply
      .status(303)
      .header("location", location)
      .header("set-cookie", cookie(browser, SIGN_IN_SECONDS))
      .header("cache-control", "no-store")
      .header("referrer-policy", "no-referrer")
      .header("x-content-type-options", "nosniff")
      .send();
  }

  /**
   * An answer that did not come as a GET with a query string. It is not
   * looked at: the state is spent, the refusal audited, and nothing is shown
   * but the failure page.
   */
  // A request that carries the state more than once is never an answer we
  // act on, but every state it names is still spent, wherever it stands
  // among the others and however many there are: otherwise naming the real
  // state after enough made-up ones would keep an answer address usable for
  // a later replay.
  //
  // What bounds the work is the size of the request, not a count of states:
  // a request head is at most 16 KB (Node's limit; a longer one is answered
  // 431 before any of this runs) and a form at most the API's 64 KB body
  // limit (413), so a request names at most some 360 well-formed states in
  // its address or 1,450 in a form. They are spent in one statement, on one
  // connection, and the request counts once against the rate limit.
  async function spend(req: FastifyRequest, via: "form_post" | "fragment" | "repeated"): Promise<void> {
    const body = typeof req.body === "string" ? req.body : "";
    await spendStates(req, new URLSearchParams(body).getAll("state"), via);
  }
  async function spendStates(req: FastifyRequest, given: string[], via: "form_post" | "fragment" | "repeated"): Promise<void> {
    const states = [...new Set(given.filter((v) => STATE.test(v)))];
    if (states.length === 0) return;
    // In the order of their hashes, so that two requests naming the same
    // states take the rows in the same order.
    const hashes = states.map((state) => hashToken(state)).sort(Buffer.compare);
    // Within the limit or beyond it, the states are spent; beyond it, in the narrow lane.
    const run = () =>
      unscopedRows<Started & { purpose: string; tenant_id: string | null }>(
        `select s.clinic_id, s.started_by_kind, s.started_by_id, s.purpose, s.tenant_id
         from unnest($1::bytea[]) with ordinality as named(state_hash, position)
         cross join lateral integration_state_spend(named.state_hash) s
         order by named.position`,
        [hashes],
      );
    const spent = (allowed(req.ip, Date.now()) ? await run() : await overLimit(run)) ?? [];
    for (const one of spent) {
      await inStateClinic(one.clinic_id, (c) =>
        audit(
          c,
          one.clinic_id,
          `${one.started_by_kind}:${one.started_by_id}`,
          one.purpose === "verify" ? "integration.verify_refused" : "integration.connect_refused",
          {
            kind: KIND,
            ...(one.tenant_id === null ? {} : { tenant_id: one.tenant_id }),
            reason: "answer_not_in_query",
            via,
          },
        ),
      );
    }
  }
  /**
   * Every value of "state" in the request's address, read from the address
   * itself, so that what is spent does not depend on how the framework's
   * query parser treats repeats or how many parameters it keeps.
   */
  function statesInAddress(req: FastifyRequest): string[] {
    const url = req.raw.url ?? "";
    const at = url.indexOf("?");
    return at === -1 ? [] : new URLSearchParams(url.slice(at + 1)).getAll("state");
  }

  // These routes live in a scope of their own so that the form parser below
  // exists for them and for no other route of the API.
  void app.register(async (scope) => {
    // A form body is kept as text and read by the handler; it is at most the
    // API's body limit, and is never logged.
    scope.addContentTypeParser("application/x-www-form-urlencoded", { parseAs: "string" }, (_req, body, done) => {
      done(null, body);
    });

    // Step two starts here. GET shows whom the link is for and changes
    // nothing, so a link preview or a mail scanner does not use the link up.
    // POST (the page's own button) exchanges the start token for a state,
    // sets the cookie and sends the browser to Microsoft.
    const signInPage = async (req: FastifyRequest, reply: FastifyReply) => {
      const start = single((req.query ?? {}) as Record<string, unknown>, "t");
      if (start === undefined || !START.test(start)) return sendPage(reply, 400, PAGE_FAILED);
      if (!(await admitted(req, start))) return busy(reply);
      if (!m365) return sendPage(reply, 503, PAGE_FAILED);
      // A form on another site may not press the button for the administrator:
      // such a POST is answered like a GET, with the page and its names.
      const site = req.headers["sec-fetch-site"];
      if (req.method === "POST" && (site === undefined || site === "same-origin")) {
        return beginSignIn(req, reply, m365, start);
      }
      const forWhom = await unscoped<{ clinic_name: string; provider_name: string }>(
        "select clinic_name, provider_name from integration_sign_in_start($1)",
        [hashToken(start)],
      );
      if (!forWhom) return sendPage(reply, 400, PAGE_FAILED);
      return sendPage(reply, 200, startPage(forWhom.clinic_name, forWhom.provider_name), CSP_START);
    };
    // No HEAD twin on any of these: a link checker's HEAD request gets 404.
    scope.get(`${ROUTES}/sign-in`, { config: { public: true }, exposeHeadRoute: false }, signInPage);
    scope.post(`${ROUTES}/sign-in`, { config: { public: true } }, signInPage);

    scope.get(
      `${ROUTES}/callback`,
      // No HEAD twin: a link checker's HEAD request must not spend the state.
      { config: { public: true }, exposeHeadRoute: false },
      async (req, reply) => {
        const named = statesInAddress(req);
        // No state in the query at all: not an answer the server can see.
        // The page's script deals with one that is in the fragment.
        if (named.length === 0) return sendPage(reply, 400, PAGE_FRAGMENT, CSP_FRAGMENT);
        // The shape of the state is checked next: it costs nothing, and a
        // request that cannot be a callback of ours uses up nobody's allowance.
        if (named.length > 1) {
          await spendStates(req, named, "repeated");
          return sendPage(reply, 400, PAGE_FAILED);
        }
        // Exactly one in the address. Fastify's own reading of the query must
        // agree, or the request is not acted on (and its state is spent).
        const query = (req.query ?? {}) as Record<string, unknown>;
        if (single(query, "state") !== named[0]) {
          await spendStates(req, named, "repeated");
          return sendPage(reply, 400, PAGE_FAILED);
        }
        const state = single(query, "state");
        const shape = state === undefined ? null : STATE.exec(state);
        if (state === undefined || shape === null) return sendPage(reply, 400, PAGE_FAILED);
        if (!(await admitted(req, state))) return busy(reply);
        if (!m365) return sendPage(reply, 503, PAGE_FAILED);
        return shape[1] === "v" ? signInCallback(req, reply, m365, state) : consentCallback(req, reply, state);
      },
    );

    // response_mode=form_post: Microsoft's answer arrives as a form. It is
    // never used. Its state is spent and the failure page is all there is.
    scope.post(`${ROUTES}/callback`, { config: { public: true } }, async (req, reply) => {
      await spend(req, "form_post");
      return sendPage(reply, 400, PAGE_FAILED);
    });
    // response_mode=fragment: the failure page's script hands the state in. The answer says nothing.
    scope.post(`${ROUTES}/callback/spend`, { config: { public: true } }, async (req, reply) => {
      await spend(req, "fragment");
      return reply.status(204).header("cache-control", "no-store").send();
    });
  });

  // Status, disconnect and lists ----------------------------------------------

  app.get("/v1/clinics/:clinicId/integrations/microsoft365", async (req, reply) => {
    // The tenant's name is the tenant's text, returned bare: not for the AI operator (ADR 0011).
    requireKind(req, "technician", "manager");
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
    // Not open to the AI operator: the names in this list are the tenant's own text and are returned
    // bare here. It is handed an alert's account, marked, with its task (ADR 0011).
    requireKind(req, "technician", "manager");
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
    requireKind(req, "technician", "manager"); // as for identity-accounts: tenant-written names, returned bare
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
