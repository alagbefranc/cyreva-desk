/**
 * Microsoft Graph client for one multi-tenant app registration, using
 * application permissions. One access token per clinic tenant, obtained with
 * the client-credentials grant.
 *
 * Nothing in this file writes a log. Errors carry an HTTP status and, at
 * most, Graph's short error code; never a response body, a token, or a URL
 * with a query string.
 */
import { createSign, randomUUID } from "node:crypto";
import { isGuid, type Credential } from "./credentials.ts";
import { SignInError, validateIdToken } from "./oidc.ts";

export interface FetchResponse {
  readonly status: number;
  readonly headers: { get(name: string): string | null };
  text(): Promise<string>;
}

export type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string; signal: AbortSignal },
) => Promise<FetchResponse>;

export type GraphErrorKind = "http" | "timeout" | "network" | "protocol" | "input" | "deadline";

/** Options for one call. */
export interface CallOptions {
  /**
   * When the caller stops waiting, in milliseconds on the client's clock
   * (Date.now unless another was injected). No request is sent after it, no
   * retry wait runs past it, and a request in flight is given only the time
   * left. Several calls can share one deadline.
   */
  deadline?: number;
}

/** What a sign-in at the tenant's authorize endpoint came back with, and what it must match. */
export interface SignInProof {
  /** The authorization code from the redirect. */
  code: string;
  /** The redirect URI the sign-in was started with. */
  redirectUri: string;
  /** The PKCE verifier whose challenge was in the sign-in address. */
  codeVerifier: string;
  /** SHA-256 of the nonce that was in the sign-in address. */
  nonceSha256: Buffer;
}

export class GraphError extends Error {
  readonly kind: GraphErrorKind;
  /** HTTP status, or 0 when there was no response. */
  readonly status: number;
  /** Graph's or the token endpoint's error code, reduced to safe characters. May be empty. */
  readonly code: string;
  /**
   * How long the server asked us to stay away, in milliseconds, when the
   * call ended on a 429 or 503 that carried a Retry-After header (after the
   * client's own retries, or because the wait did not fit the deadline).
   * At most a day. Undefined otherwise.
   */
  readonly retryAfterMs: number | undefined;

  constructor(kind: GraphErrorKind, what: string, status = 0, code = "", retryAfterMs?: number) {
    super(kind === "http" ? `${what}: HTTP ${status}${code ? ` (${code})` : ""}` : `${what}: ${kind}`);
    this.name = "GraphError";
    this.kind = kind;
    this.status = status;
    this.code = code;
    this.retryAfterMs = retryAfterMs;
  }
}

export interface GraphClientOptions {
  clientId: string;
  credential: Credential;
  /** Defaults to the global fetch. Tests pass a fake Graph server here. */
  fetch?: FetchLike;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** Which thumbprint header a certificate assertion carries. Default "x5t#S256". */
  thumbprintHeader?: "x5t#S256" | "x5t";
  /** Per request. Default 10 s. */
  timeoutMs?: number;
  /** Extra attempts after a 429 or 503 (and 502/504 on reads). Default 3. */
  maxRetries?: number;
  /** Longest single wait a Retry-After header can ask for. Default 30 s. */
  maxRetryAfterMs?: number;
  /** Pages followed for one list. Default 200. */
  maxPages?: number;
}

export interface Organization {
  id: string;
  displayName: string;
}

export interface DirectoryUser {
  id: string;
  userPrincipalName: string;
  displayName: string;
  accountEnabled: boolean;
  userType: "member" | "guest";
  mail: string | null;
}

export interface IntuneDevice {
  id: string;
  deviceName: string;
  serialNumber: string | null;
  operatingSystem: string;
  osVersion: string;
  complianceState: string;
  isEncrypted: boolean | null;
  lastSyncDateTime: string | null;
}

/** Options for a list that may be cut short. */
export interface PageOptions extends CallOptions {
  /** Pages read at most for this list. Never more than the client's own maxPages. */
  maxPages?: number;
}

/**
 * A list that is allowed to end early. `complete` is false when the page
 * limit was reached or a page could not be read; `error` says why in the
 * second case. `rows` holds what was read before that, in the order read.
 */
export interface Paged<T> {
  rows: T[];
  complete: boolean;
  error?: GraphError;
}

/** One successful sign-in, as far as the detection rules need it. No token, no device detail. */
export interface SignIn {
  id: string;
  userId: string;
  /** ISO 8601, UTC. */
  createdDateTime: string;
  /** Two capital letters, or null when Microsoft gave no usable country. */
  country: string | null;
  city: string;
  ipAddress: string;
  appDisplayName: string;
  riskLevel: string;
  riskState: string;
}

/**
 * An inbox rule's metadata. `contains` is the text of the rule's own text
 * conditions (what the mailbox owner, or an intruder, typed into the rule),
 * lower-cased: subject, body, sender, header and recipient words. `people`
 * is the names and addresses of its "from" and "sent to" lists, lower-cased,
 * kept apart because a person's name or an address is matched more narrowly
 * (classifyInboxRule). No message is read.
 */
export interface InboxRule {
  id: string;
  displayName: string;
  isEnabled: boolean;
  forwardTo: string[];
  forwardAsAttachmentTo: string[];
  redirectTo: string[];
  delete: boolean;
  permanentDelete: boolean;
  markAsRead: boolean;
  /** The id of the folder mail is moved to (an opaque id, not a name), or null. */
  moveToFolder: string | null;
  contains: string[];
  people: string[];
  /** False when the rule has no condition at all: it applies to every message. */
  hasConditions: boolean;
  /**
   * Which of the rule's lists were longer than is read (RULE_LIST_MAX
   * entries each): "recipients" for the forward and redirect lists,
   * "conditions" for the word lists. Empty for every ordinary rule. A rule
   * that is cut is reported as such, never treated as clean.
   */
  truncated: ("recipients" | "conditions")[];
}

/** Entries read from one recipient list or one condition list of a rule. */
export const RULE_LIST_MAX = 1000;

/** A mailbox's rules. `mailbox` is false when the account has no mailbox Graph can read (404). */
export interface InboxRules extends Paged<InboxRule> {
  mailbox: boolean;
}

export interface PermissionGrant {
  id: string;
  /** Object id of the application's service principal. */
  clientId: string;
  consentType: string;
  /** The user who consented; null for a tenant-wide grant. */
  principalId: string | null;
  /** Scope names separated by spaces, as Graph gives them. */
  scope: string;
}

export interface ServicePrincipal {
  id: string;
  appId: string;
  appDisplayName: string;
  /** Null when the publisher is not verified. */
  verifiedPublisherId: string | null;
  /** The tenant the application is registered in. */
  appOwnerOrganizationId: string | null;
}

/** The one origin sign-ins and consents are sent to. */
export const LOGIN_ORIGIN = "https://login.microsoftonline.com";
const GRAPH_ORIGIN = "https://graph.microsoft.com";
const GRAPH_BASE = `${GRAPH_ORIGIN}/v1.0`;
const GRAPH_SCOPE = `${GRAPH_ORIGIN}/.default`;
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const ASSERTION_LIFETIME_S = 300;
const TOKEN_MARGIN_MS = 5 * 60 * 1000;
const MAX_BODY_CHARS = 16 * 1024 * 1024;

/**
 * Directory roles whose holders count as administrators, by role template
 * ID. Global Administrator must be readable; the others may be absent from
 * a tenant. IDs are from memory: check them against Microsoft's
 * "Microsoft Entra built-in roles" page before the app is registered.
 */
export const GLOBAL_ADMINISTRATOR_ROLE = "62e90394-69f5-4237-9190-012177145e10";
export const PRIVILEGED_ROLE_TEMPLATES: readonly string[] = [
  GLOBAL_ADMINISTRATOR_ROLE,
  "e8611ab8-c189-46e8-94e1-60213ab1f814", // Privileged Role Administrator
  "7be44c8a-adaf-4e2a-84d6-ab2649e08a13", // Privileged Authentication Administrator
  "fe930be7-5e62-47db-91af-98c3a49a38b1", // User Administrator
  "194ae4cb-b126-40b2-bd5b-6091b380977d", // Security Administrator
];

/** The admin-consent address a clinic's Microsoft administrator is sent to. */
export function adminConsentUrl(clientId: string, redirectUri: string, state: string): string {
  const q = new URLSearchParams({
    client_id: clientId,
    scope: GRAPH_SCOPE,
    redirect_uri: redirectUri,
    state,
  });
  return `${LOGIN_ORIGIN}/organizations/v2.0/adminconsent?${q.toString()}`;
}

/**
 * The address where an administrator signs in to prove they administer one
 * tenant: an OpenID Connect authorization-code request with PKCE, at that
 * tenant's own authority. Never "common" or "organizations", where an
 * administrator of any tenant could answer.
 */
export function signInUrl(p: {
  clientId: string;
  tenantId: string;
  redirectUri: string;
  state: string;
  nonce: string;
  codeChallenge: string;
}): string {
  if (!isGuid(p.tenantId)) throw new GraphError("input", "tenant ID is not a GUID");
  const q = new URLSearchParams({
    client_id: p.clientId,
    response_type: "code",
    response_mode: "query",
    redirect_uri: p.redirectUri,
    scope: "openid",
    state: p.state,
    nonce: p.nonce,
    code_challenge: p.codeChallenge,
    code_challenge_method: "S256",
    // Always ask which account: a browser that is already signed in must not answer silently.
    prompt: "select_account",
  });
  return `${LOGIN_ORIGIN}/${p.tenantId.toLowerCase()}/oauth2/v2.0/authorize?${q.toString()}`;
}

function safeCode(value: unknown): string {
  return typeof value === "string" && /^[A-Za-z0-9_.]{1,64}$/.test(value) ? value : "";
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const CONTROL = /[\u0000-\u001f\u007f]/g;

/**
 * Text a tenant wrote, made safe to carry: control characters become spaces,
 * and the result is cut to `max` UTF-16 units on a whole character, so a cut
 * never leaves half of a surrogate pair. Half a pair that was already in the
 * text becomes "?". A lone surrogate is not valid Unicode: JSON writes it as
 * an escape that Postgres refuses, and one such name would otherwise make a
 * whole batch unstorable.
 */
export function cleanText(v: unknown, max: number): string {
  if (typeof v !== "string") return "";
  let out = "";
  // One unit more than can be kept, so a pair that straddles the limit is seen whole and dropped.
  for (const ch of v.slice(0, max + 1).replace(CONTROL, " ")) {
    if (out.length + ch.length > max) break;
    const code = ch.charCodeAt(0);
    out += ch.length === 1 && code >= 0xd800 && code <= 0xdfff ? "?" : ch;
  }
  return out;
}

function text(v: unknown, max: number): string {
  return cleanText(v, max);
}

function timestamp(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const t = Date.parse(v);
  // Intune reports "never" as year 1.
  if (Number.isNaN(t) || t < Date.parse("1990-01-01T00:00:00Z")) return null;
  return new Date(t).toISOString();
}

interface CachedToken {
  token: string;
  expiresAt: number;
}

export class GraphClient {
  private readonly clientId: string;
  private readonly credential: Credential;
  private readonly fetchImpl: FetchLike;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly thumbprintHeader: "x5t#S256" | "x5t";
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly maxRetryAfterMs: number;
  private readonly maxPages: number;
  private readonly tokens = new Map<string, CachedToken>();
  private readonly pending = new Map<string, Promise<string>>();

  constructor(opts: GraphClientOptions) {
    if (!isGuid(opts.clientId)) throw new GraphError("input", "client ID is not a GUID");
    this.clientId = opts.clientId;
    this.credential = opts.credential;
    this.fetchImpl = opts.fetch ?? ((url, init) => fetch(url, init));
    this.now = opts.now ?? Date.now;
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.thumbprintHeader = opts.thumbprintHeader ?? "x5t#S256";
    this.timeoutMs = opts.timeoutMs ?? 10_000;
    this.maxRetries = opts.maxRetries ?? 3;
    this.maxRetryAfterMs = opts.maxRetryAfterMs ?? 30_000;
    this.maxPages = opts.maxPages ?? 200;
  }

  // Tokens -------------------------------------------------------------------

  private clientAssertion(audience: string): string {
    if (this.credential.kind !== "certificate") throw new GraphError("input", "no certificate");
    const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
    const nowS = Math.floor(this.now() / 1000);
    const thumbprint = this.thumbprintHeader === "x5t" ? this.credential.x5t : this.credential.x5tS256;
    const header = { alg: "RS256", typ: "JWT", [this.thumbprintHeader]: thumbprint };
    const claims = {
      aud: audience,
      iss: this.clientId,
      sub: this.clientId,
      jti: randomUUID(),
      iat: nowS,
      nbf: nowS,
      exp: nowS + ASSERTION_LIFETIME_S,
    };
    const signingInput = `${b64(header)}.${b64(claims)}`;
    const signature = createSign("RSA-SHA256").update(signingInput).sign(this.credential.privateKey, "base64url");
    return `${signingInput}.${signature}`;
  }

  /** Adds the app's own proof of identity to a token request. */
  private authenticate(form: URLSearchParams, tokenUrl: string): void {
    if (this.credential.kind === "secret") {
      form.set("client_secret", this.credential.secret);
    } else {
      form.set("client_assertion_type", ASSERTION_TYPE);
      form.set("client_assertion", this.clientAssertion(tokenUrl));
    }
  }

  private async requestToken(tenantId: string, deadline?: number): Promise<string> {
    const url = `${LOGIN_ORIGIN}/${tenantId}/oauth2/v2.0/token`;
    const form = new URLSearchParams({
      client_id: this.clientId,
      scope: GRAPH_SCOPE,
      grant_type: "client_credentials",
    });
    this.authenticate(form, url);
    const res = await this.send("token request", "POST", url, {
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form.toString(),
      retryGateway: false,
      deadline,
    });
    const body = parseJson(res.body);
    if (res.status !== 200) {
      throw new GraphError("http", "token request failed", res.status, isObject(body) ? safeCode(body.error) : "");
    }
    if (!isObject(body) || typeof body.access_token !== "string" || body.access_token === "") {
      throw new GraphError("protocol", "token response had no access token");
    }
    const lifetimeMs = (typeof body.expires_in === "number" && body.expires_in > 0 ? body.expires_in : 300) * 1000;
    // Stop using a token well before it expires; never for more than half its life if it is short.
    const usableMs = Math.max(lifetimeMs - TOKEN_MARGIN_MS, lifetimeMs / 2);
    this.tokens.set(tenantId, { token: body.access_token, expiresAt: this.now() + usableMs });
    return body.access_token;
  }

  /** An access token for one tenant, from the cache when it is still good. */
  private async token(tenantId: string, deadline?: number): Promise<string> {
    const cached = this.tokens.get(tenantId);
    if (cached && cached.expiresAt > this.now()) return cached.token;
    // Concurrent callers for one tenant share one token request.
    let p = this.pending.get(tenantId);
    if (!p) {
      p = this.requestToken(tenantId, deadline).finally(() => this.pending.delete(tenantId));
      this.pending.set(tenantId, p);
    }
    return p;
  }

  // Transport ----------------------------------------------------------------

  private retryDelayMs(header: string | null, attempt: number): number {
    let ms = 1000 * 2 ** attempt;
    if (header !== null) {
      const seconds = Number(header);
      if (header.trim() !== "" && Number.isFinite(seconds)) {
        ms = seconds * 1000;
      } else {
        const date = Date.parse(header);
        if (!Number.isNaN(date)) ms = date - this.now();
      }
    }
    return Math.min(Math.max(ms, 0), this.maxRetryAfterMs);
  }

  /**
   * One HTTP exchange with a timeout, repeated only when the server says the
   * request was not processed: 429 or 503, and 502/504 when retryGateway is
   * set (reads). A timeout or a broken connection is never retried here,
   * because for a write the outcome is unknown.
   *
   * With a deadline: nothing is sent once it has passed (kind "deadline": this
   * call changed nothing), a retry wait that would run past it is not started
   * and the throttled answer is returned instead, and a request is given at
   * most the time that is left.
   */
  private async send(
    what: string,
    method: string,
    url: string,
    opts: {
      headers: Record<string, string>;
      body?: string;
      retryGateway: boolean;
      deadline: number | undefined;
      maxRetries?: number;
    },
  ): Promise<{ status: number; body: string; retryAfterMs?: number }> {
    const left = () => (opts.deadline === undefined ? Number.POSITIVE_INFINITY : opts.deadline - this.now());
    // What the server asked for, not what this client is willing to sleep.
    const asked = (res: FetchResponse) => {
      const header = res.headers.get("retry-after");
      if (header === null) return {};
      const seconds = Number(header);
      const date = Date.parse(header);
      const ms = header.trim() !== "" && Number.isFinite(seconds) ? seconds * 1000 : Number.isNaN(date) ? Number.NaN : date - this.now();
      return Number.isNaN(ms) ? {} : { retryAfterMs: Math.min(Math.max(Math.ceil(ms), 0), 24 * 60 * 60 * 1000) };
    };
    for (let attempt = 0; ; attempt++) {
      if (left() <= 0) throw new GraphError("deadline", what);
      let res: FetchResponse;
      let body: string;
      try {
        res = await this.fetchImpl(url, {
          method,
          headers: opts.headers,
          ...(opts.body === undefined ? {} : { body: opts.body }),
          signal: AbortSignal.timeout(Math.max(1, Math.min(this.timeoutMs, left()))),
        });
        body = await res.text();
      } catch (err) {
        const name = (err as { name?: string }).name;
        throw new GraphError(name === "TimeoutError" || name === "AbortError" ? "timeout" : "network", what);
      }
      if (body.length > MAX_BODY_CHARS) throw new GraphError("protocol", `${what}: response too large`);
      const retryable =
        res.status === 429 || res.status === 503 || (opts.retryGateway && (res.status === 502 || res.status === 504));
      if (!retryable) return { status: res.status, body };
      if (attempt >= (opts.maxRetries ?? this.maxRetries)) return { status: res.status, body, ...asked(res) };
      const wait = this.retryDelayMs(res.headers.get("retry-after"), attempt);
      // Not enough time left to wait and try again: report the throttling as it is.
      if (wait >= left()) return { status: res.status, body, ...asked(res) };
      await this.sleep(wait);
    }
  }

  /** An authenticated Graph call. A 401 drops the cached token and is tried once more. */
  private async call(
    tenantId: string,
    method: "GET" | "POST" | "PATCH",
    url: string,
    json?: unknown,
    deadline?: number,
  ): Promise<{ status: number; body: string; retryAfterMs?: number }> {
    if (!isGuid(tenantId)) throw new GraphError("input", "tenant ID is not a GUID");
    for (let attempt = 0; ; attempt++) {
      const token = await this.token(tenantId, deadline);
      const res = await this.send("Graph request", method, url, {
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json",
          ...(json === undefined ? {} : { "content-type": "application/json" }),
        },
        ...(json === undefined ? {} : { body: JSON.stringify(json) }),
        retryGateway: method === "GET",
        deadline,
      });
      if (res.status === 401 && attempt === 0) {
        this.tokens.delete(tenantId);
        continue;
      }
      return res;
    }
  }

  private fail(status: number, body: string, retryAfterMs?: number): never {
    const parsed = parseJson(body);
    const err = isObject(parsed) && isObject(parsed.error) ? parsed.error : {};
    throw new GraphError("http", "Graph request failed", status, safeCode(err.code), retryAfterMs);
  }

  private async getJson(tenantId: string, url: string, deadline?: number): Promise<Record<string, unknown>> {
    const res = await this.call(tenantId, "GET", url, undefined, deadline);
    if (res.status !== 200) this.fail(res.status, res.body, res.retryAfterMs);
    const parsed = parseJson(res.body);
    if (!isObject(parsed)) throw new GraphError("protocol", "Graph response was not a JSON object");
    return parsed;
  }

  /** The address of the next page, or null at the end. Followed only on the Graph host, over HTTPS. */
  private nextLink(body: Record<string, unknown>): string | null {
    const next = body["@odata.nextLink"];
    if (next === undefined || next === null) return null;
    let parsed: URL | undefined;
    try {
      parsed = new URL(String(next));
    } catch {
      parsed = undefined;
    }
    if (!parsed || parsed.origin !== GRAPH_ORIGIN || parsed.username !== "" || parsed.password !== "") {
      throw new GraphError("protocol", "next link does not point at Microsoft Graph");
    }
    return parsed.toString();
  }

  /**
   * Reads a collection page by page and stops, without failing, at
   * opts.maxPages or at the first page that cannot be read: what was read
   * up to there is returned with `complete: false` (and the error, if that
   * was why). Null when the very first page is refused with 403: the tenant
   * has not the licence or the app not the permission. Only a programming
   * error (a bad tenant ID) is thrown.
   */
  private async listPaged(
    tenantId: string,
    path: string,
    opts: PageOptions,
  ): Promise<Paged<Record<string, unknown>> | null> {
    const max = Math.max(1, Math.min(opts.maxPages ?? this.maxPages, this.maxPages));
    const rows: Record<string, unknown>[] = [];
    let url: string | null = `${GRAPH_BASE}${path}`;
    for (let page = 0; url !== null; page++) {
      if (page >= max) return { rows, complete: false };
      try {
        const body = await this.getJson(tenantId, url, opts.deadline);
        if (!Array.isArray(body.value)) throw new GraphError("protocol", "Graph list had no value array");
        for (const item of body.value) if (isObject(item)) rows.push(item);
        url = this.nextLink(body);
      } catch (err) {
        if (!(err instanceof GraphError) || err.kind === "input") throw err;
        if (page === 0 && err.kind === "http" && err.status === 403) return null;
        return { rows, complete: false, error: err };
      }
    }
    return { rows, complete: true };
  }

  /** Reads every page of a collection. A next link is followed only on the Graph host, over HTTPS. */
  private async list(tenantId: string, path: string, deadline?: number): Promise<Record<string, unknown>[]> {
    const items: Record<string, unknown>[] = [];
    let url = `${GRAPH_BASE}${path}`;
    for (let page = 0; ; page++) {
      if (page >= this.maxPages) throw new GraphError("protocol", "too many pages");
      const body = await this.getJson(tenantId, url, deadline);
      if (!Array.isArray(body.value)) throw new GraphError("protocol", "Graph list had no value array");
      for (const item of body.value) if (isObject(item)) items.push(item);
      const next = this.nextLink(body);
      if (next === null) return items;
      url = next;
    }
  }

  /** A list the tenant may not be licensed for: 403 means "not known", not failure. */
  private async optionalList(
    tenantId: string,
    path: string,
    deadline?: number,
  ): Promise<Record<string, unknown>[] | null> {
    try {
      return await this.list(tenantId, path, deadline);
    } catch (err) {
      if (err instanceof GraphError && err.kind === "http" && err.status === 403) return null;
      throw err;
    }
  }

  // Reads --------------------------------------------------------------------

  /** The tenant's own record. Succeeds only if the app has been consented to in that tenant. */
  async getOrganization(tenantId: string, opts: CallOptions = {}): Promise<Organization> {
    const rows = await this.list(tenantId, "/organization?$select=id,displayName", opts.deadline);
    const org = rows.find((r) => typeof r.id === "string" && r.id.toLowerCase() === tenantId.toLowerCase());
    if (!org) throw new GraphError("protocol", "organisation record does not match the tenant");
    return { id: tenantId.toLowerCase(), displayName: text(org.displayName, 256) };
  }

  async listUsers(tenantId: string, opts: CallOptions = {}): Promise<DirectoryUser[]> {
    const rows = await this.list(
      tenantId,
      "/users?$select=id,userPrincipalName,displayName,accountEnabled,userType,mail&$top=999",
      opts.deadline,
    );
    const users: DirectoryUser[] = [];
    for (const r of rows) {
      if (!isGuid(r.id) || typeof r.userPrincipalName !== "string" || r.userPrincipalName === "") continue;
      users.push({
        id: r.id.toLowerCase(),
        userPrincipalName: text(r.userPrincipalName, 256),
        displayName: text(r.displayName, 256),
        accountEnabled: r.accountEnabled === true,
        userType: typeof r.userType === "string" && r.userType.toLowerCase() === "guest" ? "guest" : "member",
        mail: typeof r.mail === "string" && r.mail !== "" ? text(r.mail, 256) : null,
      });
    }
    return users;
  }

  /**
   * IDs of the direct members of the privileged directory roles. A role that
   * is not activated in the tenant (404) has no members; Global
   * Administrator always exists, so a 404 for it is an error.
   */
  async listPrivilegedRoleMembers(tenantId: string, opts: CallOptions = {}): Promise<Set<string>> {
    const ids = new Set<string>();
    for (const role of PRIVILEGED_ROLE_TEMPLATES) {
      let rows: Record<string, unknown>[];
      try {
        rows = await this.list(tenantId, `/directoryRoles(roleTemplateId='${role}')/members?$select=id`, opts.deadline);
      } catch (err) {
        const missing = err instanceof GraphError && err.kind === "http" && err.status === 404;
        if (missing && role !== GLOBAL_ADMINISTRATOR_ROLE) continue;
        throw err;
      }
      for (const r of rows) if (isGuid(r.id)) ids.add(r.id.toLowerCase());
    }
    return ids;
  }

  /** User ID to "has registered for MFA". Null when the report cannot be read (403: needs Entra ID P1). */
  async listMfaRegistration(tenantId: string, opts: CallOptions = {}): Promise<Map<string, boolean> | null> {
    const rows = await this.optionalList(
      tenantId,
      "/reports/authenticationMethods/userRegistrationDetails?$select=id,isMfaRegistered",
      opts.deadline,
    );
    if (rows === null) return null;
    const out = new Map<string, boolean>();
    for (const r of rows) {
      if (isGuid(r.id) && typeof r.isMfaRegistered === "boolean") out.set(r.id.toLowerCase(), r.isMfaRegistered);
    }
    return out;
  }

  /** Intune's devices. Null when device management cannot be read (403: no Intune licence or no permission). */
  async listManagedDevices(tenantId: string, opts: CallOptions = {}): Promise<IntuneDevice[] | null> {
    const rows = await this.optionalList(
      tenantId,
      "/deviceManagement/managedDevices?$select=id,deviceName,serialNumber,operatingSystem,osVersion,complianceState,isEncrypted,lastSyncDateTime",
      opts.deadline,
    );
    if (rows === null) return null;
    const devices: IntuneDevice[] = [];
    for (const r of rows) {
      if (!isGuid(r.id)) continue;
      const serial = text(r.serialNumber, 128);
      devices.push({
        id: r.id.toLowerCase(),
        deviceName: text(r.deviceName, 256),
        serialNumber: serial === "" ? null : serial,
        operatingSystem: text(r.operatingSystem, 64),
        osVersion: text(r.osVersion, 64),
        complianceState: text(r.complianceState, 32) || "unknown",
        isEncrypted: typeof r.isEncrypted === "boolean" ? r.isEncrypted : null,
        lastSyncDateTime: timestamp(r.lastSyncDateTime),
      });
    }
    return devices;
  }

  // Reads for account takeover detection ---------------------------------------
  // All GET. None of them reads a message, an attachment or a file. Endpoint,
  // field and permission names are from memory (ADR 0010 lists every one).

  /**
   * Successful sign-ins from `since` on, oldest first, so that a list cut
   * short at its page limit is a prefix and the caller can carry on from its
   * last row. Null: the sign-in log cannot be read (403).
   */
  async listSignIns(
    tenantId: string,
    since: Date,
    opts: PageOptions & {
      /**
       * Only the sign-ins Microsoft rates as at risk or confirmed
       * compromised NOW. A verdict is often written after the sign-in, so
       * this is asked over a longer stretch than the cursor's reading. This
       * list is asked for NEWEST first: it is read again whole each time, not
       * carried on from, so when it is cut at the page limit what is left
       * out is the oldest, which earlier readings had the most chances to see.
       */
      riskyOnly?: boolean;
    } = {},
  ): Promise<Paged<SignIn> | null> {
    if (Number.isNaN(since.getTime())) throw new GraphError("input", "since is not a time");
    const filter =
      `createdDateTime ge ${since.toISOString()} and status/errorCode eq 0` +
      (opts.riskyOnly ? " and (riskState eq 'atRisk' or riskState eq 'confirmedCompromised')" : "");
    const page = await this.listPaged(
      tenantId,
      `/auditLogs/signIns?$filter=${encodeURIComponent(filter)}&$orderby=${encodeURIComponent(opts.riskyOnly ? "createdDateTime desc" : "createdDateTime asc")}&$top=100`,
      opts,
    );
    if (page === null) return null;
    const rows: SignIn[] = [];
    for (const r of page.rows) {
      const at = timestamp(r.createdDateTime);
      const status = isObject(r.status) ? r.status : {};
      // Asked for in the filter, and checked again: a failed sign-in is not a signal.
      if (typeof r.id !== "string" || !/^[A-Za-z0-9-]{1,64}$/.test(r.id) || !isGuid(r.userId) || at === null) continue;
      if (status.errorCode !== 0) continue;
      const location = isObject(r.location) ? r.location : {};
      const country = typeof location.countryOrRegion === "string" ? location.countryOrRegion.trim().toUpperCase() : "";
      rows.push({
        id: r.id,
        userId: r.userId.toLowerCase(),
        createdDateTime: at,
        country: /^[A-Z]{2}$/.test(country) ? country : null,
        city: text(location.city, 128),
        ipAddress: typeof r.ipAddress === "string" && /^[0-9A-Fa-f.:]{2,45}$/.test(r.ipAddress) ? r.ipAddress : "",
        appDisplayName: text(r.appDisplayName, 256),
        riskLevel: typeof r.riskLevelDuringSignIn === "string" ? r.riskLevelDuringSignIn.slice(0, 32) : "",
        riskState: typeof r.riskState === "string" ? r.riskState.slice(0, 32) : "",
      });
    }
    return { ...page, rows };
  }

  /**
   * The inbox rules of one mailbox: names, conditions and actions. Null when
   * rules cannot be read at all (403); `mailbox: false` when this account
   * has no mailbox (404).
   */
  async listInboxRules(tenantId: string, userId: string, opts: PageOptions = {}): Promise<InboxRules | null> {
    // The ID becomes part of the path, so it must be exactly a GUID.
    if (!isGuid(userId)) throw new GraphError("input", "user ID is not a GUID");
    const page = await this.listPaged(tenantId, `/users/${userId.toLowerCase()}/mailFolders/inbox/messageRules`, opts);
    if (page === null) return null;
    if (page.rows.length === 0 && page.error?.kind === "http" && page.error.status === 404) {
      return { rows: [], complete: true, mailbox: false };
    }
    // Every entry of a list is looked at, up to RULE_LIST_MAX; a list longer
    // than that marks the rule as cut, so it is reported and not passed as clean.
    let cut = new Set<"recipients" | "conditions">();
    const addresses = (v: unknown): string[] => {
      const out: string[] = [];
      const list = Array.isArray(v) ? v : [];
      if (list.length > RULE_LIST_MAX) cut.add("recipients");
      for (const item of list.slice(0, RULE_LIST_MAX)) {
        const email = isObject(item) && isObject(item.emailAddress) ? item.emailAddress.address : undefined;
        if (typeof email === "string" && email !== "") out.push(text(email, 320));
      }
      return out;
    };
    const words = (v: unknown): string[] => {
      const list = Array.isArray(v) ? v : [];
      if (list.length > RULE_LIST_MAX) cut.add("conditions");
      return list
        .slice(0, RULE_LIST_MAX)
        .filter((w): w is string => typeof w === "string")
        .map((w) => text(w, 256).toLowerCase());
    };
    // The names and addresses of a condition's list of people ("from", "sent to"), as condition text.
    const people = (v: unknown): string[] => {
      const list = Array.isArray(v) ? v : [];
      if (list.length > RULE_LIST_MAX) cut.add("conditions");
      const out: string[] = [];
      for (const item of list.slice(0, RULE_LIST_MAX)) {
        const who = isObject(item) && isObject(item.emailAddress) ? item.emailAddress : {};
        for (const part of [who.name, who.address]) {
          if (typeof part === "string" && part !== "") out.push(text(part, 320).toLowerCase());
        }
      }
      return out;
    };
    // A condition that is set: anything but null, false, an empty list or empty text.
    const isSet = (v: unknown) => !(v === null || v === undefined || v === false || v === "" || (Array.isArray(v) && v.length === 0));
    const rows: InboxRule[] = [];
    for (const r of page.rows) {
      if (typeof r.id !== "string" || r.id === "" || r.id.length > 512) continue;
      const actions = isObject(r.actions) ? r.actions : {};
      const conditions = isObject(r.conditions) ? r.conditions : {};
      cut = new Set();
      const lists = {
        forwardTo: addresses(actions.forwardTo),
        forwardAsAttachmentTo: addresses(actions.forwardAsAttachmentTo),
        redirectTo: addresses(actions.redirectTo),
        contains: [
          ...words(conditions.subjectContains),
          ...words(conditions.bodyContains),
          ...words(conditions.bodyOrSubjectContains),
          ...words(conditions.senderContains),
          ...words(conditions.headerContains),
          ...words(conditions.recipientContains),
        ],
        people: [...people(conditions.fromAddresses), ...people(conditions.sentToAddresses)],
      };
      rows.push({
        id: r.id,
        displayName: text(r.displayName, 256),
        isEnabled: r.isEnabled !== false,
        ...lists,
        hasConditions: Object.values(conditions).some(isSet),
        delete: actions.delete === true,
        permanentDelete: actions.permanentDelete === true,
        markAsRead: actions.markAsRead === true,
        moveToFolder:
          typeof actions.moveToFolder === "string" && actions.moveToFolder !== "" ? actions.moveToFolder.slice(0, 512) : null,
        truncated: [...cut].sort(),
      });
    }
    return { ...page, rows, mailbox: true };
  }

  /** Delegated permission grants (who consented to which application, for which scopes). Null on 403. */
  async listPermissionGrants(tenantId: string, opts: PageOptions = {}): Promise<Paged<PermissionGrant> | null> {
    const page = await this.listPaged(tenantId, "/oauth2PermissionGrants?$top=200", opts);
    if (page === null) return null;
    const rows: PermissionGrant[] = [];
    for (const r of page.rows) {
      if (typeof r.id !== "string" || r.id === "" || r.id.length > 256 || !isGuid(r.clientId)) continue;
      rows.push({
        id: r.id,
        clientId: r.clientId.toLowerCase(),
        consentType: typeof r.consentType === "string" ? r.consentType.slice(0, 32) : "",
        principalId: isGuid(r.principalId) ? r.principalId.toLowerCase() : null,
        scope: typeof r.scope === "string" ? r.scope.slice(0, 4096) : "",
      });
    }
    return { ...page, rows };
  }

  /** One application's service principal, by object id. Null when it does not exist (404). */
  async getServicePrincipal(tenantId: string, id: string, opts: CallOptions = {}): Promise<ServicePrincipal | null> {
    if (!isGuid(id)) throw new GraphError("input", "service principal ID is not a GUID");
    let r: Record<string, unknown>;
    try {
      r = await this.getJson(
        tenantId,
        `${GRAPH_BASE}/servicePrincipals/${id.toLowerCase()}?$select=id,appId,appDisplayName,verifiedPublisher,appOwnerOrganizationId`,
        opts.deadline,
      );
    } catch (err) {
      if (err instanceof GraphError && err.kind === "http" && err.status === 404) return null;
      throw err;
    }
    const publisher = isObject(r.verifiedPublisher) ? r.verifiedPublisher.verifiedPublisherId : undefined;
    return {
      id: id.toLowerCase(),
      appId: isGuid(r.appId) ? r.appId.toLowerCase() : "",
      appDisplayName: text(r.appDisplayName, 256),
      verifiedPublisherId: typeof publisher === "string" && publisher !== "" ? publisher.slice(0, 64) : null,
      appOwnerOrganizationId: isGuid(r.appOwnerOrganizationId) ? r.appOwnerOrganizationId.toLowerCase() : null,
    };
  }

  /**
   * The tenant's verified domain names, lower-cased. Null on 403. A list
   * that could not be read to its end is an error, never a shorter list:
   * a missing domain would make the clinic's own addresses look external.
   */
  async listVerifiedDomains(tenantId: string, opts: PageOptions = {}): Promise<string[] | null> {
    const page = await this.listPaged(tenantId, "/domains?$select=id,isVerified", opts);
    if (page === null) return null;
    if (page.error) throw page.error;
    if (!page.complete) throw new GraphError("protocol", "too many pages");
    const out: string[] = [];
    for (const r of page.rows) {
      if (typeof r.id === "string" && r.isVerified === true && /^[A-Za-z0-9.-]{1,253}$/.test(r.id)) out.push(r.id.toLowerCase());
    }
    return out;
  }

  // Writes -------------------------------------------------------------------

  private async write(
    tenantId: string,
    method: "POST" | "PATCH",
    userId: string,
    suffix: string,
    json: unknown,
    deadline: number | undefined,
  ) {
    // The ID becomes part of the path, so it must be exactly a GUID.
    if (!isGuid(userId)) throw new GraphError("input", "user ID is not a GUID");
    const url = `${GRAPH_BASE}/users/${userId.toLowerCase()}${suffix}`;
    const res = await this.call(tenantId, method, url, json, deadline);
    if (res.status < 200 || res.status > 299) this.fail(res.status, res.body, res.retryAfterMs);
  }

  /** Invalidates the user's refresh tokens and session cookies. */
  async revokeSignInSessions(tenantId: string, userId: string, opts: CallOptions = {}): Promise<void> {
    await this.write(tenantId, "POST", userId, "/revokeSignInSessions", undefined, opts.deadline);
  }

  /** Blocks or allows sign-in for the account. */
  async setAccountEnabled(tenantId: string, userId: string, enabled: boolean, opts: CallOptions = {}): Promise<void> {
    await this.write(tenantId, "PATCH", userId, "", { accountEnabled: enabled }, opts.deadline);
  }

  // Administrator sign-in -------------------------------------------------------

  /**
   * Finishes an OpenID Connect sign-in that was started with signInUrl for
   * this tenant, and accepts it only if it proves a Global Administrator of
   * exactly this tenant:
   *   - the code is redeemed at the tenant's own token endpoint, with the
   *     PKCE verifier and the app's credential;
   *   - the ID token is RS256, signed by a key the tenant publishes (fetched
   *     from the tenant's key address with the injected fetch, matched by kid);
   *   - iss and tid are this tenant, aud is this app, it has not expired, the
   *     nonce is the one the sign-in was started with;
   *   - wids holds the Global Administrator role template ID.
   * Throws SignInError with a short reason otherwise. Returns the person's
   * object ID. No access token is kept and Graph is not called.
   */
  async verifyAdministratorSignIn(
    tenantId: string,
    proof: SignInProof,
    opts: CallOptions = {},
  ): Promise<{ objectId: string | null }> {
    if (!isGuid(tenantId)) throw new GraphError("input", "tenant ID is not a GUID");
    const tenant = tenantId.toLowerCase();
    const tokenUrl = `${LOGIN_ORIGIN}/${tenant}/oauth2/v2.0/token`;
    const form = new URLSearchParams({
      client_id: this.clientId,
      grant_type: "authorization_code",
      code: proof.code,
      redirect_uri: proof.redirectUri,
      code_verifier: proof.codeVerifier,
    });
    this.authenticate(form, tokenUrl);
    let idToken: unknown;
    try {
      // Sent once: a code is single use, so nothing is gained by trying again.
      const res = await this.send("sign-in code", "POST", tokenUrl, {
        headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
        body: form.toString(),
        retryGateway: false,
        deadline: opts.deadline,
        maxRetries: 0,
      });
      const body = res.status === 200 ? parseJson(res.body) : undefined;
      idToken = isObject(body) ? body.id_token : undefined;
    } catch {
      idToken = undefined;
    }
    if (typeof idToken !== "string" || idToken === "") throw new SignInError("token_exchange_failed");

    let jwks: unknown;
    try {
      const res = await this.send("signing keys", "GET", `${LOGIN_ORIGIN}/${tenant}/discovery/v2.0/keys`, {
        headers: { accept: "application/json" },
        retryGateway: true,
        deadline: opts.deadline,
      });
      jwks = res.status === 200 ? parseJson(res.body) : undefined;
    } catch {
      jwks = undefined;
    }
    if (jwks === undefined) throw new SignInError("keys_unavailable");

    return validateIdToken(idToken, jwks, {
      tenantId: tenant,
      clientId: this.clientId,
      nonceSha256: proof.nonceSha256,
      requiredRole: GLOBAL_ADMINISTRATOR_ROLE,
      nowMs: this.now(),
    });
  }
}
