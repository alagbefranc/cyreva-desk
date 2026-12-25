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

  constructor(kind: GraphErrorKind, what: string, status = 0, code = "") {
    super(kind === "http" ? `${what}: HTTP ${status}${code ? ` (${code})` : ""}` : `${what}: ${kind}`);
    this.name = "GraphError";
    this.kind = kind;
    this.status = status;
    this.code = code;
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

function text(v: unknown, max: number): string {
  return typeof v === "string" ? v.replace(CONTROL, " ").slice(0, max) : "";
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
  ): Promise<{ status: number; body: string }> {
    const left = () => (opts.deadline === undefined ? Number.POSITIVE_INFINITY : opts.deadline - this.now());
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
      if (!retryable || attempt >= (opts.maxRetries ?? this.maxRetries)) return { status: res.status, body };
      const wait = this.retryDelayMs(res.headers.get("retry-after"), attempt);
      // Not enough time left to wait and try again: report the throttling as it is.
      if (wait >= left()) return { status: res.status, body };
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
  ): Promise<{ status: number; body: string }> {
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

  private fail(status: number, body: string): never {
    const parsed = parseJson(body);
    const err = isObject(parsed) && isObject(parsed.error) ? parsed.error : {};
    throw new GraphError("http", "Graph request failed", status, safeCode(err.code));
  }

  private async getJson(tenantId: string, url: string, deadline?: number): Promise<Record<string, unknown>> {
    const res = await this.call(tenantId, "GET", url, undefined, deadline);
    if (res.status !== 200) this.fail(res.status, res.body);
    const parsed = parseJson(res.body);
    if (!isObject(parsed)) throw new GraphError("protocol", "Graph response was not a JSON object");
    return parsed;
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
      const next = body["@odata.nextLink"];
      if (next === undefined || next === null) return items;
      let parsed: URL | undefined;
      try {
        parsed = new URL(String(next));
      } catch {
        parsed = undefined;
      }
      if (!parsed || parsed.origin !== GRAPH_ORIGIN || parsed.username !== "" || parsed.password !== "") {
        throw new GraphError("protocol", "next link does not point at Microsoft Graph");
      }
      url = parsed.toString();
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
    if (res.status < 200 || res.status > 299) this.fail(res.status, res.body);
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
