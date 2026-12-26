/**
 * A stand-in for the Microsoft identity platform and Microsoft Graph, for
 * tests. It is a fetch function, so nothing leaves the process. It answers
 * only the calls this package makes, in the shape those calls are believed
 * to have; it is not evidence of how the real service behaves.
 */
import { createHash, createHmac, createSign, generateKeyPairSync, randomUUID, type KeyObject } from "node:crypto";
import type { FetchLike, FetchResponse } from "./graph.ts";
import { GLOBAL_ADMINISTRATOR_ROLE } from "./graph.ts";

export interface FakeUser {
  id: string;
  userPrincipalName: string;
  displayName?: string;
  accountEnabled?: boolean;
  userType?: string;
  mail?: string | null;
}

export interface FakeDevice {
  id: string;
  deviceName: string;
  serialNumber?: string;
  operatingSystem?: string;
  osVersion?: string;
  complianceState?: string;
  isEncrypted?: boolean;
  lastSyncDateTime?: string;
}

/** One line of the sign-in log. errorCode 0 is a successful sign-in. */
export interface FakeSignInEvent {
  id: string;
  userId: string;
  createdDateTime: string;
  errorCode?: number;
  countryOrRegion?: string;
  city?: string;
  ipAddress?: string;
  appDisplayName?: string;
  riskLevelDuringSignIn?: string;
  riskState?: string;
}

/** An inbox rule in the shape Graph's messageRule is believed to have. */
export interface FakeInboxRule {
  id: string;
  displayName: string;
  isEnabled?: boolean;
  conditions?: {
    subjectContains?: string[];
    bodyContains?: string[];
    bodyOrSubjectContains?: string[];
    senderContains?: string[];
    headerContains?: string[];
    recipientContains?: string[];
    fromAddresses?: { name?: string; address: string }[];
    sentToAddresses?: { name?: string; address: string }[];
    hasAttachments?: boolean;
  };
  actions?: {
    forwardTo?: string[];
    forwardAsAttachmentTo?: string[];
    redirectTo?: string[];
    delete?: boolean;
    permanentDelete?: boolean;
    markAsRead?: boolean;
    moveToFolder?: string;
  };
}

export interface FakeGrant {
  id: string;
  clientId: string;
  consentType: "Principal" | "AllPrincipals";
  principalId?: string | null;
  scope: string;
}

export interface FakeServicePrincipal {
  id: string;
  appId: string;
  appDisplayName: string;
  verifiedPublisherId?: string | null;
  appOwnerOrganizationId?: string;
}

/**
 * The application permission the fake asks for on each read used by account
 * takeover detection. These names are what we BELIEVE Microsoft requires
 * (ADR 0010, "To verify"); the fake only makes the code's handling of a
 * missing one testable.
 */
export const FAKE_PERMISSIONS = {
  signIns: "AuditLog.Read.All",
  inboxRules: "MailboxSettings.Read",
  grants: "Directory.Read.All",
  servicePrincipals: "Application.Read.All",
  domains: "Domain.Read.All",
} as const;

export interface FakeTenant {
  displayName: string;
  /** False: the app has not been consented to, so no token is issued. */
  consented: boolean;
  users: FakeUser[];
  /** Role template ID to member user IDs. A role not listed answers 404. */
  roles: Map<string, string[]>;
  /** "forbidden" answers 403, as a tenant without the licence does. */
  mfa: Map<string, boolean> | "forbidden";
  devices: FakeDevice[] | "forbidden";
  signIns: FakeSignInEvent[];
  /** User ID to that mailbox's rules. "none": the account has no mailbox (404). A user not listed has no rules. */
  inboxRules: Map<string, FakeInboxRule[] | "none">;
  permissionGrants: FakeGrant[];
  servicePrincipals: FakeServicePrincipal[];
  domains: { id: string; isVerified: boolean }[];
  /** Permissions consented to. A read whose permission (FAKE_PERMISSIONS) is missing answers 403. */
  granted: Set<string> | "all";
}

/** Who signs in at the fake's authorize endpoint, and how the ID token is bent for a test. */
export interface FakeSignIn {
  /** Object ID of the person. Default: a new GUID. */
  oid?: string;
  /** Directory role template IDs in the token. Default: Global Administrator only. */
  wids?: string[];
  /** Claims laid over the ones the fake would issue. A value of undefined removes the claim. */
  claims?: Record<string, unknown>;
  /** Header fields laid over { alg, typ, kid }. */
  header?: Record<string, unknown>;
  /**
   * How the token is signed. Default: RS256 with the fake's own key. A key
   * object signs RS256 with that key instead; "none" leaves the signature
   * empty; "hs256-public" signs HS256 keyed with the fake's public key.
   */
  sign?: KeyObject | "none" | "hs256-public";
  /** Changes the payload after the token was signed. */
  alterPayloadAfterSigning?: (claims: Record<string, unknown>) => Record<string, unknown>;
}

interface IssuedCode {
  tenant: string;
  clientId: string;
  redirectUri: string;
  challenge: string;
  nonce: string;
  who: FakeSignIn;
  used: boolean;
}

export interface FakeCall {
  method: string;
  url: string;
  host: string;
  path: string;
  query: URLSearchParams;
  headers: Record<string, string>;
  body: string | undefined;
  /** The tenant the bearer token was issued for; empty for token requests and bad tokens. */
  tenant: string;
}

export interface FakeReply {
  status: number;
  headers?: Record<string, string>;
  body?: unknown;
}

const LOGIN = "login.microsoftonline.com";
const GRAPH = "graph.microsoft.com";

function reply(r: FakeReply): FetchResponse {
  const headers = Object.fromEntries(Object.entries(r.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  const body = r.body === undefined ? "" : typeof r.body === "string" ? r.body : JSON.stringify(r.body);
  return {
    status: r.status,
    headers: { get: (name) => headers[name.toLowerCase()] ?? null },
    text: async () => body,
  };
}

export class FakeGraph {
  readonly tenants = new Map<string, FakeTenant>();
  /** Every request received, in order. */
  readonly calls: FakeCall[] = [];
  /** Items per page, small so ordinary fixtures span several pages. */
  pageSize = 2;
  tokenLifetimeSeconds = 3600;
  /** Set by a test to answer a request itself (throttle, fail, hang). Return undefined to fall through. */
  intercept: ((call: FakeCall) => FakeReply | undefined) | undefined = undefined;
  now: () => number = Date.now;

  private readonly tokens = new Map<string, { tenant: string; expiresAt: number }>();
  private issued = 0;
  private readonly codes = new Map<string, IssuedCode>();
  private key: { privateKey: KeyObject; publicKey: KeyObject; kid: string } | undefined;

  /** The key ID tokens are signed with. Made the first time it is needed; never stored anywhere. */
  signingKey(): { privateKey: KeyObject; publicKey: KeyObject; kid: string } {
    this.key ??= { ...generateKeyPairSync("rsa", { modulusLength: 2048 }), kid: `fake-${randomUUID()}` };
    return this.key;
  }

  readonly fetch: FetchLike = async (url, init) => {
    const u = new URL(url);
    const auth = init.headers.authorization ?? "";
    const tok = this.tokens.get(auth.replace(/^Bearer /, ""));
    const call: FakeCall = {
      method: init.method,
      url,
      host: u.host,
      path: decodeURIComponent(u.pathname),
      query: u.searchParams,
      headers: init.headers,
      body: init.body,
      tenant: tok && tok.expiresAt > this.now() ? tok.tenant : "",
    };
    this.calls.push(call);
    const custom = this.intercept?.(call);
    if (custom) return reply(custom);
    if (u.protocol !== "https:") throw new TypeError("fetch failed");
    if (u.host === LOGIN) return reply(this.login(call));
    if (u.host === GRAPH) return reply(this.graph(call));
    // Any other host would be a real network call.
    throw new TypeError(`fetch failed: unexpected host ${u.host}`);
  };

  addTenant(id: string, t: Partial<FakeTenant> = {}): FakeTenant {
    const tenant: FakeTenant = {
      displayName: t.displayName ?? "Fake Clinic",
      consented: t.consented ?? true,
      users: t.users ?? [],
      roles: t.roles ?? new Map([[GLOBAL_ADMINISTRATOR_ROLE, []]]),
      mfa: t.mfa ?? new Map(),
      devices: t.devices ?? [],
      signIns: t.signIns ?? [],
      inboxRules: t.inboxRules ?? new Map(),
      permissionGrants: t.permissionGrants ?? [],
      servicePrincipals: t.servicePrincipals ?? [],
      domains: t.domains ?? [],
      granted: t.granted ?? "all",
    };
    this.tenants.set(id.toLowerCase(), tenant);
    return tenant;
  }

  /** Requests to Graph that could change something. */
  writes(): FakeCall[] {
    return this.calls.filter((c) => c.host === GRAPH && c.method !== "GET");
  }

  tokenRequests(): FakeCall[] {
    return this.calls.filter((c) => c.host === LOGIN);
  }

  /**
   * Stands in for the administrator's browser at the authorize endpoint:
   * checks the sign-in address the way we believe Microsoft does and returns
   * the address the browser would be sent back to, with a one-time code.
   * Only a tenant-specific authority is accepted, never "common".
   */
  signIn(authorizeUrl: string, who: FakeSignIn = {}): string {
    const a = this.signInAnswer(authorizeUrl, who);
    if (a.mode === "form_post") throw new Error("a form_post answer is not an address; use signInAnswer");
    const back = new URL(a.redirectUri);
    const params = new URLSearchParams({ code: a.code, state: a.state });
    if (a.mode === "fragment") back.hash = params.toString();
    else for (const [k, v] of params) back.searchParams.set(k, v);
    return back.toString();
  }

  /**
   * The same sign-in, with the way the answer travels. We believe Microsoft
   * honours response_mode on a code request: "query" (what we ask for),
   * "fragment" (the browser keeps the answer after "#" and the server never
   * sees it) and "form_post" (the browser POSTs it as a form).
   */
  signInAnswer(
    authorizeUrl: string,
    who: FakeSignIn = {},
  ): { mode: "query" | "fragment" | "form_post"; redirectUri: string; code: string; state: string } {
    const u = new URL(authorizeUrl);
    const m = /^\/([0-9a-f-]{36})\/oauth2\/v2\.0\/authorize$/.exec(u.pathname);
    if (u.protocol !== "https:" || u.host !== LOGIN || !m) throw new Error("not a tenant-specific authorize address");
    const tenant = this.tenants.get(m[1]!);
    if (!tenant) throw new Error("unknown tenant");
    const p = u.searchParams;
    const need = (name: string) => {
      const v = p.getAll(name);
      if (v.length !== 1 || v[0] === "") throw new Error(`authorize request needs exactly one ${name}`);
      return v[0]!;
    };
    if (need("response_type") !== "code") throw new Error("response_type must be code");
    if (!need("scope").split(" ").includes("openid")) throw new Error("scope must include openid");
    if (need("code_challenge_method") !== "S256") throw new Error("code_challenge_method must be S256");
    const modes = p.getAll("response_mode");
    if (modes.length > 1) throw new Error("authorize request has more than one response_mode");
    const mode = modes[0] ?? "query";
    if (mode !== "query" && mode !== "fragment" && mode !== "form_post") throw new Error("unknown response_mode");
    const code = `fake-code-${randomUUID()}`;
    this.codes.set(code, {
      tenant: m[1]!,
      clientId: need("client_id"),
      redirectUri: need("redirect_uri"),
      challenge: need("code_challenge"),
      nonce: need("nonce"),
      who,
      used: false,
    });
    return { mode, redirectUri: need("redirect_uri"), code, state: need("state") };
  }

  private idToken(c: IssuedCode): string {
    const key = this.signingKey();
    const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
    const nowS = Math.floor(this.now() / 1000);
    const claims: Record<string, unknown> = {
      aud: c.clientId,
      iss: `https://${LOGIN}/${c.tenant}/v2.0`,
      iat: nowS,
      nbf: nowS,
      exp: nowS + 3600,
      nonce: c.nonce,
      oid: c.who.oid ?? randomUUID(),
      sub: "fake-subject",
      tid: c.tenant,
      ver: "2.0",
      wids: c.who.wids ?? [GLOBAL_ADMINISTRATOR_ROLE],
      preferred_username: "FAKE-ADMIN-NAME@clinic.test",
      ...c.who.claims,
    };
    const sign = c.who.sign;
    const alg = sign === "none" ? "none" : sign === "hs256-public" ? "HS256" : "RS256";
    const header = { alg, typ: "JWT", kid: key.kid, ...c.who.header };
    const input = `${b64(header)}.${b64(claims)}`;
    let signature: string;
    if (sign === "none") signature = "";
    else if (sign === "hs256-public") {
      signature = createHmac("sha256", key.publicKey.export({ type: "spki", format: "pem" })).update(input).digest("base64url");
    } else {
      signature = createSign("RSA-SHA256").update(input).sign(sign ?? key.privateKey, "base64url");
    }
    const payload = c.who.alterPayloadAfterSigning ? b64(c.who.alterPayloadAfterSigning(claims)) : b64(claims);
    return `${b64(header)}.${payload}.${signature}`;
  }

  private redeem(tenantId: string, form: URLSearchParams): FakeReply {
    const bad = (error: string): FakeReply => ({
      status: 400,
      body: { error, error_description: "FAKE-BODY-TEXT sign-in code refused" },
    });
    const c = this.codes.get(form.get("code") ?? "");
    if (!c || c.used || c.tenant !== tenantId) return bad("invalid_grant");
    // A code works once, whatever happens next.
    c.used = true;
    if (form.get("client_id") !== c.clientId || form.get("redirect_uri") !== c.redirectUri) return bad("invalid_grant");
    const verifier = form.get("code_verifier") ?? "";
    if (createHash("sha256").update(verifier).digest("base64url") !== c.challenge) return bad("invalid_grant");
    // A confidential client: it must also prove who it is.
    if (!form.get("client_secret") && !form.get("client_assertion")) return bad("invalid_client");
    return { status: 200, body: { token_type: "Bearer", expires_in: 3600, id_token: this.idToken(c) } };
  }

  private login(call: FakeCall): FakeReply {
    const keys = /^\/([0-9a-f-]{36})\/discovery\/v2\.0\/keys$/.exec(call.path);
    if (keys && call.method === "GET") {
      if (!this.tenants.has(keys[1]!)) return { status: 404, body: { error: "not_found" } };
      const key = this.signingKey();
      return {
        status: 200,
        body: { keys: [{ ...key.publicKey.export({ format: "jwk" }), use: "sig", kid: key.kid }] },
      };
    }
    const m = /^\/([0-9a-f-]{36})\/oauth2\/v2\.0\/token$/.exec(call.path);
    if (!m || call.method !== "POST") return { status: 404, body: { error: "not_found" } };
    const tenant = this.tenants.get(m[1]!);
    const form = new URLSearchParams(call.body ?? "");
    if (form.get("grant_type") === "authorization_code") {
      if (!tenant) return { status: 400, body: { error: "invalid_request", error_description: "FAKE-BODY-TEXT" } };
      return this.redeem(m[1]!, form);
    }
    if (form.get("grant_type") !== "client_credentials" || form.get("scope") !== "https://graph.microsoft.com/.default") {
      return { status: 400, body: { error: "invalid_request", error_description: "FAKE-BODY-TEXT bad request" } };
    }
    if (!tenant || !tenant.consented) {
      return { status: 400, body: { error: "unauthorized_client", error_description: "FAKE-BODY-TEXT not consented" } };
    }
    const token = `fake-access-token-${++this.issued}`;
    this.tokens.set(token, { tenant: m[1]!, expiresAt: this.now() + this.tokenLifetimeSeconds * 1000 });
    return { status: 200, body: { token_type: "Bearer", expires_in: this.tokenLifetimeSeconds, access_token: token } };
  }

  private page(call: FakeCall, items: unknown[]): FakeReply {
    const skip = Number(call.query.get("$skiptoken") ?? "0");
    const top = Number(call.query.get("$top") ?? "0");
    const size = top > 0 ? Math.min(top, this.pageSize) : this.pageSize;
    const value = items.slice(skip, skip + size);
    const body: Record<string, unknown> = { value };
    if (skip + size < items.length) {
      const next = new URL(call.url);
      next.searchParams.set("$skiptoken", String(skip + size));
      body["@odata.nextLink"] = next.toString();
    }
    return { status: 200, body };
  }

  private graph(call: FakeCall): FakeReply {
    const tenant = this.tenants.get(call.tenant);
    if (!tenant) {
      return { status: 401, body: { error: { code: "InvalidAuthenticationToken", message: "FAKE-BODY-TEXT" } } };
    }
    const forbidden: FakeReply = {
      status: 403,
      body: { error: { code: "Authorization_RequestDenied", message: "FAKE-BODY-TEXT no licence" } },
    };
    const notFound: FakeReply = {
      status: 404,
      body: { error: { code: "Request_ResourceNotFound", message: "FAKE-BODY-TEXT" } },
    };
    const path = call.path.replace(/^\/v1\.0/, "");
    if (call.method === "GET") {
      if (path === "/organization") {
        return this.page(call, [{ id: call.tenant, displayName: tenant.displayName }]);
      }
      if (path === "/users") {
        return this.page(
          call,
          tenant.users.map((u) => ({
            id: u.id,
            userPrincipalName: u.userPrincipalName,
            displayName: u.displayName ?? u.userPrincipalName,
            accountEnabled: u.accountEnabled ?? true,
            userType: u.userType ?? "Member",
            mail: u.mail ?? null,
          })),
        );
      }
      const role = /^\/directoryRoles\(roleTemplateId='([0-9a-f-]{36})'\)\/members$/.exec(path);
      if (role) {
        const members = tenant.roles.get(role[1]!);
        if (!members) return notFound;
        return this.page(call, members.map((id) => ({ "@odata.type": "#microsoft.graph.user", id })));
      }
      if (path === "/reports/authenticationMethods/userRegistrationDetails") {
        if (tenant.mfa === "forbidden") return forbidden;
        return this.page(call, [...tenant.mfa].map(([id, isMfaRegistered]) => ({ id, isMfaRegistered })));
      }
      if (path === "/deviceManagement/managedDevices") {
        if (tenant.devices === "forbidden") return forbidden;
        return this.page(call, tenant.devices);
      }
      const badRequest: FakeReply = {
        status: 400,
        body: { error: { code: "BadRequest", message: "FAKE-BODY-TEXT unsupported query" } },
      };
      const may = (permission: string) => tenant.granted === "all" || tenant.granted.has(permission);
      if (path === "/auditLogs/signIns") {
        if (!may(FAKE_PERMISSIONS.signIns)) return forbidden;
        // The one filter the client sends, optionally with the one risk clause
        // (the re-reading of risky sign-ins), and the two orders. Anything
        // else is refused, so a change to the query does not pass unnoticed.
        const filter = /^createdDateTime ge (\S+) and status\/errorCode eq 0( and \(riskState eq 'atRisk' or riskState eq 'confirmedCompromised'\))?$/.exec(
          call.query.get("$filter") ?? "",
        );
        const order = call.query.get("$orderby");
        if (!filter || Number.isNaN(Date.parse(filter[1]!)) || (order !== null && order !== "createdDateTime asc" && order !== "createdDateTime desc")) {
          return badRequest;
        }
        const since = Date.parse(filter[1]!);
        const rows = tenant.signIns
          .filter((s) => (s.errorCode ?? 0) === 0 && Date.parse(s.createdDateTime) >= since)
          .filter((s) => filter[2] === undefined || s.riskState === "atRisk" || s.riskState === "confirmedCompromised")
          .sort((a, b) => (Date.parse(a.createdDateTime) - Date.parse(b.createdDateTime)) * (order === "createdDateTime asc" ? 1 : -1));
        return this.page(
          call,
          rows.map((s) => ({
            id: s.id,
            createdDateTime: s.createdDateTime,
            userId: s.userId,
            userPrincipalName: "FAKE-SIGNIN-UPN@clinic.test",
            appDisplayName: s.appDisplayName ?? "Office 365 Exchange Online",
            ipAddress: s.ipAddress ?? "203.0.113.7",
            status: { errorCode: s.errorCode ?? 0, failureReason: "FAKE-BODY-TEXT" },
            location: { city: s.city ?? "", countryOrRegion: s.countryOrRegion ?? "" },
            riskLevelDuringSignIn: s.riskLevelDuringSignIn ?? "none",
            riskState: s.riskState ?? "none",
          })),
        );
      }
      const rules = /^\/users\/([0-9a-f-]{36})\/mailFolders\/inbox\/messageRules$/.exec(path);
      if (rules) {
        if (!may(FAKE_PERMISSIONS.inboxRules)) return forbidden;
        if (!tenant.users.some((u) => u.id === rules[1])) return notFound;
        const list = tenant.inboxRules.get(rules[1]!) ?? [];
        if (list === "none") {
          return { status: 404, body: { error: { code: "MailboxNotEnabledForRESTAPI", message: "FAKE-BODY-TEXT" } } };
        }
        const recipients = (a: string[] | undefined) => (a ?? []).map((address) => ({ emailAddress: { name: "FAKE-RECIPIENT-NAME", address } }));
        return this.page(
          call,
          list.map((r, i) => ({
            id: r.id,
            displayName: r.displayName,
            sequence: i + 1,
            isEnabled: r.isEnabled ?? true,
            conditions: {
              ...(r.conditions ?? {}),
              ...(r.conditions?.fromAddresses ? { fromAddresses: r.conditions.fromAddresses.map((emailAddress) => ({ emailAddress })) } : {}),
              ...(r.conditions?.sentToAddresses ? { sentToAddresses: r.conditions.sentToAddresses.map((emailAddress) => ({ emailAddress })) } : {}),
            },
            actions: {
              ...(r.actions?.forwardTo ? { forwardTo: recipients(r.actions.forwardTo) } : {}),
              ...(r.actions?.forwardAsAttachmentTo ? { forwardAsAttachmentTo: recipients(r.actions.forwardAsAttachmentTo) } : {}),
              ...(r.actions?.redirectTo ? { redirectTo: recipients(r.actions.redirectTo) } : {}),
              ...(r.actions?.delete ? { delete: true } : {}),
              ...(r.actions?.permanentDelete ? { permanentDelete: true } : {}),
              ...(r.actions?.markAsRead ? { markAsRead: true } : {}),
              ...(r.actions?.moveToFolder ? { moveToFolder: r.actions.moveToFolder } : {}),
            },
          })),
        );
      }
      if (path === "/oauth2PermissionGrants") {
        if (!may(FAKE_PERMISSIONS.grants)) return forbidden;
        return this.page(
          call,
          tenant.permissionGrants.map((g) => ({
            id: g.id,
            clientId: g.clientId,
            consentType: g.consentType,
            principalId: g.principalId ?? null,
            resourceId: "00000000-0000-4000-8000-00000000feed",
            scope: g.scope,
          })),
        );
      }
      const sp = /^\/servicePrincipals\/([0-9a-f-]{36})$/.exec(path);
      if (sp) {
        if (!may(FAKE_PERMISSIONS.servicePrincipals)) return forbidden;
        const found = tenant.servicePrincipals.find((x) => x.id === sp[1]);
        if (!found) return notFound;
        return {
          status: 200,
          body: {
            id: found.id,
            appId: found.appId,
            appDisplayName: found.appDisplayName,
            appOwnerOrganizationId: found.appOwnerOrganizationId ?? "00000000-0000-4000-8000-0000000000aa",
            verifiedPublisher: {
              displayName: found.verifiedPublisherId ? "FAKE-PUBLISHER" : null,
              verifiedPublisherId: found.verifiedPublisherId ?? null,
            },
          },
        };
      }
      if (path === "/domains") {
        if (!may(FAKE_PERMISSIONS.domains)) return forbidden;
        return this.page(call, tenant.domains.map((d) => ({ id: d.id, isVerified: d.isVerified, isDefault: false })));
      }
      return notFound;
    }
    const user = /^\/users\/([0-9a-f-]{36})(\/revokeSignInSessions)?$/.exec(path);
    const target = user ? tenant.users.find((u) => u.id === user[1]) : undefined;
    if (!user || !target) return notFound;
    if (call.method === "POST" && user[2]) return { status: 200, body: { value: true } };
    if (call.method === "PATCH" && !user[2]) {
      const patch = JSON.parse(call.body ?? "{}") as { accountEnabled?: boolean };
      if (typeof patch.accountEnabled === "boolean") target.accountEnabled = patch.accountEnabled;
      return { status: 204 };
    }
    return { status: 405, body: { error: { code: "Request_BadRequest", message: "FAKE-BODY-TEXT" } } };
  }
}
