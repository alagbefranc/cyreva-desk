/**
 * The one place that talks to the server, and the one place the sign-in
 * token lives: a module variable, in memory. It is never written to
 * localStorage, sessionStorage, a cookie, the URL or the page, so a reload
 * or a closed tab forgets it. It is sent only as the Authorization header of
 * a request to this page's own origin.
 */
import { errorText, isUuid } from "./decode.ts";
import { S } from "./strings.ts";

/**
 * What went wrong, in the portal's own terms. Three of them exist so that
 * no sentence says more than is known:
 *
 *   notAnswering, readFailed   a READ failed. Nothing could have changed,
 *                              so nothing is said about change.
 *   unconfirmed                a WRITE got no definite answer: the request
 *                              may never have left, may have been carried
 *                              out with the answer lost (a 504 from the
 *                              portal's 15-second limit is exactly that),
 *                              or the service failed part-way (5xx). The
 *                              page must not say "nothing was changed".
 *   other, invalid, conflict   a write the service refused with a definite
 *                              answer. Only these say "nothing was changed".
 */
export type ErrorKind =
  | "signin"
  | "clinicGone"
  | "notFound"
  | "busy"
  | "network"
  | "notAnswering"
  | "readFailed"
  | "refused"
  | "invalid"
  | "conflict"
  | "other"
  | "unconfirmed"
  | "unreadable";

export class ApiError extends Error {
  readonly kind: ErrorKind;
  readonly status: number;
  /** The API's fixed error sentence. Compared with known sentences; never shown. */
  readonly serverError: string;
  /** The answer's body, for the few callers that read more than the error (the kill switch). */
  readonly body: unknown;
  constructor(kind: ErrorKind, status: number, serverError: string, body: unknown) {
    super(kind);
    this.kind = kind;
    this.status = status;
    this.serverError = serverError;
    this.body = body;
  }
}

/** The words for a failure. Never the server's own text. */
export function errorMessage(err: unknown): string {
  return err instanceof ApiError ? S.errors[err.kind] : S.errors.unreadable;
}

interface Deps {
  fetch: typeof fetch;
  sleep: (ms: number) => Promise<void>;
}
let deps: Deps = {
  fetch: (input, init) => fetch(input, init),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};
/** For tests. */
export function configureApi(d: Partial<Deps>): void {
  deps = { ...deps, ...d };
}

let token: string | null = null;
let onSignInEnded: () => void = () => {};

export function setToken(value: string): void {
  token = value;
}
export function clearToken(): void {
  token = null;
}
export function hasToken(): boolean {
  return token !== null;
}
/** Called once whenever the API answers 401 to a request that carried the token. */
export function setSignInEndedHandler(fn: () => void): void {
  onSignInEnded = fn;
}

/** `/v1/clinics/<clinic>/<fixed words and ids>`. An id that is not a UUID never reaches a URL. */
export function clinicPath(clinicId: string, ...segments: string[]): string {
  if (!isUuid(clinicId)) throw new ApiError("other", 0, "", null);
  for (const s of segments) {
    if (!isUuid(s) && !/^[a-z][a-z-]{0,40}$/.test(s)) throw new ApiError("other", 0, "", null);
  }
  return ["/v1/clinics", clinicId, ...segments].join("/");
}

export function kindOf(status: number, serverError: string, write: boolean): ErrorKind {
  if (status === 401) return "signin";
  if (status === 403) return "refused";
  if (status === 404) return serverError === "clinic not found" ? "clinicGone" : "notFound";
  if (status === 409) return "conflict";
  // The API's own "busy": it answers these before it does anything.
  if (status === 429 || status === 503) return "busy";
  if (!write) return status === 502 || status === 504 ? "notAnswering" : "readFailed";
  if (status === 400 || status === 413 || status === 415) return "invalid";
  // 500, the portal's 502 and 504, and anything else that is not a refusal: nobody knows what happened to the write.
  if (status >= 500 || status < 400) return "unconfirmed";
  return "other";
}

const MAX_RETRY_WAIT_MS = 5000;

async function once(method: "GET" | "POST" | "PUT", path: string, body: string | undefined): Promise<{ status: number; retryAfterMs: number; body: unknown }> {
  const sent = token;
  if (sent === null) throw new ApiError("signin", 401, "", null);
  let res: Response;
  try {
    res = await deps.fetch(path, {
      method,
      headers: {
        authorization: `Bearer ${sent}`,
        accept: "application/json",
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(body === undefined ? {} : { body }),
      // No cookie is ever sent or kept, no redirect is followed, nothing is cached.
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      referrerPolicy: "no-referrer",
    });
  } catch {
    // A write that failed on the way may still have arrived: only a read can say "nothing reached the service".
    throw new ApiError(method === "GET" ? "network" : "unconfirmed", 0, "", null);
  }
  let parsed: unknown = null;
  const text = await res.text().catch(() => "");
  if (text !== "") {
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new ApiError(res.ok ? "unreadable" : kindOf(res.status, "", method !== "GET"), res.status, "", null);
    }
  }
  const seconds = Number(res.headers.get("retry-after") ?? "1");
  const retryAfterMs = Math.min(Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : 1000, MAX_RETRY_WAIT_MS);
  if (res.status === 401) {
    // Only if this token is still the one in use: a late answer to an old sign-in ends nothing.
    if (token === sent) {
      token = null;
      onSignInEnded();
    }
  }
  return { status: res.status, retryAfterMs, body: parsed };
}

function fail(r: { status: number; body: unknown }, write: boolean): never {
  const serverError = errorText(r.body);
  throw new ApiError(kindOf(r.status, serverError, write), r.status, serverError, r.body);
}

/** A read. Tried once more, after the wait the server names, when the service is busy. */
export async function apiGet(path: string): Promise<unknown> {
  let r = await once("GET", path, undefined);
  if (r.status === 429 || r.status === 503) {
    await deps.sleep(r.retryAfterMs);
    r = await once("GET", path, undefined);
  }
  if (r.status < 200 || r.status > 299) fail(r, false);
  return r.body;
}

/** A write. Sent once: a write is never repeated on its own. `json` is sent exactly as given. */
export async function apiSend(method: "POST" | "PUT", path: string, json: string): Promise<unknown> {
  const r = await once(method, path, json);
  if (r.status < 200 || r.status > 299) fail(r, true);
  return r.body;
}

export function pause(ms: number): Promise<void> {
  return deps.sleep(ms);
}
