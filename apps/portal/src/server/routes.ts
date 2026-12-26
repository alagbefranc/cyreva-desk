/**
 * The only API routes this origin can reach: what a clinic manager's screens
 * use, and nothing else. A request that is not in this list is answered 404
 * by the portal and never reaches the API.
 *
 * This list is NOT the tenancy boundary. The API decides what a token may
 * see and do. The list only keeps a page of this origin (or a script that
 * got into one) from reaching the technician's, the AI operator's and the
 * Microsoft 365 routes with a manager's token.
 */
const ID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
const CLINIC = `/v1/clinics/${ID}`;

interface Allowed {
  method: "GET" | "POST" | "PUT";
  path: RegExp;
  query: readonly string[];
}

function route(method: Allowed["method"], path: string, query: readonly string[] = []): Allowed {
  // Matched against the request target exactly as it was sent: lower-case
  // hex ids and fixed words. Nothing is decoded first, so an encoded slash,
  // a dot segment or a doubled slash matches nothing.
  return { method, path: new RegExp(`^${path}$`), query };
}

export const ALLOWED: readonly Allowed[] = [
  route("GET", "/v1/me"),
  route("GET", `${CLINIC}/alerts`, ["status", "limit", "after"]),
  route("GET", `${CLINIC}/alerts/${ID}`),
  route("GET", `${CLINIC}/devices`),
  route("GET", `${CLINIC}/actions`, ["status", "limit", "after"]),
  route("POST", `${CLINIC}/actions/${ID}/approve`),
  route("POST", `${CLINIC}/actions/${ID}/decline`),
  route("GET", `${CLINIC}/tickets`, ["status", "limit", "beforeNumber"]),
  route("POST", `${CLINIC}/tickets`),
  route("GET", `${CLINIC}/tickets/${ID}`),
  route("POST", `${CLINIC}/tickets/${ID}/messages`),
  route("GET", `${CLINIC}/manager-updates`),
  route("GET", `${CLINIC}/ai-kill-switch`),
  route("PUT", `${CLINIC}/ai-kill-switch`),
  route("GET", `${CLINIC}/ai-operator`),
  route("GET", `${CLINIC}/isolation-allow-list`),
  route("PUT", `${CLINIC}/isolation-allow-list`),
];

/** A query value is a fixed word or a number: never free text. */
const QUERY_VALUE = /^[A-Za-z0-9_]{1,32}$/;
/**
 * The one exception: `after`, the cursor of the alert and action lists, is
 * the id of the last row of the page before. It must be a lower-case UUID
 * and nothing else, like an id in a path.
 */
const ID_KEYS: readonly string[] = ["after"];
const ID_VALUE = new RegExp(`^${ID}$`);

export type Forward = { ok: true; target: string; write: boolean } | { ok: false };

/**
 * Whether a request may be forwarded, and the exact target to send: the path
 * as matched, and the query rebuilt from the allowed keys.
 */
export function forwardTarget(method: string, rawTarget: string): Forward {
  const cut = rawTarget.indexOf("?");
  const path = cut === -1 ? rawTarget : rawTarget.slice(0, cut);
  const rawQuery = cut === -1 ? "" : rawTarget.slice(cut + 1);
  const allowed = ALLOWED.find((r) => r.method === method && r.path.test(path));
  if (!allowed) return { ok: false };
  const out: string[] = [];
  if (cut !== -1) {
    if (rawQuery === "") return { ok: false };
    const seen = new Set<string>();
    for (const pair of rawQuery.split("&")) {
      const eq = pair.indexOf("=");
      const key = eq === -1 ? pair : pair.slice(0, eq);
      const value = eq === -1 ? "" : pair.slice(eq + 1);
      if (!allowed.query.includes(key) || seen.has(key)) return { ok: false };
      if (!(ID_KEYS.includes(key) ? ID_VALUE : QUERY_VALUE).test(value)) return { ok: false };
      seen.add(key);
      out.push(`${key}=${value}`);
    }
  }
  return { ok: true, target: out.length === 0 ? path : `${path}?${out.join("&")}`, write: method !== "GET" };
}
