/**
 * TRUST_PROXY: whose word the API takes for a client's address.
 *
 * The limit on the Microsoft 365 browser routes (the sign-in page and the
 * callback) is per client address. Behind a reverse proxy every connection
 * comes from the proxy, so without this setting all callers share one
 * address and one allowance. With it, the address is read from
 * X-Forwarded-For, but only as far as the proxies named here vouch for it; a
 * client cannot choose its own address by sending the header.
 *
 * What the limit is worth: a request beyond it is answered 429 unless the
 * state or start token it carries is live, which costs one database lookup.
 * So a shared allowance does not turn real answers away; it means that every
 * request with a well-formed state, from anyone, reaches the database.
 *
 *   unset or empty      trust nobody: the address is the TCP peer (default)
 *   a number 1-16       that many proxies stand in front of the API. Safe
 *                       only when the API cannot be reached except through
 *                       them: a caller that connects directly is believed
 *                       for that many hops of whatever header it sends.
 *   addresses or CIDRs  comma-separated, e.g. "10.0.0.0/8,127.0.0.1": only
 *                       these peers are proxies. At most 32 entries.
 *
 * Refused, because each would let callers pick the address they are counted
 * under: "true" (trust every sender); a range wider than /8, IPv4 or IPv6
 * (so 0.0.0.0/0, ::/0 and halves such as 0.0.0.0/1 are refused); an
 * IPv4-mapped IPv6 address or range (write the IPv4 form); and anything the
 * address library Fastify uses does not accept. A list of many /8 ranges is
 * not caught: name the proxies, not the Internet.
 */
import { createRequire } from "node:module";
import { isIP } from "node:net";

export class ProxyConfigError extends Error {}

export type TrustProxy = number | string[];

const HELP =
  "TRUST_PROXY must be a number of proxy hops from 1 to 16, or a comma-separated list of proxy addresses or CIDR ranges";
const TOO_WIDE =
  "TRUST_PROXY names a range wider than /8, which would let callers choose the address they are counted under; " +
  "name the reverse proxies themselves";
const MIN_PREFIX = 8;
const MAX_ENTRIES = 32;

/** Whether an IPv6 address (already accepted by isIP) lies in ::ffff:0:0/96. */
function isMappedV6(address: string): boolean {
  let text = address.split("%")[0]!.toLowerCase();
  if (text.includes(".")) {
    // A dotted IPv4 tail stands for the last two groups; their value does not matter here.
    text = `${text.slice(0, text.lastIndexOf(":") + 1)}0:0`;
  }
  const [head, tail] = text.split("::") as [string, string | undefined];
  const groups = (part: string) => (part === "" ? [] : part.split(":").map((g) => Number.parseInt(g, 16)));
  const left = groups(head);
  const right = tail === undefined ? [] : groups(tail);
  const all = tail === undefined ? left : [...left, ...new Array<number>(Math.max(0, 8 - left.length - right.length)).fill(0), ...right];
  return all.length === 8 && all.slice(0, 5).every((g) => g === 0) && all[5] === 0xffff;
}

function check(entry: string): void {
  const [address, prefix, ...rest] = entry.split("/");
  if (address === undefined || rest.length > 0) throw new ProxyConfigError(HELP);
  const family = isIP(address);
  if (family === 0) throw new ProxyConfigError(HELP);
  // "::ffff:10.0.0.1" and "::ffff:a00:1": with a prefix these would be read
  // as IPv6 ranges that cover IPv4 peers.
  if (family === 6 && isMappedV6(address)) {
    throw new ProxyConfigError(`${HELP}; write an IPv4-mapped address in its IPv4 form`);
  }
  if (prefix === undefined) return;
  if (!/^[0-9]{1,3}$/.test(prefix)) throw new ProxyConfigError(HELP);
  const bits = Number(prefix);
  if (bits > (family === 4 ? 32 : 128)) throw new ProxyConfigError(HELP);
  if (bits < MIN_PREFIX) throw new ProxyConfigError(TOO_WIDE);
}

/**
 * The compiler Fastify itself will hand the list to (@fastify/proxy-addr).
 * It is Fastify's dependency, not ours, so it is looked up from Fastify's
 * own location; if a later Fastify no longer has it, the checks above stand
 * alone.
 */
export function fastifyCompile(): ((list: string[]) => unknown) | undefined {
  try {
    const require = createRequire(import.meta.url);
    const fromFastify = createRequire(require.resolve("fastify"));
    const mod = fromFastify("@fastify/proxy-addr") as { compile?: (list: string[]) => unknown };
    return typeof mod.compile === "function" ? mod.compile : undefined;
  } catch {
    return undefined;
  }
}

export function trustProxyFromEnv(env: Record<string, string | undefined>): TrustProxy | undefined {
  const raw = (env.TRUST_PROXY ?? "").trim();
  if (raw === "") return undefined;
  if (/^[0-9]+$/.test(raw)) {
    const hops = Number(raw);
    if (hops < 1 || hops > 16) throw new ProxyConfigError(HELP);
    return hops;
  }
  const list = raw.split(",").map((v) => v.trim());
  if (list.length > MAX_ENTRIES) throw new ProxyConfigError(`${HELP}; at most ${MAX_ENTRIES} entries`);
  for (const entry of list) check(entry);
  const compile = fastifyCompile();
  if (compile) {
    try {
      compile(list);
    } catch {
      // Whatever the library objects to, the server must stop with this message and not with a stack trace.
      throw new ProxyConfigError(HELP);
    }
  }
  return list;
}

/**
 * A warning for the start-up log, or undefined. The Microsoft 365 callback
 * must be registered as an HTTPS address and this API speaks plain HTTP, so
 * an HTTPS redirect address means a reverse proxy stands in front of it.
 * Without TRUST_PROXY every caller then has the proxy's address and they
 * share one allowance on the Microsoft 365 browser routes. A live link is
 * still let through; what is lost is the limit per caller: once anyone has
 * used the allowance up, every well-formed request costs a database lookup.
 */
export function trustProxyWarning(redirectUri: string | undefined, trustProxy: TrustProxy | undefined): string | undefined {
  if (trustProxy !== undefined || redirectUri === undefined) return undefined;
  let https = false;
  try {
    https = new URL(redirectUri).protocol === "https:";
  } catch {
    https = false;
  }
  if (!https) return undefined;
  return (
    "WARNING: M365_REDIRECT_URI is an HTTPS address, so this API is behind a reverse proxy, but TRUST_PROXY is not set. " +
    "Every caller of the Microsoft 365 sign-in page and callback is counted under the proxy's address and shares one allowance " +
    "(20 requests a minute by default). A live link is still answered, but once anyone has used the allowance up " +
    "every well-formed request from anyone costs a database lookup: there is no limit per caller. " +
    "Set TRUST_PROXY to the proxy's address or range, or to the number of proxy hops if the API is reachable through the proxy alone."
  );
}
