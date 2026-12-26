/**
 * The manager portal's server (ADR 0012).
 *
 * It holds nothing: no database login, no session, no cookie, no token. It
 * does two things. It serves the portal's own files, read into memory at
 * start and matched by exact path. And it forwards a fixed list of API
 * routes (routes.ts) to one fixed upstream with the caller's Authorization
 * header, so that the browser talks to one origin and the API needs no CORS.
 *
 * Every response this server writes carries the same security headers:
 * a file, a forwarded answer, a refusal, and also the answer to a request
 * Node could not parse at all (a malformed header line, headers that are
 * too large), which Node would otherwise answer bare. See `clientError`
 * below.
 */
import { readFile, readdir } from "node:fs/promises";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { extname, join } from "node:path";
import { checkedOrigin, type PortalConfig } from "./config.ts";
import { forwardTarget } from "./routes.ts";

/** The API's own body limit (bodyLimit in services/api/src/app.ts). */
export const MAX_BODY_BYTES = 64 * 1024;
/** More than the largest list the API returns; a larger answer is not passed on. */
const MAX_UPSTREAM_BYTES = 8 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 15_000;

export const CONTENT_SECURITY_POLICY =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
  "form-action 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

/** Sent with every response: static, forwarded, refused. */
export function securityHeaders(origin: string): Record<string, string> {
  return {
    "content-security-policy": CONTENT_SECURITY_POLICY,
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cache-control": "no-store",
    ...(origin.startsWith("https://") ? { "strict-transport-security": "max-age=31536000; includeSubDomains" } : {}),
  };
}

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
};

interface StaticFile {
  type: string;
  body: Buffer;
}

async function filesUnder(dir: string, prefix: string, into: Map<string, StaticFile>): Promise<void> {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      await filesUnder(path, `${prefix}${entry.name}/`, into);
      continue;
    }
    const type = TYPES[extname(entry.name)];
    // Only the kinds the portal is made of: no source maps, no stray files.
    if (!entry.isFile() || type === undefined) continue;
    into.set(`${prefix}${entry.name}`, { type, body: await readFile(path) });
  }
}

/**
 * The files the server will serve, by the exact path they are served under.
 * Read once. A request path is looked up in this map and nowhere else, so
 * there is no file system access at request time and nothing to traverse.
 */
export async function loadStatic(publicDir: string, clientDir: string): Promise<Map<string, StaticFile>> {
  const files = new Map<string, StaticFile>();
  await filesUnder(publicDir, "/", files);
  await filesUnder(clientDir, "/client/", files);
  const index = files.get("/index.html");
  if (!index) throw new Error("public/index.html is missing");
  if (!files.has("/client/main.js")) throw new Error("the client is not built: run `pnpm --filter @cyreva/portal build`");
  files.set("/", index);
  files.delete("/index.html");
  return files;
}

export interface PortalOptions extends PortalConfig {
  publicDir: string;
  clientDir: string;
  /** One line per request: method, path without query, status, duration. Never a header, never a body. */
  log?: (line: { method: string; path: string; status: number; ms: number }) => void;
  /** For tests. */
  fetch?: typeof fetch;
  upstreamTimeoutMs?: number;
}

export interface Portal {
  server: Server;
  origin: string;
  port: number;
  close: () => Promise<void>;
}

/** The path of a request target for the log: no query, bounded, printable ASCII only. */
export function logPath(target: string): string {
  const cut = target.search(/[?#]/);
  return (cut === -1 ? target : target.slice(0, cut)).slice(0, 200).replace(/[^\x21-\x7e]/g, "?");
}

function readBody(req: IncomingMessage, limit: number): Promise<Buffer | "too_large"> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let over = false;
    req.on("data", (chunk: Buffer) => {
      if (over) return;
      size += chunk.length;
      if (size > limit) {
        over = true;
        chunks.length = 0;
        resolve("too_large");
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!over) resolve(Buffer.concat(chunks));
    });
    req.on("error", reject);
  });
}

export async function startPortal(options: PortalOptions): Promise<Portal> {
  const files = await loadStatic(options.publicDir, options.clientDir);
  const apiUrl = checkedOrigin("PORTAL_API_URL", options.apiUrl);
  const send = options.fetch ?? fetch;
  const timeoutMs = options.upstreamTimeoutMs ?? UPSTREAM_TIMEOUT_MS;
  // Known once the server listens (the port may have been 0).
  let origin = "";
  let host = "";
  let headers: Record<string, string> = {};

  function answer(res: ServerResponse, status: number, extra: Record<string, string>, body?: Buffer | string): void {
    res.writeHead(status, { ...extra, ...headers });
    res.end(body);
  }
  const json = (res: ServerResponse, status: number, error: string, extra: Record<string, string> = {}) =>
    answer(res, status, { "content-type": "application/json; charset=utf-8", ...extra }, JSON.stringify({ error }));

  async function forward(req: IncomingMessage, res: ServerResponse, method: string, target: string, write: boolean): Promise<void> {
    // A browser says where a request came from. Anything but this origin's
    // own pages (or a request typed by hand, which has no such header) is
    // refused here, before the API hears of it.
    const site = req.headers["sec-fetch-site"];
    if (site !== undefined && site !== "same-origin" && site !== "none") return json(res, 403, "cross-site request refused");
    const from = req.headers.origin;
    if (from !== undefined && from !== origin) return json(res, 403, "cross-origin request refused");
    const authorization = req.headers.authorization;
    if (authorization === undefined || !authorization.startsWith("Bearer ") || authorization.length > 512) {
      return json(res, 401, "not authenticated");
    }
    let body: Buffer | undefined;
    if (write) {
      const type = (req.headers["content-type"] ?? "").split(";")[0]!.trim().toLowerCase();
      if (type !== "application/json") return json(res, 415, "content-type must be application/json");
      if (Number(req.headers["content-length"] ?? 0) > MAX_BODY_BYTES) {
        return json(res, 413, "request body is too large", { connection: "close" });
      }
      const read = await readBody(req, MAX_BODY_BYTES);
      if (read === "too_large") return json(res, 413, "request body is too large", { connection: "close" });
      body = read;
    }
    let upstream: Response;
    let bytes: Buffer;
    try {
      upstream = await send(`${apiUrl}${target}`, {
        method,
        // These three and nothing else: never a cookie, never a forwarding header.
        headers: {
          authorization,
          accept: "application/json",
          ...(write ? { "content-type": "application/json" } : {}),
        },
        ...(body === undefined ? {} : { body: new Uint8Array(body) }),
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });
      const declared = Number(upstream.headers.get("content-length") ?? 0);
      if (declared > MAX_UPSTREAM_BYTES) throw new Error("upstream answer is too large");
      bytes = Buffer.from(await upstream.arrayBuffer());
      if (bytes.length > MAX_UPSTREAM_BYTES) throw new Error("upstream answer is too large");
    } catch (err) {
      const timedOut = (err as { name?: string }).name === "TimeoutError";
      return json(res, timedOut ? 504 : 502, timedOut ? "the service did not answer in time" : "the service could not be reached");
    }
    // Only JSON is passed on, with its status and Retry-After. Everything
    // else the upstream sent (Set-Cookie above all) stays here.
    const type = (upstream.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
    const redirect = upstream.status >= 300 && upstream.status < 400;
    if (redirect || upstream.status < 200 || (bytes.length > 0 && type !== "application/json")) {
      return json(res, 502, "the service gave an answer the portal does not pass on");
    }
    const retryAfter = upstream.headers.get("retry-after");
    const pass: Record<string, string> = {};
    if (retryAfter !== null && /^[0-9]{1,5}$/.test(retryAfter)) pass["retry-after"] = retryAfter;
    if (bytes.length > 0) pass["content-type"] = "application/json; charset=utf-8";
    answer(res, upstream.status, pass, bytes.length > 0 ? bytes : undefined);
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = req.method ?? "";
    const target = req.url ?? "";
    // Origin-form only ("/path"): not an absolute address, not "*".
    if (!target.startsWith("/") || target.startsWith("//")) return json(res, 400, "bad request");
    // DNS rebinding: a page of another site that has pointed its own name at
    // this address still sends its own name here.
    if (req.headers.host !== host) return json(res, 421, "this server does not answer for that host");
    const lower = target.toLowerCase();
    if (lower.includes("..") || lower.includes("%2f") || lower.includes("%5c") || lower.includes("%2e") || target.includes("\\")) {
      return json(res, 404, "not found");
    }
    const cut = target.indexOf("?");
    const path = cut === -1 ? target : target.slice(0, cut);
    const file = files.get(path);
    if (file) {
      if (method !== "GET" && method !== "HEAD") return json(res, 405, "method not allowed", { allow: "GET, HEAD" });
      return answer(res, 200, { "content-type": file.type, "content-length": String(file.body.length) }, method === "HEAD" ? undefined : file.body);
    }
    const f = forwardTarget(method, target);
    if (!f.ok) return json(res, 404, "not found");
    return forward(req, res, method, f.target, f.write);
  }

  const server = createServer((req, res) => {
    const started = Date.now();
    res.on("finish", () => {
      options.log?.({ method: (req.method ?? "").slice(0, 10), path: logPath(req.url ?? ""), status: res.statusCode, ms: Date.now() - started });
    });
    handle(req, res).catch(() => {
      if (!res.headersSent) json(res, 500, "internal error");
      else res.destroy();
    });
  });
  // A request Node's parser gives up on never reaches `handle`. Left alone, Node
  // answers it with a bare "400 Bad Request" and no header of ours. It is
  // answered here instead, with the same headers as everything else.
  server.on("clientError", (err: NodeJS.ErrnoException, socket) => {
    if (err.code === "ECONNRESET" || !socket.writable) {
      socket.destroy();
      return;
    }
    const [status, reason, error] =
      err.code === "HPE_HEADER_OVERFLOW"
        ? [431, "Request Header Fields Too Large", "request headers are too large"]
        : err.code === "ERR_HTTP_REQUEST_TIMEOUT"
          ? [408, "Request Timeout", "the request took too long"]
          : [400, "Bad Request", "bad request"];
    const body = JSON.stringify({ error });
    const lines = [
      `HTTP/1.1 ${status} ${reason}`,
      ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`),
      "content-type: application/json; charset=utf-8",
      `content-length: ${Buffer.byteLength(body)}`,
      "connection: close",
    ];
    socket.end(`${lines.join("\r\n")}\r\n\r\n${body}`);
  });
  // Bounds on a slow or silent client.
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 64;

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, options.host, () => resolve());
  });
  const port = (server.address() as AddressInfo).port;
  origin = options.origin ?? `http://127.0.0.1:${port}`;
  host = new URL(origin).host;
  headers = securityHeaders(origin);
  return {
    server,
    origin,
    port,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
