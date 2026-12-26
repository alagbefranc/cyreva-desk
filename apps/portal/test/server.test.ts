import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request, type IncomingHttpHeaders, type Server } from "node:http";
import { connect, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { checkedOrigin, configFromEnv, PortalConfigError } from "../src/server/config.ts";
import { ALLOWED, forwardTarget } from "../src/server/routes.ts";
import { CONTENT_SECURITY_POLICY, loadStatic, logPath, MAX_BODY_BYTES, securityHeaders, startPortal, type Portal } from "../src/server/server.ts";

const here = dirname(fileURLToPath(import.meta.url));
const publicDir = join(here, "..", "public");
const C = "0a0a0a0a-1111-4222-8333-444444444444";
const I = "0b0b0b0b-1111-4222-8333-444444444444";
const AUTH = "Bearer cyr_unit_test_token_not_a_real_one";

// A stub upstream: records what reached it and answers what the test set.
interface Seen {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  body: string;
}
let seen: Seen[] = [];
let reply: { status: number; headers: Record<string, string | string[]>; body: string } = { status: 200, headers: {}, body: "" };
const jsonReply = (status: number, body: unknown, headers: Record<string, string | string[]> = {}) =>
  (reply = { status, headers: { "content-type": "application/json; charset=utf-8", ...headers }, body: JSON.stringify(body) });

let upstream: Server;
let portal: Portal;
let clientDir: string;
const logged: { method: string; path: string; status: number; ms: number }[] = [];

interface Answer {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}
/** A raw request: unlike fetch, it can send any Host, Origin or Cookie. */
function call(method: string, path: string, headers: Record<string, string> = {}, body?: string | Buffer, port = portal.port): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, method, path, headers: { host: `127.0.0.1:${port}`, ...headers } }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end(body);
  });
}
const write = (headers: Record<string, string> = {}) => ({ authorization: AUTH, "content-type": "application/json", ...headers });

beforeAll(async () => {
  upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      seen.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      res.writeHead(reply.status, reply.headers);
      res.end(reply.body);
    });
  });
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  clientDir = mkdtempSync(join(tmpdir(), "portal-unit-"));
  mkdirSync(join(clientDir, "views"));
  writeFileSync(join(clientDir, "main.js"), "export {};\n");
  writeFileSync(join(clientDir, "views", "alerts.js"), "export {};\n");
  writeFileSync(join(clientDir, "main.js.map"), "{}");
  portal = await startPortal({
    host: "127.0.0.1",
    port: 0,
    apiUrl: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`,
    publicDir,
    clientDir,
    log: (line) => logged.push(line),
  });
});
afterAll(async () => {
  await portal.close();
  await new Promise((resolve) => upstream.close(resolve));
  rmSync(clientDir, { recursive: true, force: true });
});
beforeEach(() => {
  seen = [];
  logged.length = 0;
  jsonReply(200, { ok: true });
});

const EXPECTED_HEADERS: Record<string, string> = {
  "content-security-policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "cache-control": "no-store",
};
function expectSecurityHeaders(a: Answer): void {
  for (const [name, value] of Object.entries(EXPECTED_HEADERS)) expect(a.headers[name], name).toBe(value);
  expect(a.headers["set-cookie"]).toBeUndefined();
  expect(a.headers["access-control-allow-origin"]).toBeUndefined();
  expect(a.headers["strict-transport-security"]).toBeUndefined();
}

describe("security headers", () => {
  it("are the full set on the page, a script, a proxied 200, a proxied 401, a 404 and a 405", async () => {
    expect(CONTENT_SECURITY_POLICY).toBe(EXPECTED_HEADERS["content-security-policy"]);
    const page = await call("GET", "/");
    expect(page.status).toBe(200);
    expect(page.headers["content-type"]).toBe("text/html; charset=utf-8");
    expect(page.body).toContain("Cyreva Desk");
    const script = await call("GET", "/client/main.js");
    expect(script.status).toBe(200);
    expect(script.headers["content-type"]).toMatch(/^text\/javascript/);
    const ok = await call("GET", "/v1/me", { authorization: AUTH });
    expect(ok.status).toBe(200);
    jsonReply(401, { error: "invalid token" });
    const unauthorised = await call("GET", "/v1/me", { authorization: AUTH });
    expect(unauthorised.status).toBe(401);
    expect(seen).toHaveLength(2);
    const missing = await call("GET", "/nothing-here");
    expect(missing.status).toBe(404);
    const post = await call("POST", "/", { "content-type": "application/x-www-form-urlencoded" }, "token=x");
    expect(post.status).toBe(405);
    expect(post.headers.allow).toBe("GET, HEAD");
    for (const a of [page, script, ok, unauthorised, missing, post, await call("GET", "/app.css"), await call("OPTIONS", `/v1/clinics/${C}/tickets`)]) expectSecurityHeaders(a);
  });

  it("are also on the answer to a request Node cannot parse: a malformed header line (400) and headers that are too large (431)", async () => {
    // Sent as raw bytes: no HTTP client would send these.
    const raw = (bytes: string) =>
      new Promise<string>((resolve, reject) => {
        const socket = connect(portal.port, "127.0.0.1", () => socket.write(bytes));
        let got = "";
        socket.on("data", (c: Buffer) => (got += c.toString("utf8")));
        socket.on("close", () => resolve(got));
        socket.on("error", reject);
      });
    const host = `host: 127.0.0.1:${portal.port}`;
    const cases: [string, number][] = [
      [`GET / HTTP/1.1\r\n${host}\r\nthis is not a header line\r\n\r\n`, 400],
      [`GET / HTTP/1.1\r\n${host}\r\nx-big: ${"a".repeat(20_000)}\r\n\r\n`, 431],
    ];
    for (const [bytes, status] of cases) {
      const answer = await raw(bytes);
      const [head, body] = answer.split("\r\n\r\n");
      const lines = head!.split("\r\n");
      expect(lines[0], String(status)).toMatch(new RegExp(`^HTTP/1\\.1 ${status} `));
      const got = Object.fromEntries(lines.slice(1).map((l) => [l.slice(0, l.indexOf(":")).toLowerCase(), l.slice(l.indexOf(":") + 1).trim()]));
      for (const [name, value] of Object.entries(EXPECTED_HEADERS)) expect(got[name], `${status} ${name}`).toBe(value);
      expect(got["set-cookie"]).toBeUndefined();
      expect(got.connection).toBe("close");
      expect(JSON.parse(body!)).toEqual({ error: status === 431 ? "request headers are too large" : "bad request" });
    }
    expect(seen).toHaveLength(0);
  });

  it("add HSTS only when the portal's origin is https", () => {
    expect(securityHeaders("http://127.0.0.1:8081")["strict-transport-security"]).toBeUndefined();
    expect(securityHeaders("https://desk.example")["strict-transport-security"]).toMatch(/^max-age=\d{7,}/);
  });
});

describe("static files", () => {
  it("are a fixed map read at start: the page, the style sheet, the icon and the built scripts", async () => {
    const files = await loadStatic(publicDir, clientDir);
    expect([...files.keys()].sort()).toEqual(["/", "/app.css", "/client/main.js", "/client/views/alerts.js", "/favicon.svg"]);
  });

  it("refuse to start without a built client", async () => {
    const empty = mkdtempSync(join(tmpdir(), "portal-unit-empty-"));
    await expect(loadStatic(publicDir, empty)).rejects.toThrow(/not built/);
    rmSync(empty, { recursive: true, force: true });
  });

  it("are matched by exact path: nothing else on the disk can be asked for", async () => {
    for (const path of ["/index.html", "/client/main.js.map", "/client/../package.json", "/client/%2e%2e/package.json", "/..%2fpackage.json", "/client\\main.js", "/client/", "/client/main.js/", "//etc/passwd", "/app.css%00"]) {
      const a = await call("GET", path);
      expect([400, 404], path).toContain(a.status);
      expect(a.body, path).not.toContain("@cyreva/portal");
    }
    expect((await call("HEAD", "/")).body).toBe("");
    expect((await call("GET", "/?x=1")).status).toBe(200);
    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) expect((await call(method, "/client/main.js")).status).toBe(405);
    expect(seen).toHaveLength(0);
  });
});

describe("the proxy's allow-list", () => {
  const allowed: [string, string][] = [
    ["GET", "/v1/me"],
    // Paging: `after` is the id of the last row of the page before.
    ["GET", `/v1/clinics/${C}/alerts?status=open&limit=100&after=${I}`],
    ["GET", `/v1/clinics/${C}/alerts/${I}`],
    ["GET", `/v1/clinics/${C}/devices`],
    ["GET", `/v1/clinics/${C}/actions?status=pending_approval&limit=100&after=${I}`],
    ["POST", `/v1/clinics/${C}/actions/${I}/approve`],
    ["POST", `/v1/clinics/${C}/actions/${I}/decline`],
    ["GET", `/v1/clinics/${C}/tickets?status=open&limit=50&beforeNumber=7`],
    ["POST", `/v1/clinics/${C}/tickets`],
    ["GET", `/v1/clinics/${C}/tickets/${I}`],
    ["POST", `/v1/clinics/${C}/tickets/${I}/messages`],
    ["GET", `/v1/clinics/${C}/manager-updates`],
    ["GET", `/v1/clinics/${C}/ai-kill-switch`],
    ["PUT", `/v1/clinics/${C}/ai-kill-switch`],
    ["GET", `/v1/clinics/${C}/ai-operator`],
    ["GET", `/v1/clinics/${C}/isolation-allow-list`],
    ["PUT", `/v1/clinics/${C}/isolation-allow-list`],
  ];

  it("is exactly the routes of the manager's screens", () => {
    expect(ALLOWED).toHaveLength(allowed.length);
  });

  it.each(allowed)("forwards %s %s unchanged", async (method, path) => {
    const body = method === "GET" ? undefined : '{"x":1}';
    const a = await call(method, path, method === "GET" ? { authorization: AUTH } : write(), body);
    expect(a.status).toBe(200);
    expect(JSON.parse(a.body)).toEqual({ ok: true });
    expect(seen).toHaveLength(1);
    expect(seen[0]!.method).toBe(method);
    expect(seen[0]!.url).toBe(path);
    expect(seen[0]!.body).toBe(body ?? "");
  });

  const refused: [string, string][] = [
    // Technician, operator and connector routes.
    ["POST", `/v1/clinics/${C}/enrolment-tokens`],
    ["PUT", `/v1/clinics/${C}/autonomy/device.isolate`],
    ["DELETE", `/v1/clinics/${C}/autonomy/device.isolate`],
    ["PUT", `/v1/clinics/${C}/ai-operator`],
    ["POST", `/v1/clinics/${C}/actions`],
    ["POST", `/v1/clinics/${C}/operator/tasks/claim`],
    ["GET", `/v1/clinics/${C}/operator/tasks`],
    ["POST", `/v1/clinics/${C}/operator/tasks/${I}/finish`],
    ["GET", `/v1/clinics/${C}/m365`],
    ["POST", `/v1/clinics/${C}/m365/connect`],
    ["GET", `/v1/clinics/${C}/m365/users`],
    ["GET", `/v1/clinics/${C}/audit`],
    ["POST", `/v1/clinics/${C}/alerts/${I}/dismiss`],
    ["POST", `/v1/clinics/${C}/tickets/${I}/resolve`],
    ["GET", "/v1/clinics"],
    ["GET", "/healthz"],
    // The right path with the wrong method.
    ["DELETE", `/v1/clinics/${C}/tickets/${I}`],
    ["PUT", "/v1/me"],
    ["POST", `/v1/clinics/${C}/ai-kill-switch`],
    ["PATCH", `/v1/clinics/${C}/isolation-allow-list`],
    // Ids that are not lower-case UUIDs.
    ["GET", "/v1/clinics/1/devices"],
    ["GET", `/v1/clinics/${C.toUpperCase()}/devices`],
    ["GET", `/v1/clinics/${C}/alerts/not-a-uuid`],
    ["GET", `/v1/clinics/${C}/tickets/${I}x`],
    // Path tricks.
    ["GET", `/v1/clinics/${C}/alerts/../operator/tasks`],
    ["GET", `/v1/clinics/${C}/alerts/%2e%2e/operator/tasks`],
    ["GET", `/v1/clinics/${C}/alerts%2f${I}`],
    ["GET", `/v1/clinics/${C}/alerts%2F${I}`],
    ["GET", `/v1/clinics/${C}%5coperator`],
    ["GET", `/v1/clinics/${C}/devices/`],
    ["GET", `/v1/clinics/${C}//devices`],
    ["GET", `/v1//clinics/${C}/devices`],
    ["GET", `/V1/clinics/${C}/devices`],
    ["GET", `/v1/clinics/${C}/devices;x=1`],
    ["GET", `/v1/clinics/${C}/devices#x`],
    // Query strings.
    ["GET", `/v1/clinics/${C}/devices?status=open`],
    ["GET", `/v1/clinics/${C}/alerts?status=open&debug=1`],
    ["GET", `/v1/clinics/${C}/alerts?status=open&status=closed`],
    ["GET", `/v1/clinics/${C}/alerts?status=`],
    ["GET", `/v1/clinics/${C}/alerts?status=a%20b`],
    ["GET", `/v1/clinics/${C}/alerts?status=open&`],
    ["GET", `/v1/clinics/${C}/alerts?limit=1;drop`],
    // A cursor is a lower-case UUID and nothing else, and only where a list takes one.
    ["GET", `/v1/clinics/${C}/alerts?after=7`],
    ["GET", `/v1/clinics/${C}/alerts?after=${I.toUpperCase()}`],
    ["GET", `/v1/clinics/${C}/alerts?after=${I}x`],
    ["GET", `/v1/clinics/${C}/actions?after=${I}%0a`],
    ["GET", `/v1/clinics/${C}/actions?after=${I}&after=${I}`],
    ["GET", `/v1/clinics/${C}/actions?after=..`],
    ["GET", `/v1/clinics/${C}/tickets?after=${I}`],
    ["GET", `/v1/clinics/${C}/devices?after=${I}`],
    // A hyphen is allowed in a cursor only: every other value is still a plain word.
    ["GET", `/v1/clinics/${C}/alerts?status=${I}`],
    ["GET", `/v1/clinics/${C}/actions?limit=1-2`],
    ["GET", "/v1/me?x=1"],
    ["POST", `/v1/clinics/${C}/tickets?limit=1`],
  ];
  it.each(refused)("refuses %s %s before the upstream is called", async (method, path) => {
    const a = await call(method, path, write(), method === "GET" ? undefined : "{}");
    expect(a.status).toBe(404);
    expect(JSON.parse(a.body)).toEqual({ error: "not found" });
    expect(seen).toHaveLength(0);
    expectSecurityHeaders(a);
  });

  it("refuses an absolute-form or scheme-relative target", async () => {
    for (const target of [`http://127.0.0.1:${portal.port}/v1/me`, "//evil.example/v1/me", "*"]) {
      const a = await call(target === "*" ? "OPTIONS" : "GET", target, { authorization: AUTH });
      expect(a.status, target).toBe(400);
    }
    expect(seen).toHaveLength(0);
  });

  it("decides on the raw target alone", () => {
    expect(forwardTarget("GET", `/v1/clinics/${C}/alerts?limit=5&status=open`)).toEqual({ ok: true, target: `/v1/clinics/${C}/alerts?limit=5&status=open`, write: false });
    expect(forwardTarget("PUT", `/v1/clinics/${C}/ai-kill-switch`)).toEqual({ ok: true, target: `/v1/clinics/${C}/ai-kill-switch`, write: true });
    expect(forwardTarget("GET", `/v1/clinics/${C}/alerts?`)).toEqual({ ok: false });
    const paged = `/v1/clinics/${C}/actions?status=decided&limit=10&after=${I}`;
    expect(forwardTarget("GET", paged)).toEqual({ ok: true, target: paged, write: false });
    expect(forwardTarget("get", "/v1/me")).toEqual({ ok: false });
  });
});

describe("what the proxy sends on and passes back", () => {
  it("forwards authorization, content-type and accept, and nothing else: no cookie, no forwarding header", async () => {
    const a = await call(
      "POST",
      `/v1/clinics/${C}/tickets`,
      write({ cookie: "session=stolen; other=1", "x-forwarded-for": "10.9.9.9", "x-forwarded-host": "evil.example", forwarded: "for=evil", "x-custom": "1", "user-agent": "unit", referer: "http://evil.example/", accept: "text/html" }),
      '{"subject":"s"}',
    );
    expect(a.status).toBe(200);
    const h = seen[0]!.headers;
    expect(h.authorization).toBe(AUTH);
    expect(h["content-type"]).toBe("application/json");
    expect(h.accept).toBe("application/json");
    for (const name of ["cookie", "x-forwarded-for", "x-forwarded-host", "forwarded", "x-custom", "referer", "origin"]) expect(h[name], name).toBeUndefined();
    expect(h["user-agent"]).not.toBe("unit");
    expect(seen[0]!.body).toBe('{"subject":"s"}');
  });

  it("drops the upstream's cookies and other headers; passes JSON, the status and Retry-After", async () => {
    jsonReply(503, { error: "busy", on: true, cancelPending: true }, { "set-cookie": ["a=1; Path=/", "b=2"], "retry-after": "3", "x-powered-by": "stub", "access-control-allow-origin": "*", location: "http://evil.example/" });
    const a = await call("PUT", `/v1/clinics/${C}/ai-kill-switch`, write(), '{"on":true}');
    expect(a.status).toBe(503);
    expect(JSON.parse(a.body)).toEqual({ error: "busy", on: true, cancelPending: true });
    expect(a.headers["retry-after"]).toBe("3");
    expect(a.headers["content-type"]).toBe("application/json; charset=utf-8");
    for (const name of ["set-cookie", "x-powered-by", "access-control-allow-origin", "location"]) expect(a.headers[name], name).toBeUndefined();
    expectSecurityHeaders(a);
  });

  it("does not pass on anything that is not JSON, and does not follow a redirect", async () => {
    reply = { status: 200, headers: { "content-type": "text/html" }, body: "<script>alert(1)</script>" };
    const html = await call("GET", "/v1/me", { authorization: AUTH });
    expect(html.status).toBe(502);
    expect(html.body).not.toContain("<script>");
    reply = { status: 302, headers: { location: `http://127.0.0.1:${portal.port}/`, "content-type": "application/json" }, body: "{}" };
    const redirect = await call("GET", "/v1/me", { authorization: AUTH });
    expect(redirect.status).toBe(502);
    expect(redirect.headers.location).toBeUndefined();
    expect(seen).toHaveLength(2);
    reply = { status: 204, headers: {}, body: "" };
    expect((await call("GET", "/v1/me", { authorization: AUTH })).status).toBe(204);
  });

  it("answers 401 itself when there is no bearer token, without calling the upstream", async () => {
    for (const headers of [{}, { authorization: "Basic dXNlcjpwdw==" }, { cookie: "session=x" }, { authorization: `Bearer ${"x".repeat(600)}` }]) {
      const a = await call("GET", "/v1/me", headers as Record<string, string>);
      expect(a.status).toBe(401);
      expectSecurityHeaders(a);
    }
    // A write from another site with no token: refused, whatever else it carries.
    const csrf = await call("POST", `/v1/clinics/${C}/actions/${I}/approve`, { "content-type": "text/plain", cookie: "session=x" }, "{}");
    expect(csrf.status).toBe(401);
    expect(seen).toHaveLength(0);
  });

  it("refuses a request that says it comes from another origin or site", async () => {
    const path = `/v1/clinics/${C}/ai-kill-switch`;
    for (const extra of [{ origin: "http://evil.example" }, { origin: "null" }, { origin: `http://localhost:${portal.port}` }, { "sec-fetch-site": "cross-site" }, { "sec-fetch-site": "same-site" }]) {
      const a = await call("PUT", path, write(extra as Record<string, string>), '{"on":false}');
      expect(a.status, JSON.stringify(extra)).toBe(403);
      const read = await call("GET", path, { authorization: AUTH, ...(extra as Record<string, string>) });
      expect(read.status, JSON.stringify(extra)).toBe(403);
    }
    expect(seen).toHaveLength(0);
    const own = await call("PUT", path, write({ origin: portal.origin, "sec-fetch-site": "same-origin" }), '{"on":false}');
    expect(own.status).toBe(200);
    expect(seen).toHaveLength(1);
  });

  it("refuses a Host that is not its own (DNS rebinding)", async () => {
    for (const host of ["evil.example", `evil.example:${portal.port}`, `localhost:${portal.port}`, "127.0.0.1", `127.0.0.1:${portal.port + 1}`]) {
      expect((await call("GET", "/v1/me", { authorization: AUTH, host })).status, host).toBe(421);
      expect((await call("GET", "/", { host })).status, host).toBe(421);
    }
    expect(seen).toHaveLength(0);
  });

  it("needs application/json on a write, and refuses a body over 64 KB before the upstream is called", async () => {
    const path = `/v1/clinics/${C}/tickets`;
    for (const type of ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"]) {
      expect((await call("POST", path, { authorization: AUTH, "content-type": type }, "{}")).status, type).toBe(415);
    }
    expect((await call("POST", path, { authorization: AUTH }, "{}")).status).toBe(415);
    const big = Buffer.alloc(MAX_BODY_BYTES + 1, "a");
    expect((await call("POST", path, write(), big)).status).toBe(413);
    expect((await call("POST", path, write({ "transfer-encoding": "chunked" }), big)).status).toBe(413);
    expect(seen).toHaveLength(0);
    const fits = Buffer.alloc(MAX_BODY_BYTES, "a");
    expect((await call("POST", path, write({ "content-type": "application/json; charset=utf-8" }), fits)).status).toBe(200);
    expect(seen[0]!.body.length).toBe(MAX_BODY_BYTES);
  });

  it("answers 502 when the upstream is down and 504 when it is silent", async () => {
    const dead = await startPortal({ host: "127.0.0.1", port: 0, apiUrl: "http://127.0.0.1:1", publicDir, clientDir });
    const a = await call("GET", "/v1/me", { authorization: AUTH }, undefined, dead.port);
    expect(a.status).toBe(502);
    expect(a.body).not.toMatch(/ECONNREFUSED|127\.0\.0\.1/);
    await dead.close();
    const slow = await startPortal({
      host: "127.0.0.1",
      port: 0,
      apiUrl: "http://127.0.0.1:1",
      publicDir,
      clientDir,
      upstreamTimeoutMs: 20,
      fetch: ((_url: unknown, init?: RequestInit) =>
        new Promise((_resolve, reject) => init!.signal!.addEventListener("abort", () => reject(init!.signal!.reason)))) as typeof fetch,
    });
    expect((await call("GET", "/v1/me", { authorization: AUTH }, undefined, slow.port)).status).toBe(504);
    await slow.close();
  });
});

describe("the request log", () => {
  it("holds the method, the path without its query, the status and the time: no header and no body", async () => {
    await call("GET", `/v1/clinics/${C}/alerts?status=open&limit=5`, { authorization: AUTH });
    await call("POST", `/v1/clinics/${C}/tickets`, write(), '{"subject":"secret words"}');
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(logged.map((l) => [l.method, l.path, l.status])).toEqual([
      ["GET", `/v1/clinics/${C}/alerts`, 200],
      ["POST", `/v1/clinics/${C}/tickets`, 200],
    ]);
    const text = JSON.stringify(logged);
    expect(text).not.toContain("cyr_");
    expect(text).not.toContain("secret words");
    expect(text).not.toContain("status=open");
    for (const line of logged) expect(Object.keys(line).sort()).toEqual(["method", "ms", "path", "status"]);
    expect(logPath("/?token=cyr_abc#x")).toBe("/");
    expect(logPath("/a\r\nb")).toBe("/a??b");
  });
});

describe("configuration", () => {
  it("takes an https upstream or a loopback http one, and nothing else", () => {
    expect(checkedOrigin("X", "http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    expect(checkedOrigin("X", "http://localhost:8080/")).toBe("http://localhost:8080");
    expect(checkedOrigin("X", "https://api.cyreva.example")).toBe("https://api.cyreva.example");
    for (const bad of ["http://api.cyreva.example", "http://10.0.0.5:8080", "http://127.0.0.1.evil.example", "ftp://127.0.0.1", "https://user:pw@api.example", "https://api.example/v1", "https://api.example/?x=1", "not a url", ""]) {
      expect(() => checkedOrigin("X", bad), bad).toThrow(PortalConfigError);
    }
  });

  it("has loopback defaults", () => {
    expect(configFromEnv({})).toEqual({ host: "127.0.0.1", port: 8081, apiUrl: "http://127.0.0.1:8080" });
    expect(configFromEnv({ PORTAL_PORT: "9000", PORTAL_ORIGIN: "https://desk.example", PORTAL_API_URL: "https://api.example" })).toEqual({
      host: "127.0.0.1",
      port: 9000,
      apiUrl: "https://api.example",
      origin: "https://desk.example",
    });
    expect(() => configFromEnv({ PORTAL_PORT: "http" })).toThrow(PortalConfigError);
    expect(() => configFromEnv({ PORTAL_PORT: "70000" })).toThrow(PortalConfigError);
    expect(() => configFromEnv({ PORTAL_API_URL: "http://example.com" })).toThrow(PortalConfigError);
  });
});
