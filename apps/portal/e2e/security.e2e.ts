import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser, Page } from "./browser.ts";
import { eventually, expectNothingRan, go, launch, nav, open, pageText, settled, signIn, world, type Watch } from "./helpers.ts";
import { XSS } from "./seed.ts";

let browser: Browser;
beforeAll(async () => {
  browser = await launch();
});
afterAll(async () => {
  await browser.close();
});

const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

/** The text is on the page exactly as stored, inside an element that only holds text. */
async function shownAsText(page: Page, text: string, within = "body"): Promise<void> {
  const found = await page.evaluate(
    ({ text, within }) => [...document.querySelectorAll(`${within} bdi, ${within} [data-testid="ai-block"] p, ${within} [data-testid="ai-block"] dd, ${within} option`)].filter((el) => (el.textContent ?? "").includes(text) && el.children.length === 0).length,
    { text, within },
  );
  expect(found, `"${text}" shown as text`).toBeGreaterThan(0);
}
async function expectCspEverywhere(watch: Watch): Promise<void> {
  expect(watch.responses.length).toBeGreaterThan(3);
  for (const r of watch.responses) {
    const headers = await r.allHeaders();
    expect(headers["content-security-policy"], r.url()).toBe(CSP);
    expect(headers["x-content-type-options"], r.url()).toBe("nosniff");
    expect(headers["x-frame-options"], r.url()).toBe("DENY");
    expect(await r.headerValues("set-cookie"), r.url()).toEqual([]);
  }
}

describe("hostile text from devices, people and the model is only ever text", () => {
  it("the clinic's name, a computer's name and its facts", async () => {
    const { context, page, watch } = await open(browser);
    const x = world().seeded.x;
    await signIn(page, x.manager);
    expect(await page.getByTestId("clinic-name").innerText()).toBe(`${XSS.script}${XSS.img} Clinic · ${XSS.img} Mallory`);
    await nav(page, "Computers");
    const row = page.getByTestId("device-row");
    expect(await row.count()).toBe(1);
    expect(await row.locator("th").innerText()).toBe(`${XSS.img}${XSS.script}`);
    await row.locator("summary").click();
    for (const text of [XSS.script, XSS.link, XSS.svg]) await shownAsText(page, text, '[data-testid="device-row"]');
    await expectNothingRan(page, watch);
    await expectCspEverywhere(watch);
    await context.close();
  });

  it("a request's parameters (names and values), its target's name, and what a computer answered", async () => {
    const { context, page, watch } = await open(browser);
    await signIn(page, world().seeded.x.manager);
    const card = page.getByTestId("approval-card");
    expect(await card.count()).toBe(1);
    const echo = await card.getByTestId("echo").innerText();
    expect(echo).toContain(`${XSS.img} = ${XSS.script}`);
    expect(echo).toContain(`note = ${XSS.link}`);
    expect(echo).toContain(`${XSS.img}${XSS.script}`);
    // The dialog shows them again, still as text.
    await card.getByRole("button", { name: "Approve…" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    expect(await dialog.getByTestId("echo").innerText()).toBe(echo);
    await shownAsText(page, XSS.script, "dialog");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    const decided = page.getByTestId("decided-card");
    expect(await decided.innerText()).toContain(`${XSS.img} ${XSS.script}`);
    await shownAsText(page, `${XSS.img} ${XSS.script}`, '[data-testid="decided-card"]');
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("an alert's reported detail: values from the database, and a hostile field name from a hostile answer", async () => {
    const { context, page, watch } = await open(browser);
    const x = world().seeded.x;
    await signIn(page, x.manager);
    // The database only stores the detail names it knows, so a hostile NAME is put into the API's
    // answer on its way to the page: the portal must not rely on what is checked upstream.
    await page.route(
      (url) => url.pathname.endsWith(`/alerts/${x.alert}`),
      async (route) => {
        const real = await route.fetch();
        const body = await real.json();
        body.alert.detail.fields[XSS.img] = XSS.script;
        body.alert.detail.fields["<a href=javascript:window.__xss=1>name</a>"] = "value";
        body.alert.kind = XSS.script;
        body.alert.severity = XSS.img;
        body.alert.status = `" onmouseover="window.__xss=1`;
        return route.fulfill({ response: real, json: body });
      },
    );
    await nav(page, "Alerts");
    expect(await page.getByTestId("alert-row").innerText()).toContain(`${XSS.img}${XSS.script}`);
    await page.getByTestId("alert-row").getByRole("button", { name: /Open/ }).click();
    await page.getByRole("heading", { level: 1, name: "Alert", exact: true }).waitFor();
    await settled(page);
    const text = await pageText(page);
    for (const shown of [`C:\\${XSS.img}`, XSS.script, XSS.link, "<a href=javascript:window.__xss=1>name</a>", "Not recognised", '" onmouseover="window.__xss=1']) expect(text).toContain(shown);
    await shownAsText(page, XSS.img);
    await shownAsText(page, "<a href=javascript:window.__xss=1>name</a>");
    // The AI's notice about this alert, written through the API with markup for words.
    const block = page.getByTestId("ai-block");
    expect(await block.count()).toBe(1);
    expect(await block.innerText()).toContain("Written by the AI assistant. Check before acting on it.");
    expect(await block.innerText()).toContain(`${XSS.img} ${XSS.script}`);
    await page.unrouteAll({ behavior: "wait" });
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("a help request's subject and text, and a message written under the AI assistant's name", async () => {
    const { context, page, watch } = await open(browser);
    const x = world().seeded.x;
    await signIn(page, x.manager);
    await nav(page, "Help requests");
    expect(await page.getByTestId("ticket-row").locator("th").innerText()).toBe(`${XSS.script} ${XSS.link}`);
    await page.getByTestId("ticket-row").getByRole("button", { name: /Open/ }).click();
    await page.getByTestId("message").first().waitFor();
    await settled(page);
    expect(await page.getByRole("heading", { level: 2 }).first().innerText()).toContain(`${XSS.script} ${XSS.link}`);
    const messages = page.getByTestId("message");
    expect(await messages.count()).toBe(3);
    // The manager's own text, line breaks kept.
    expect(await messages.nth(0).locator(".message-body").innerText()).toBe(`${XSS.img}\n${XSS.script}\n${XSS.link}`);
    expect(await messages.nth(0).getByTestId("ai-block").count()).toBe(0);
    // The two messages of the AI assistant: one through the API, one written straight into the database.
    for (const [n, body] of [
      [1, `${XSS.img} ${XSS.script}`],
      [2, `${XSS.img} ${XSS.script} ${XSS.link}`],
    ] as const) {
      const block = messages.nth(n).getByTestId("ai-block");
      expect(await block.count()).toBe(1);
      expect(await block.locator(".ai-label").innerText()).toBe("Written by the AI assistant. Check before acting on it.");
      expect(await block.locator(".message-body").innerText()).toBe(body);
    }
    // The form to ask for help lists the computer by name: text there too.
    await go(page, "#/tickets/new", "Ask for help");
    await page.waitForFunction(() => document.querySelectorAll("select option").length > 9);
    await shownAsText(page, XSS.img, "main");
    await expectNothingRan(page, watch);
    await expectCspEverywhere(watch);
    await context.close();
  });

  it("manager updates: the real notice the AI wrote with markup, and a wholly hostile answer", async () => {
    const { context, page, watch } = await open(browser);
    const x = world().seeded.x;
    await signIn(page, x.manager);
    await nav(page, "Updates");
    // Through the real API: a daily summary and the notice about the alert.
    const real = page.getByTestId("update-card").filter({ hasText: "Security notice" });
    expect(await real.count()).toBe(1);
    const block = real.getByTestId("ai-block");
    expect(await block.locator(".ai-label").innerText()).toBe("Written by the AI assistant. Check before acting on it.");
    expect(await block.innerText()).toContain(`${XSS.img} ${XSS.script}`);
    expect(await block.innerText()).toContain("<svg onload=window.__xss=1>");
    await shownAsText(page, `${XSS.img} ${XSS.script}`);
    await expectNothingRan(page, watch);
    await expectCspEverywhere(watch);

    // An answer no database check would let through: every member hostile.
    const id = (n: number) => `00000000-0000-4000-8000-00000000000${n}`;
    await page.route(
      (url) => url.pathname.endsWith("/manager-updates"),
      (route) =>
        route.fulfill({
          status: 200,
          contentType: "application/json",
          json: {
            updates: [
              {
                id: id(1),
                kind: "incident_notice",
                createdAt: "<img src=x onerror=window.__xss=1>",
                facts: { alertId: "javascript:window.__xss=1", kind: XSS.script, severity: XSS.img, alertStatus: XSS.svg, about: XSS.link, action: { action: XSS.img, requestedBy: XSS.script, decision: XSS.svg, status: XSS.link, waitingForAPerson: true } },
                body: { modelWritten: true, fields: { assessment: XSS.script, managerActionNeeded: "<b>yes</b>", whatHappened: `${XSS.img} ${XSS.script} ${XSS.link}`, managerShouldDo: `${XSS.svg} [reset your password](https://evil.example/reset)` } },
              },
              { id: id(2), kind: "daily_brief", createdAt: "2026-12-24T10:00:00.000Z", facts: { text: { summary: [XSS.img, XSS.script, { html: "<b>x</b>" }], waitingOnManager: [XSS.link] } }, body: null },
              { id: id(3), kind: XSS.img, createdAt: null, facts: XSS.script, body: XSS.script },
              { id: id(4), kind: "incident_notice", createdAt: "2026-12-24T10:00:00.000Z", facts: { notAssessedBecause: XSS.img }, body: null },
              { id: `${id(5)}"><script>window.__xss=1</script>`, kind: "daily_brief", facts: {} },
              "<script>window.__xss=1</script>",
            ],
          },
        }),
    );
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.getByText("[reset your password](https://evil.example/reset)", { exact: false }).waitFor();
    await settled(page);
    const cards = page.getByTestId("update-card");
    // The row whose id is not an id, and the row that is not an object, are dropped.
    expect(await cards.count()).toBe(4);
    const hostile = cards.nth(0);
    const ai = hostile.getByTestId("ai-block");
    expect(await ai.locator(".ai-label").innerText()).toBe("Written by the AI assistant. Check before acting on it.");
    expect(await ai.innerText()).toContain(`${XSS.img} ${XSS.script} ${XSS.link}`);
    expect(await ai.innerText()).toContain("[reset your password](https://evil.example/reset)");
    expect(await hostile.innerText()).toContain("Not recognised");
    // No way from a hostile alert id to anywhere.
    expect(await hostile.getByRole("button", { name: "Open this alert" }).count()).toBe(0);
    expect(await cards.nth(1).innerText()).toContain(XSS.img);
    expect(await cards.nth(1).getByTestId("ai-block").count()).toBe(0);
    expect(await cards.nth(2).innerText()).toContain(XSS.img);
    expect(await cards.nth(3).getByTestId("no-assessment").innerText()).toContain(XSS.img);
    await shownAsText(page, XSS.img);
    await shownAsText(page, XSS.script);
    await page.unrouteAll({ behavior: "wait" });
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("the address bar cannot put text on the page", async () => {
    const { context, page, watch } = await open(browser);
    await signIn(page, world().seeded.x.manager);
    for (const hash of ["#/alerts/<img src=x onerror=window.__xss=1>", "#<script>window.__xss=1</script>", "#/tickets/javascript:window.__xss=1", "#/../../v1/me"]) {
      await page.evaluate((h) => {
        location.hash = h;
      }, hash);
      await page.waitForFunction(() => location.hash === "#/waiting");
      await page.getByRole("heading", { level: 1, name: "Waiting for you", exact: true }).waitFor();
    }
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("the page's own policy would stop markup even if the code tried: Trusted Types refuses a string as HTML", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.e.manager);
    const tried = await page.evaluate(() => {
      const out: string[] = [];
      const el = document.createElement("div");
      for (const attempt of [
        () => (el.innerHTML = "<img src=x onerror=window.__xss=1>"),
        () => el.insertAdjacentHTML("beforeend", "<img src=x onerror=window.__xss=1>"),
        () => new DOMParser().parseFromString("<img src=x onerror=window.__xss=1>", "text/html"),
      ]) {
        try {
          attempt();
          out.push("allowed");
        } catch (err) {
          out.push((err as Error).name);
        }
      }
      return { out, xss: (window as unknown as { __xss?: unknown }).__xss, children: el.children.length };
    });
    expect(tried.out).toEqual(["TypeError", "TypeError", "TypeError"]);
    expect(tried.xss).toBeUndefined();
    expect(tried.children).toBe(0);
    await context.close();
  });
});

describe("clickjacking", () => {
  let other: Server;
  beforeAll(async () => {
    // Another site, on another loopback port, that puts the portal in a frame.
    other = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><title>other site</title><h1>Win a prize</h1><iframe id="f" src="${world().portalUrl}/" width="800" height="600"></iframe>`);
    });
    await new Promise<void>((resolve) => other.listen(0, "127.0.0.1", resolve));
  });
  afterAll(async () => {
    await new Promise((resolve) => other.close(resolve));
  });

  it("another site cannot show the portal in a frame", async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    const lines: string[] = [];
    page.on("console", (m) => lines.push(m.text()));
    await page.goto(`http://127.0.0.1:${(other.address() as AddressInfo).port}/`);
    await page.getByRole("heading", { name: "Win a prize" }).waitFor();
    // The browser refuses, and says why.
    await eventually("the browser refuses to frame the portal", async () => lines.some((l) => /frame-ancestors|X-Frame-Options/i.test(l)));
    const frames = page.frames();
    expect(frames.length).toBe(2);
    const framed = frames[1]!;
    expect(framed.url().startsWith(world().portalUrl)).toBe(false);
    const content = await framed.content().catch(() => "");
    expect(content).not.toContain("Manager sign-in token");
    expect(content).not.toContain("Sign in to Cyreva Desk");
    expect(await framed.locator("#token").count()).toBe(0);
    await context.close();
  });
});

describe("requests from other sites (CSRF)", () => {
  const target = () => `${world().portalUrl}/v1/clinics/${world().seeded.a.clinic}/ai-kill-switch`;
  const state = async () => (await (await fetch(target(), { headers: { authorization: `Bearer ${world().seeded.a.manager}` } })).json()) as { on: boolean };

  it("there is no cookie to ride on: a write without the token is 401, whatever the browser would send along", async () => {
    const before = await state();
    for (const headers of [
      { "content-type": "application/json" },
      { "content-type": "text/plain" },
      { "content-type": "application/json", cookie: "session=anything; __Host-session=anything" },
      { "content-type": "application/x-www-form-urlencoded" },
    ]) {
      const res = await fetch(target(), { method: "PUT", headers, body: '{"on":true}' });
      expect(res.status).toBe(401);
      expect(res.headers.get("set-cookie")).toBeNull();
      expect(res.headers.get("access-control-allow-origin")).toBeNull();
    }
    expect(await state()).toEqual(before);
  });

  it("even with a valid token, a write that names another origin or site is refused by the portal", async () => {
    const before = await state();
    const auth = { authorization: `Bearer ${world().seeded.a.manager}`, "content-type": "application/json" };
    for (const extra of [{ origin: "http://evil.example" }, { origin: "null" }, { "sec-fetch-site": "cross-site" }, { "sec-fetch-site": "same-site" }]) {
      const res = await fetch(target(), { method: "PUT", headers: { ...auth, ...extra }, body: '{"on":true}' });
      expect(res.status, JSON.stringify(extra)).toBe(403);
    }
    expect(await state()).toEqual(before);
  });

  it("a page of another site cannot read or write through the portal from a browser", async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    const server = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<!doctype html><title>other site</title><h1>other</h1>");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      await page.goto(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`);
      const before = await state();
      const got = await page.evaluate(
        async ({ url, token }) => {
          const out: string[] = [];
          const attempts: RequestInit[] = [
            { method: "PUT", headers: { "content-type": "text/plain" }, body: '{"on":true}', mode: "no-cors", credentials: "include" },
            { method: "PUT", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: '{"on":true}' },
            { method: "GET", headers: { authorization: `Bearer ${token}` } },
          ];
          for (const init of attempts) {
            try {
              const res = await fetch(url, init);
              out.push(`${res.type}:${res.status}`);
            } catch {
              out.push("blocked");
            }
          }
          return out;
        },
        { url: target(), token: world().seeded.a.manager },
      );
      // No CORS headers: the browser sends nothing with the token, and nothing can be read.
      expect(got).toEqual(["blocked", "blocked", "blocked"]);
      expect(await state()).toEqual(before);
    } finally {
      await context.close();
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

describe("what the portal's origin can reach", () => {
  it("only the manager's routes: technician, operator and connector routes are 404 at the portal, even with a technician's token", async () => {
    const w = world();
    const c = w.seeded.a.clinic;
    for (const token of [w.seeded.a.manager, w.seeded.tokens.tech, w.seeded.tokens.ai]) {
      const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" };
      for (const [method, path] of [
        ["POST", `/v1/clinics/${c}/enrolment-tokens`],
        ["POST", `/v1/clinics/${c}/actions`],
        ["PUT", `/v1/clinics/${c}/autonomy/device.isolate`],
        ["PUT", `/v1/clinics/${c}/ai-operator`],
        ["POST", `/v1/clinics/${c}/operator/tasks/claim`],
        ["GET", `/v1/clinics/${c}/operator/tasks`],
        ["GET", `/v1/clinics/${c}/audit`],
        ["GET", `/v1/clinics/${c}/alerts%2f..%2fdevices`],
        ["GET", `/v1/clinics/${c}/devices?debug=1`],
        ["GET", "/healthz"],
      ] as const) {
        const res = await fetch(`${w.portalUrl}${path}`, { method, headers, ...(method === "GET" ? {} : { body: "{}" }) });
        expect(res.status, `${method} ${path}`).toBe(404);
        expect(await res.json()).toEqual({ error: "not found" });
        expect(res.headers.get("content-security-policy")).toBe(CSP);
      }
    }
    // The same technician route on the API itself does answer: it is the portal that does not pass it on.
    const direct = await fetch(`${w.apiUrl}/v1/clinics/${c}/operator/tasks`, { headers: { authorization: `Bearer ${w.seeded.tokens.tech}` } });
    expect(direct.status).toBe(200);
  });

  it("the API itself gives no cross-origin access and its answers are not cached", async () => {
    const w = world();
    const res = await fetch(`${w.apiUrl}/v1/me`, { headers: { authorization: `Bearer ${w.seeded.a.manager}`, origin: w.portalUrl } });
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
    expect(res.headers.get("cache-control")).toBe("no-store");
    const preflight = await fetch(`${w.apiUrl}/v1/me`, { method: "OPTIONS", headers: { origin: "http://evil.example", "access-control-request-method": "GET", "access-control-request-headers": "authorization" } });
    expect(preflight.headers.get("access-control-allow-origin")).toBeNull();
    expect(preflight.headers.get("access-control-allow-headers")).toBeNull();
  });
});

describe("layout and reading", () => {
  it("nothing scrolls sideways at 320 px, and controls are at least 44 px tall", async () => {
    const { context, page } = await open(browser, { viewport: { width: 320, height: 640 } });
    await signIn(page, world().seeded.a.manager);
    for (const [name, heading] of [
      ["Waiting for you", "Waiting for you"],
      ["Alerts", "Alerts"],
      ["Computers", "Computers"],
      ["Help requests", "Help requests"],
      ["Updates", "Updates"],
      ["Safety settings", "Safety settings"],
    ] as const) {
      await nav(page, name, heading);
      const size = await page.evaluate(() => ({
        overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        small: [...document.querySelectorAll("button, summary")].filter((el) => (el as HTMLElement).offsetParent !== null && el.getBoundingClientRect().height < 44).map((el) => el.textContent),
      }));
      expect(size.overflow, name).toBeLessThanOrEqual(0);
      expect(size.small, name).toEqual([]);
    }
    await context.close();
  });

  it("each screen has one h1, which takes the focus, and landmarks", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    for (const name of ["Alerts", "Computers", "Help requests", "Updates", "Safety settings", "Waiting for you"]) {
      await nav(page, name);
      const got = await page.evaluate(() => ({
        h1: document.querySelectorAll("h1").length,
        focus: document.activeElement?.tagName,
        landmarks: ["header", "nav", "main"].map((t) => document.querySelectorAll(t).length),
        current: [...document.querySelectorAll('nav [aria-current="page"]')].map((e) => e.firstElementChild?.textContent),
        title: document.title,
        live: document.querySelectorAll('[aria-live="polite"]').length,
      }));
      expect(got).toMatchObject({ h1: 1, focus: "H1", landmarks: [1, 1, 1], current: [name], title: `${name} · Cyreva Desk` });
      expect(got.live).toBeGreaterThanOrEqual(1);
    }
    await context.close();
  });
});
