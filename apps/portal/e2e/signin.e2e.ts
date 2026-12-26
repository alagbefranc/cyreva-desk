import { readFileSync } from "node:fs";
import { join } from "node:path";
import { issueApiToken } from "@cyreva/db";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser } from "./browser.ts";
import { database, eventually, go, launch, open, pageText, settled, signIn, world } from "./helpers.ts";

let browser: Browser;
beforeAll(async () => {
  browser = await launch();
});
afterAll(async () => {
  await browser.close();
});

describe("signing in", () => {
  it("a manager's token opens the clinic's portal; the header names the clinic and says what kind of sign-in this is", async () => {
    const { context, page } = await open(browser);
    const w = world();
    await page.goto(w.portalUrl);
    expect(await page.title()).toBe("Sign in to Cyreva Desk · Cyreva Desk");
    await page.getByRole("heading", { level: 1, name: "Sign in to Cyreva Desk", exact: true }).waitFor();
    // The sign-in screen says plainly what it is.
    await page.getByText("This is a development sign-in").waitFor();
    await page.getByText("There is no second step to prove it is you.", { exact: false }).waitFor();
    const field = page.getByLabel("Manager sign-in token");
    expect(await field.getAttribute("type")).toBe("password");
    expect(await field.getAttribute("autocomplete")).toBe("off");
    expect(await field.getAttribute("name")).toBeNull();
    await field.fill(w.seeded.a.manager);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("heading", { level: 1, name: "Waiting for you", exact: true }).waitFor();
    expect(await page.getByTestId("clinic-name").innerText()).toBe("Riverbend Family Clinic · Dana Whitfield");
    await page.locator("header").getByText("Development sign-in").waitFor();
    await page.getByRole("button", { name: "Sign out" }).waitFor();
    // Focus is on the screen's heading, and the six sections are there with their counts.
    expect(await page.evaluate(() => document.activeElement?.tagName)).toBe("H1");
    const items = await page.getByRole("navigation").getByRole("button").allInnerTexts();
    expect(items.map((t) => t.replace(/\s*\(\d+\+?\)\s*$/, "").trim())).toEqual(["Waiting for you", "Alerts", "Computers", "Help requests", "Updates", "Safety settings"]);
    await page.waitForFunction(() => /^\(\d+\)$/.test(document.querySelector('[data-testid="count-waiting"]')?.textContent ?? ""));
    await page.waitForFunction(() => document.querySelector('[data-testid="count-alerts"]')?.textContent === "(2)");
    expect(await page.evaluate(() => document.documentElement.lang)).toBe("en-CA");
    await context.close();
  });

  it("a wrong token is refused in plain words", async () => {
    const { context, page, watch } = await open(browser);
    await page.goto(world().portalUrl);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("alert").getByText("Paste your sign-in token first.").waitFor();
    await page.getByLabel("Manager sign-in token").fill("cyr_this_is_not_a_token_anyone_was_given");
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("alert").getByText("That token was not accepted. Check that you pasted all of it.").waitFor();
    expect(await page.getByLabel("Manager sign-in token").inputValue()).toBe("");
    expect(await page.getByRole("navigation").count()).toBe(0);
    expect(watch.responses.filter((r) => r.url().endsWith("/v1/me")).map((r) => r.status())).toEqual([401]);
    await context.close();
  });

  it.each([
    ["a technician's", "tech"],
    ["the AI operator's", "ai"],
  ] as const)("%s token is refused with the fixed message, and nothing of any clinic is fetched", async (_who, which) => {
    const { context, page, watch } = await open(browser);
    await page.goto(world().portalUrl);
    await page.getByLabel("Manager sign-in token").fill(world().seeded.tokens[which]);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("alert").getByText("This sign-in is not a clinic manager's.").waitFor();
    expect(await page.getByRole("navigation").count()).toBe(0);
    expect(watch.requests.filter((r) => r.url().includes("/v1/")).map((r) => new URL(r.url()).pathname)).toEqual(["/v1/me"]);
    // The token was dropped: a second try with an empty field sends nothing.
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("alert").getByText("Paste your sign-in token first.").waitFor();
    expect(watch.requests.filter((r) => r.url().includes("/v1/"))).toHaveLength(1);
    await context.close();
  });

  it("signing out, and a reload, both return to the sign-in screen with the token gone", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await go(page, "#/computers", "Computers");
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByTestId("signin-message").getByText("You are signed out.").waitFor();
    expect(page.url()).toBe(`${world().portalUrl}/`);
    expect(await pageText(page)).not.toContain("FRONT-DESK-01");

    await signIn(page, world().seeded.a.manager);
    await go(page, "#/computers", "Computers");
    await page.reload();
    await page.getByLabel("Manager sign-in token").waitFor();
    expect(await page.getByLabel("Manager sign-in token").inputValue()).toBe("");
    expect(await page.getByRole("navigation").count()).toBe(0);
    await context.close();
  });

  it("a sign-in that ends in mid-session (the token is revoked) goes back to the sign-in screen and says so", async () => {
    const db = await database();
    const user = (await db.query<{ id: string }>("select id from users where clinic_id = $1 and display_name = 'Sam Okafor'", [world().seeded.a.clinic])).rows[0]!.id;
    const token = await issueApiToken(db, { kind: "manager", userId: user, clinicId: world().seeded.a.clinic });
    const { context, page } = await open(browser);
    await signIn(page, token);
    await db.query("update api_tokens set revoked_at = now() where principal_id = $1 and id = (select id from api_tokens where principal_id = $1 order by created_at desc limit 1)", [user]);
    await db.end();
    await page.getByRole("navigation").getByRole("button", { name: /^Computers/ }).click();
    await page.getByTestId("signin-message").getByText("Your sign-in has ended. Sign in again.").waitFor();
    await page.getByLabel("Manager sign-in token").waitFor();
    expect(await pageText(page)).not.toContain("FRONT-DESK-01");
    // What was on screen is gone, and the route with it.
    expect(page.url()).toBe(`${world().portalUrl}/`);
    await context.close();
  });

  it("signs out after 15 minutes without input", async () => {
    const { context, page } = await open(browser);
    await page.clock.install();
    await signIn(page, world().seeded.a.manager);
    await page.clock.fastForward("14:00");
    expect(await page.getByRole("navigation").count()).toBe(1);
    await page.keyboard.press("Shift");
    await page.clock.fastForward("14:00");
    expect(await page.getByRole("navigation").count()).toBe(1);
    await page.clock.fastForward("01:01");
    await page.getByTestId("signin-message").getByText("You were signed out after 15 minutes without activity.").waitFor();
    await context.close();
  });

  it("works with the keyboard alone, and the skip link moves focus to the page's heading", async () => {
    const { context, page } = await open(browser);
    await page.goto(world().portalUrl);
    await page.getByLabel("Manager sign-in token").waitFor();
    // Focus starts in the token field.
    expect(await page.evaluate(() => document.activeElement?.id)).toBe("token");
    await page.keyboard.type(world().seeded.a.manager);
    await page.keyboard.press("Enter");
    await page.getByRole("heading", { level: 1, name: "Waiting for you", exact: true }).waitFor();
    await settled(page);
    await page.locator("a.skip").focus();
    await page.keyboard.press("Enter");
    expect(await page.evaluate(() => document.activeElement?.tagName)).toBe("H1");
    // The skip link's "#main" was not taken for a route.
    expect(page.url()).toBe(`${world().portalUrl}/#/waiting`);
    await page.getByRole("heading", { level: 1, name: "Waiting for you", exact: true }).waitFor();
    await context.close();
  });
});

describe("the token", () => {
  it("is sent only in the Authorization header to the portal, and is in no URL, storage, cookie, page or log", async () => {
    const w = world();
    const token = w.seeded.a.manager;
    const { context, page, watch } = await open(browser);
    await signIn(page, token);
    for (const [hash, heading] of [
      ["#/alerts", "Alerts"],
      [`#/alerts/${w.seeded.a.criticalAlert}`, "Alert"],
      ["#/computers", "Computers"],
      ["#/tickets", "Help requests"],
      [`#/tickets/${w.seeded.a.ticket}`, "Help requests"],
      ["#/updates", "Updates"],
      ["#/safety", "Safety settings"],
    ] as const) {
      await go(page, hash, heading);
    }
    const origin = new URL(w.portalUrl).origin;
    const api = watch.requests.filter((r) => new URL(r.url()).pathname.startsWith("/v1/"));
    expect(api.length).toBeGreaterThan(15);
    for (const r of watch.requests) {
      expect(r.url()).not.toContain(token);
      expect(new URL(r.url()).origin).toBe(origin);
      expect(r.postData() ?? "").not.toContain(token);
      const headers = await r.allHeaders();
      for (const [name, value] of Object.entries(headers)) {
        if (name === "authorization") expect(value).toBe(`Bearer ${token}`);
        else expect(value, name).not.toContain(token);
      }
      expect(headers.cookie).toBeUndefined();
      // Only the API calls carry it; the page, its script and its style sheet do not.
      expect(headers.authorization !== undefined).toBe(new URL(r.url()).pathname.startsWith("/v1/"));
    }
    for (const r of watch.responses) {
      expect(await r.headerValues("set-cookie"), r.url()).toEqual([]);
      expect((await r.allHeaders())["content-security-policy"], r.url()).toContain("default-src 'none'");
    }
    const kept = await page.evaluate(() => ({
      local: JSON.stringify(localStorage),
      session: JSON.stringify(sessionStorage),
      cookie: document.cookie,
      href: location.href,
      dom: document.documentElement.outerHTML,
      values: [...document.querySelectorAll("input, textarea")].map((e) => (e as HTMLInputElement).value).join("\n"),
      history: history.length,
    }));
    for (const [where, text] of Object.entries(kept)) expect(String(text), where).not.toContain(token);
    expect(kept.local).toBe("{}");
    expect(kept.session).toBe("{}");
    expect(kept.cookie).toBe("");
    expect(await context.cookies()).toEqual([]);
    await context.close();

    // The servers' logs: the portal's has a line for these requests, and neither holds the token.
    const portalLog = await eventually("the portal's log has the requests", async () => {
      const text = readFileSync(join(w.logDir, "portal.log"), "utf8");
      return text.includes(`/v1/clinics/${w.seeded.a.clinic}/isolation-allow-list`) ? text : false;
    });
    const apiLog = readFileSync(join(w.logDir, "api.log"), "utf8");
    for (const [name, text] of [["portal.log", portalLog], ["api.log", apiLog]] as const) {
      expect(text.length, name).toBeGreaterThan(0);
      for (const secret of [token, w.seeded.tokens.tech, w.seeded.tokens.ai, w.seeded.b.manager, "Bearer"]) expect(text.includes(secret), `${name} holds a token`).toBe(false);
    }
    // The portal's log has no query strings either.
    expect(portalLog).not.toMatch(/status=|limit=/);
  });

  it("cannot be put in a URL by a browser with scripts off: the form sends nothing, and the server answers a POST with 405", async () => {
    const { context, page, watch } = await open(browser, { javaScriptEnabled: false });
    await page.goto(world().portalUrl);
    await page.getByLabel("Manager sign-in token").fill(world().seeded.a.manager);
    await page.getByRole("button", { name: "Sign in" }).click({ noWaitAfter: true });
    // The page's policy (form-action 'none') stops the submit in the browser, and says so.
    await eventually("the browser refuses to submit the form", async () => watch.console.some((line) => /form-action/.test(line)));
    expect(page.url()).toBe(`${world().portalUrl}/`);
    expect(watch.requests.filter((r) => r.method() !== "GET")).toEqual([]);
    for (const r of watch.requests) {
      expect(r.url()).not.toContain("cyr_");
      expect((await r.allHeaders()).authorization).toBeUndefined();
    }
    await context.close();
    // And a browser without that policy would get nowhere either: the field has no name, and POST / is 405.
    const res = await fetch(`${world().portalUrl}/`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "" });
    expect(res.status).toBe(405);
    expect(res.headers.get("content-security-policy")).toContain("form-action 'none'");
  });
});
