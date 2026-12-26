/** What every end-to-end test file shares: a browser, a watched page, sign-in, the database. */
import pg from "pg";
import { expect, inject } from "vitest";
import { chromium, type Browser, type BrowserContext, type Page, type Request, type Response } from "./browser.ts";
import type { WorldInfo } from "./global-setup.ts";

export const world = (): WorldInfo => inject("world");

export async function database(): Promise<pg.Client> {
  const db = new pg.Client({ connectionString: world().dbUrl });
  await db.connect();
  return db;
}

/** Everything a page did that a test may want to assert on. */
export interface Watch {
  requests: Request[];
  responses: Response[];
  dialogs: string[];
  console: string[];
  pageErrors: string[];
}
export interface Opened {
  context: BrowserContext;
  page: Page;
  watch: Watch;
}

export const launch = (): Promise<Browser> => chromium.launch();

export async function open(browser: Browser, options: { javaScriptEnabled?: boolean; viewport?: { width: number; height: number } } = {}): Promise<Opened> {
  const context = await browser.newContext({ viewport: options.viewport ?? { width: 1280, height: 900 }, locale: "en-CA", timezoneId: "America/Winnipeg", ...(options.javaScriptEnabled === false ? { javaScriptEnabled: false } : {}) });
  const page = await context.newPage();
  const watch: Watch = { requests: [], responses: [], dialogs: [], console: [], pageErrors: [] };
  page.on("request", (r) => watch.requests.push(r));
  page.on("response", (r) => watch.responses.push(r));
  page.on("console", (m) => watch.console.push(`${m.type()}: ${m.text()}`));
  page.on("pageerror", (e) => watch.pageErrors.push(String(e)));
  page.on("dialog", (d) => {
    watch.dialogs.push(d.message());
    void d.dismiss();
  });
  return { context, page, watch };
}

/** Nothing on the page is still loading. */
export async function settled(page: Page): Promise<void> {
  await page.waitForFunction(() => document.querySelector('[aria-busy="true"]') === null);
}

export async function signIn(page: Page, token: string): Promise<void> {
  await page.goto(world().portalUrl);
  await page.getByLabel("Manager sign-in token").fill(token);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { level: 1, name: "Waiting for you" }).waitFor();
  await settled(page);
}

/** Goes to a screen by its route (fixed words and ids), as a bookmark or the back button would. */
export async function go(page: Page, hash: string, heading: string | RegExp): Promise<void> {
  await page.evaluate((h) => {
    location.hash = h;
  }, hash);
  await page.getByRole("heading", { level: 1, name: heading, exact: true }).waitFor();
  await settled(page);
}

export async function nav(page: Page, name: string, heading: string | RegExp = name): Promise<void> {
  await page.getByRole("navigation").getByRole("button", { name: new RegExp(`^${name}`) }).click();
  await page.getByRole("heading", { level: 1, name: heading, exact: true }).waitFor();
  await settled(page);
}

/** Waits for a condition outside the page (the database, a log file). */
export async function eventually<T>(what: string, check: () => Promise<T | false | null | undefined>, timeoutMs = 15_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const got = await check();
    if (got !== false && got !== null && got !== undefined) return got;
    if (Date.now() > deadline) throw new Error(`timed out waiting for: ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

/**
 * Nothing ran that should not have: no dialog, no script-set marker, no
 * Content-Security-Policy or Trusted Types complaint, no uncaught error, no
 * request to anywhere but the portal, and no element that could carry a link,
 * a picture or a script inside the regions that show data.
 */
export async function expectNothingRan(page: Page, watch: Watch): Promise<void> {
  expect(watch.dialogs).toEqual([]);
  expect(watch.pageErrors).toEqual([]);
  expect(watch.console.filter((line) => /content security policy|trusted ?types?|trustedhtml|refused to/i.test(line))).toEqual([]);
  const origin = new URL(world().portalUrl).origin;
  for (const r of watch.requests) expect(new URL(r.url()).origin, r.url()).toBe(origin);
  const found = await page.evaluate(() => ({
    xss: (window as unknown as { __xss?: unknown }).__xss,
    inData: document.querySelectorAll('[data-region="data"] :is(a, img, script, svg, iframe, object, embed, link, style, form, input, button[formaction], [href], [src], [style], [onerror], [onload], [onclick])').length,
    anywhere: document.querySelectorAll("img, svg, iframe, object, embed, [onerror], [onload], [onclick], [style], [srcdoc]").length,
    scripts: document.querySelectorAll("script").length,
    links: [...document.querySelectorAll("a")].map((a) => a.getAttribute("href")),
  }));
  expect(found.xss).toBeUndefined();
  expect(found.inData).toBe(0);
  expect(found.anywhere).toBe(0);
  // The one script is the page's own module; the one link is the page's own skip link.
  expect(found.scripts).toBe(1);
  expect(found.links).toEqual(["#main"]);
}

/** All the text a person could read on the page. */
export const pageText = (page: Page): Promise<string> => page.evaluate(() => document.body.innerText);
