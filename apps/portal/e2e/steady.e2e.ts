/**
 * What must not be lost or missed while the page is open: the place a
 * manager was reading when the page refreshed itself, what they typed when
 * their sign-in ended, the fact that automatic actions are stopped, and a
 * change someone else made to the list they are editing. And lists longer
 * than a page: every waiting request and every alert can be reached.
 * Clinics of its own, so that the shared ones stay as the other files
 * expect them.
 */
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser, Page } from "./browser.ts";
import { database, go, launch, nav, open, pageText, settled, signIn, world } from "./helpers.ts";
import { apiClient, extraClinic, extraDevice, pendingWipe } from "./seed.ts";

let browser: Browser;
let db: pg.Client;
const api = () => apiClient(world().apiUrl);
const tech = () => world().seeded.tokens.tech;
type Clinic = { clinic: string; manager: string; secondManager: string };

beforeAll(async () => {
  browser = await launch();
  db = await database();
});
afterAll(async () => {
  await browser.close();
  await db.end();
});

/** Signs in on the sign-in screen that is showing, and waits for a heading. */
async function signInAgain(page: Page, token: string, heading: string): Promise<void> {
  await page.getByLabel("Manager sign-in token").fill(token);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { level: 1, name: heading, exact: true }).waitFor();
  await settled(page);
}
const requestsTo = (watch: { requests: { url(): string; method(): string }[] }, end: string) => watch.requests.filter((r) => r.method() === "GET" && new URL(r.url()).pathname.endsWith(end)).length;

describe("the page refreshing itself", () => {
  it("does not refresh a list the manager's focus is in; refreshed with nothing new, nothing is redrawn; with something new, what was opened stays open", async () => {
    const { context, page, watch } = await open(browser);
    await page.clock.install();
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Computers");
    const desk = page.getByTestId("device-row").filter({ hasText: "FRONT-DESK-01" });
    await desk.locator("summary").click();
    expect(await desk.locator("details").evaluate((el) => el.open)).toBe(true);
    expect(await desk.locator("summary").evaluate((el) => el === document.activeElement)).toBe(true);

    // 1. Focus is inside the list: the half-minute passes and the list is left alone.
    let before = requestsTo(watch, "/devices");
    let counted = page.waitForResponse((r) => r.url().includes("/actions?status=pending_approval&limit=1"));
    await page.clock.fastForward("00:31");
    await counted;
    expect(requestsTo(watch, "/devices")).toBe(before);
    expect(await desk.locator("summary").evaluate((el) => el === document.activeElement)).toBe(true);
    expect(await desk.locator("details").evaluate((el) => el.open)).toBe(true);

    // 2. Focus elsewhere, and nothing has changed: it is read again, and not one element is replaced.
    await page.locator("main h1").focus();
    await page.evaluate(() => {
      (window as unknown as { __row: Element | null }).__row = document.querySelector('[data-testid="device-row"]');
    });
    before = requestsTo(watch, "/devices");
    let read = page.waitForResponse((r) => r.url().endsWith("/devices"));
    await page.clock.fastForward("00:31");
    await read;
    await settled(page);
    expect(requestsTo(watch, "/devices")).toBe(before + 1);
    expect(await page.evaluate(() => (window as unknown as { __row: Element }).__row.isConnected)).toBe(true);
    expect(await desk.locator("details").evaluate((el) => el.open)).toBe(true);

    // 3. Something changed (another computer's name): the list is redrawn, and what was opened is still open.
    await page.route(
      (url) => url.pathname.endsWith("/devices"),
      async (route) => {
        const real = await route.fetch();
        const body = await real.json();
        for (const d of body.devices) if (d.hostname.text === "BILLING-PC") d.hostname.text = "BILLING-PC-RENAMED";
        return route.fulfill({ response: real, json: body });
      },
    );
    read = page.waitForResponse((r) => r.url().endsWith("/devices"));
    await page.clock.fastForward("00:31");
    await read;
    await page.getByTestId("device-row").filter({ hasText: "BILLING-PC-RENAMED" }).waitFor();
    expect(await page.evaluate(() => (window as unknown as { __row: Element }).__row.isConnected)).toBe(false);
    expect(await desk.locator("details").evaluate((el) => el.open)).toBe(true);
    expect(await page.locator("details[open]").count()).toBe(1);
    expect(watch.pageErrors).toEqual([]);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });

  it("a manual refresh puts the focus back where it was; the list being edited is not read again underneath the editor", async () => {
    const { context, page, watch } = await open(browser);
    await page.clock.install();
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Computers");
    // Refresh, with data that differs each time, so that the list is redrawn around the button.
    let n = 0;
    await page.route(
      (url) => url.pathname.endsWith("/devices"),
      async (route) => {
        const real = await route.fetch();
        const body = await real.json();
        body.devices[0].hostname = `RENAMED-${++n}`;
        return route.fulfill({ response: real, json: body });
      },
    );
    const refresh = page.getByRole("button", { name: "Refresh" });
    await refresh.focus();
    await page.keyboard.press("Enter");
    await page.getByText("RENAMED-1").waitFor();
    await settled(page);
    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Refresh");
    await page.unrouteAll({ behavior: "ignoreErrors" });

    await nav(page, "Safety settings");
    await page.getByRole("button", { name: "Change the list…" }).click();
    const editor = page.getByLabel("One entry per line (at most 32)");
    await editor.fill("10.20.0.5\nhalf-typed");
    // Even with the focus outside the list's part of the page.
    await page.locator("main h1").focus();
    const before = requestsTo(watch, "/isolation-allow-list");
    const counted = page.waitForResponse((r) => r.url().includes("/actions?status=pending_approval&limit=1"));
    await page.clock.fastForward("00:31");
    await counted;
    await settled(page);
    expect(requestsTo(watch, "/isolation-allow-list")).toBe(before);
    expect(await editor.inputValue()).toBe("10.20.0.5\nhalf-typed");
    await context.close();
  });
});

describe("automatic actions are stopped", () => {
  let j: Clinic;
  beforeAll(async () => {
    j = await extraClinic(db, "Juniper Street Clinic", "Alex Moreau");
  });
  const banner = (page: Page) => page.getByTestId("stopped-banner");
  const CLINIC = "Automatic actions are stopped for this clinic. Cyreva Desk will not act on its own until a manager allows them again in Safety settings.";

  it("no banner while they are allowed; stopping them puts one on every screen, at once and after signing in again", async () => {
    const { context, page } = await open(browser);
    await signIn(page, j.manager);
    expect(await banner(page).isVisible()).toBe(false);
    await nav(page, "Safety settings");
    await page.getByRole("button", { name: "Stop all automatic actions now" }).click();
    await banner(page).getByText(CLINIC).waitFor();
    expect(await banner(page).getAttribute("role")).toBe("status");
    for (const [name, heading] of [["Waiting for you", "Waiting for you"], ["Alerts", "Alerts"], ["Computers", "Computers"], ["Help requests", "Help requests"], ["Updates", "Updates"]] as const) {
      await nav(page, name, heading);
      expect(await banner(page).isVisible(), name).toBe(true);
      expect(await banner(page).innerText(), name).toBe(CLINIC);
    }
    await go(page, "#/tickets/new", "Ask for help");
    expect(await banner(page).isVisible()).toBe(true);
    await context.close();

    // Another manager, signing in later, sees it before anything else.
    const second = await open(browser);
    await second.page.clock.install();
    await signIn(second.page, j.secondManager);
    await banner(second.page).getByText(CLINIC).waitFor();
    // Allowed again (here by the first manager, through the API): the banner goes at the next refresh.
    const on = await api()(j.manager, "PUT", `/v1/clinics/${j.clinic}/ai-kill-switch`, { on: false });
    expect(on.status).toBe(200);
    await second.page.clock.fastForward("00:31");
    await banner(second.page).waitFor({ state: "hidden" });
    await second.context.close();
  });

  it("when Cyreva has paused them for everyone, the banner says that", async () => {
    const { context, page } = await open(browser);
    await page.route((url) => url.pathname.endsWith("/ai-kill-switch"), (route) => route.fulfill({ status: 200, contentType: "application/json", body: '{"on":false,"platformOn":true}' }));
    await signIn(page, j.manager);
    await banner(page).getByText("Cyreva has paused automatic actions for everyone. Cyreva Desk will not act on its own until Cyreva allows them again.").waitFor();
    await nav(page, "Computers");
    expect(await banner(page).isVisible()).toBe(true);
    await context.close();
  });
});

describe("a sign-in that ends while a help request is being written", () => {
  let k: Clinic;
  beforeAll(async () => {
    k = await extraClinic(db, "Kestrel Eye Care", "Jo Lindqvist");
  });
  const SUBJECT = "The label printer jams on every second sheet";
  const DETAILS = "It started on Monday.\nWe have cleaned the rollers twice.";

  /** Writes a request, then has the service end the sign-in (a 401 on the next automatic read). */
  async function writeUntilEnded(page: Page): Promise<void> {
    await go(page, "#/tickets/new", "Ask for help");
    await page.getByLabel("Subject (one line)").fill(SUBJECT);
    await page.getByLabel("What is the problem?").fill(DETAILS);
    await page.getByLabel("How urgent is it?").selectOption("high");
    await page.route((url) => url.pathname.endsWith("/actions"), (route) => route.fulfill({ status: 401, contentType: "application/json", body: '{"error":"invalid token"}' }));
    await page.clock.fastForward("00:31");
    await page.getByText("Your sign-in has ended. Sign in again.").waitFor();
    await page.unrouteAll({ behavior: "ignoreErrors" });
  }

  it("the same manager signing in again is back on that screen with every word; nothing was written to storage or the address", async () => {
    const { context, page } = await open(browser);
    await page.clock.install();
    await signIn(page, k.manager);
    await writeUntilEnded(page);
    // Kept in the page's memory only.
    expect(await page.evaluate(() => [localStorage.length, sessionStorage.length, document.cookie, location.hash])).toEqual([0, 0, "", ""]);
    expect(await pageText(page)).not.toContain(SUBJECT);
    await signInAgain(page, k.manager, "Ask for help");
    expect(page.url()).toBe(`${world().portalUrl}/#/tickets/new`);
    expect(await page.getByLabel("Subject (one line)").inputValue()).toBe(SUBJECT);
    expect(await page.getByLabel("What is the problem?").inputValue()).toBe(DETAILS);
    expect(await page.getByLabel("How urgent is it?").inputValue()).toBe("high");
    expect(await page.getByTestId("draft-kept").innerText()).toBe("What you typed earlier is back in the form. It has not been sent.");
    // Nothing was sent on the manager's behalf.
    expect((await db.query("select 1 from tickets where clinic_id = $1", [k.clinic])).rowCount).toBe(0);

    // Signing out is the manager's own choice: nothing stays.
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByText("You are signed out.").waitFor();
    await signInAgain(page, k.manager, "Waiting for you");
    await go(page, "#/tickets/new", "Ask for help");
    expect(await page.getByLabel("Subject (one line)").inputValue()).toBe("");
    expect(await page.getByTestId("draft-kept").count()).toBe(0);
    await context.close();
  });

  it("someone else signing in on that tab starts at the start and sees none of it", async () => {
    const { context, page } = await open(browser);
    await page.clock.install();
    await signIn(page, k.manager);
    await writeUntilEnded(page);
    await signInAgain(page, k.secondManager, "Waiting for you");
    await go(page, "#/tickets/new", "Ask for help");
    expect(await page.getByLabel("Subject (one line)").inputValue()).toBe("");
    expect(await page.getByLabel("What is the problem?").inputValue()).toBe("");
    expect(await page.getByTestId("draft-kept").count()).toBe(0);
    await context.close();
  });

  it("a send that got no answer, although the request was made: the page finds it instead of inviting a second one", async () => {
    const { context, page } = await open(browser);
    await signIn(page, k.manager);
    await go(page, "#/tickets/new", "Ask for help");
    await page.getByLabel("Subject (one line)").fill("Sent, but the answer was lost");
    await page.route(
      (url) => url.pathname.endsWith("/tickets"),
      async (route) => {
        if (route.request().method() !== "POST") return route.continue();
        await route.fetch();
        return route.fulfill({ status: 504, contentType: "application/json", body: '{"error":"the service did not answer in time"}' });
      },
    );
    await page.getByRole("button", { name: "Send request" }).click();
    // Taken to the request that was made.
    await page.getByRole("heading", { level: 1, name: "Help requests", exact: true }).waitFor();
    await page.getByText("Sent, but the answer was lost").first().waitFor();
    expect(page.url()).toMatch(/#\/tickets\/[0-9a-f-]{36}$/);
    expect((await db.query("select 1 from tickets where clinic_id = $1 and subject = 'Sent, but the answer was lost'", [k.clinic])).rowCount).toBe(1);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });
});

describe("the list of what a cut-off computer may reach, changed by someone else meanwhile", () => {
  let m: Clinic;
  const stored = async () => (await db.query<{ allow: string; version: number }>("select allow, version from clinic_isolation_allowlists where clinic_id = $1", [m.clinic])).rows[0]!;
  const set = async (token: string, allow: string[]) => {
    const r = await api()(token, "PUT", `/v1/clinics/${m.clinic}/isolation-allow-list`, { allow });
    expect(r.status).toBe(200);
  };
  const CHANGED = "Someone else changed this list while you were working on it. Nothing was saved. The list above is now the current one, and what you typed is still in the box. Press Review changes to compare it with the current list.";
  beforeAll(async () => {
    m = await extraClinic(db, "Maplewood Paediatrics", "Chris Dubois");
  });

  it("Review reads the list again: a change made since the editor opened stops the review, shows the current list and keeps what was typed", async () => {
    const { context, page, watch } = await open(browser);
    await set(m.manager, ["10.40.0.5", "ehr.maplewood.example", "labs.maplewood.example"]);
    await signIn(page, m.manager);
    await nav(page, "Safety settings");
    await page.getByRole("button", { name: "Change the list…" }).click();
    const editor = page.getByLabel("One entry per line (at most 32)");
    await editor.fill("10.40.0.5\nehr.maplewood.example\nlabs.maplewood.example\npharmacy.maplewood.example");
    // Meanwhile a technician removes the lab, which had been compromised.
    await set(tech(), ["10.40.0.5", "ehr.maplewood.example"]);

    await page.getByRole("button", { name: "Review changes" }).click();
    await page.getByRole("alert").getByText(CHANGED).waitFor();
    await settled(page);
    expect(await page.getByTestId("allow-review").count()).toBe(0);
    expect(await page.getByTestId("allow-state").innerText()).toBe("10.40.0.5\nehr.maplewood.example");
    expect(await editor.inputValue()).toBe("10.40.0.5\nehr.maplewood.example\nlabs.maplewood.example\npharmacy.maplewood.example");
    expect(watch.requests.filter((r) => r.method() === "PUT")).toHaveLength(0);

    // Reviewed again, against the current list: the lab is now shown as something this save would ADD.
    await page.getByRole("button", { name: "Review changes" }).click();
    const review = page.getByTestId("allow-review");
    expect(await review.innerText()).toMatch(/Will be added\s+labs\.maplewood\.example\s+pharmacy\.maplewood\.example\s+Will be removed\s+Nothing/);

    // And changed once more, between the review and the save: the save reads again and stops, with nothing sent.
    await set(tech(), ["10.40.0.5"]);
    await review.getByRole("button", { name: "Save the list" }).click();
    await page.getByRole("alert").getByText(CHANGED).waitFor();
    await settled(page);
    expect(watch.requests.filter((r) => r.method() === "PUT")).toHaveLength(0);
    expect(await page.getByTestId("allow-state").innerText()).toBe("10.40.0.5");
    expect((await stored()).allow).toBe("10.40.0.5");
    await context.close();
  });

  it("a change that lands in the instant between the last read and the save is refused by the API (409), and the page says the same", async () => {
    const { context, page } = await open(browser);
    await set(m.manager, ["10.40.0.5", "ehr.maplewood.example"]);
    await signIn(page, m.manager);
    await nav(page, "Safety settings");
    await page.getByRole("button", { name: "Change the list…" }).click();
    const editor = page.getByLabel("One entry per line (at most 32)");
    await editor.fill("10.40.0.5\nehr.maplewood.example\nxray.maplewood.example");
    await page.getByRole("button", { name: "Review changes" }).click();
    await page.getByTestId("allow-review").waitFor();
    const based = (await stored()).version;
    // The other change arrives as the save is on its way: after the page's last read, before the API's check.
    await page.route(
      (url) => url.pathname.endsWith("/isolation-allow-list"),
      async (route) => {
        if (route.request().method() !== "PUT") return route.continue();
        await set(tech(), ["10.40.0.5"]);
        return route.continue();
      },
    );
    const answered = page.waitForResponse((r) => r.request().method() === "PUT" && r.url().endsWith("/isolation-allow-list"));
    await page.getByTestId("allow-review").getByRole("button", { name: "Save the list" }).click();
    const answer = await answered;
    expect(answer.status()).toBe(409);
    expect(JSON.parse(answer.request().postData()!)).toEqual({ allow: ["10.40.0.5", "ehr.maplewood.example", "xray.maplewood.example"], basedOnVersion: based });
    await page.getByRole("alert").getByText(CHANGED).waitFor();
    await settled(page);
    // The technician's list stands; the manager's text is still in the box.
    expect((await stored()).allow).toBe("10.40.0.5");
    expect(await page.getByTestId("allow-state").innerText()).toBe("10.40.0.5");
    expect(await editor.inputValue()).toBe("10.40.0.5\nehr.maplewood.example\nxray.maplewood.example");
    expect(await pageText(page)).not.toContain("The list was saved.");
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });
});

describe("lists longer than a page", () => {
  let l: Clinic;
  let device = "";
  const WAITING = 120;
  const DECIDED = 12;
  const ALERTS = 205;
  beforeAll(async () => {
    l = await extraClinic(db, "Larchmont Health Centre", "Pat Kowalczyk");
    device = await extraDevice(db, l.clinic, "LH-RECEPTION", "1 minute");
    // Twelve requests refused some time ago, then 120 that wait: the decided ones are far below the newest 100.
    for (let i = 1; i <= DECIDED; i++) {
      const params = { ticket: `D-${String(i).padStart(3, "0")}` };
      const id = await pendingWipe(api(), tech(), l.clinic, device, params);
      const r = await api()(l.manager, "POST", `/v1/clinics/${l.clinic}/actions/${id}/decline`, { action: "device.wipe", targetId: device, params });
      if (r.status !== 200) throw new Error(`decline: ${r.status}`);
    }
    for (let i = 1; i <= WAITING; i++) await pendingWipe(api(), tech(), l.clinic, device, { ticket: `W-${String(i).padStart(3, "0")}` });
    // 204 low alerts from this month, and one critical alert that is older than all of them.
    // Written by the database's owner: a computer may not report this many in an hour.
    await db.query(
      `insert into alerts (clinic_id, device_id, kind, severity, detail, dedup_key, created_at, last_reported_at)
       select $1, $2, 'decoy.touched', case when n = 0 then 'critical' else 'low' end,
              jsonb_build_object('path', 'C:\\Users\\Public\\file-' || n || '.xlsx', 'operation', 'read'),
              'long-' || n, now() - interval '20 days' + n * interval '1 hour', now() - interval '20 days' + n * interval '1 hour'
       from generate_series(0, $3::int - 1) n`,
      [l.clinic, device, ALERTS],
    );
  });

  it("more than 100 requests wait: the page says how many are not shown, reaches them all, and the oldest can be decided", async () => {
    const { context, page } = await open(browser);
    await signIn(page, l.manager);
    await page.waitForFunction(() => document.querySelector('[data-testid="count-waiting"]')?.textContent === "(120)");
    const cards = page.getByTestId("approval-card");
    expect(await cards.count()).toBe(100);
    const note = page.getByTestId("more-note").first();
    expect(await note.innerText()).toContain("Showing the 100 newest of 120 waiting requests. 20 older ones are not shown.");
    expect(await cards.filter({ hasText: "ticket = W-001" }).count()).toBe(0);
    await note.getByRole("button", { name: "Show older requests" }).click();
    await cards.filter({ hasText: "ticket = W-001" }).waitFor();
    await settled(page);
    expect(await cards.count()).toBe(120);
    expect(await pageText(page)).not.toContain("older ones are not shown");

    // The oldest of them, which the first page did not hold, can be refused.
    const oldest = cards.filter({ hasText: "ticket = W-001" });
    await oldest.getByRole("button", { name: "Refuse…" }).click();
    await page.getByRole("dialog", { name: "Refuse this request?" }).getByRole("button", { name: "Refuse the request" }).click();
    await page.getByRole("status").getByText("Refused. Nothing will be done.").waitFor();
    await settled(page);
    expect((await db.query("select 1 from action_requests where clinic_id = $1 and params->>'ticket' = 'W-001' and status = 'declined'", [l.clinic])).rowCount).toBe(1);
    expect(await cards.count()).toBe(119);
    await context.close();
  });

  it("requests decided long ago, below more than 100 newer ones, are listed as decided, and all of them can be reached", async () => {
    const { context, page } = await open(browser);
    const decidedNow = Number((await db.query<{ n: string }>("select count(*) as n from action_requests where clinic_id = $1 and status = 'declined'", [l.clinic])).rows[0]!.n);
    await signIn(page, l.manager);
    const decided = page.getByTestId("decided-card");
    await decided.first().waitFor();
    expect(await pageText(page)).not.toContain("No request has been decided yet.");
    expect(await decided.count()).toBe(10);
    expect(await decided.filter({ hasText: "ticket = D-012" }).count()).toBe(1);
    await page.getByText(`Showing the 10 most recently decided of ${decidedNow} decided requests.`).waitFor();
    await page.getByRole("button", { name: "Show older decided requests" }).click();
    await decided.filter({ hasText: "ticket = D-001" }).waitFor();
    await settled(page);
    expect(await decided.count()).toBe(decidedNow);
    // Each says what was decided, and can be told from the next by its settings.
    expect(await decided.filter({ hasText: "ticket = D-001" }).innerText()).toMatch(/Decision\s+Refused by a manager[\s\S]*Decided\s+today \d\d:\d\d/);
    await context.close();
  });

  it("more than 100 alerts: the most serious is first however old it is, the page says how many are not shown, and 'Show older alerts' reaches every one", async () => {
    const { context, page } = await open(browser);
    await signIn(page, l.manager);
    await page.waitForFunction(() => document.querySelector('[data-testid="count-alerts"]')?.textContent === "(205)");
    await nav(page, "Alerts");
    const rows = page.getByTestId("alert-row");
    expect(await rows.count()).toBe(100);
    // The critical alert is the oldest of the 205. It is the first row.
    expect(await rows.first().innerText()).toMatch(/^Critical/);
    expect(await rows.filter({ hasText: "Critical" }).count()).toBe(1);
    const note = page.getByTestId("more-note");
    expect(await note.innerText()).toContain("Showing 100 of 205 alerts. The 105 not shown are the least serious and oldest of each status.");
    await note.getByRole("button", { name: "Show older alerts" }).click();
    await page.waitForFunction(() => document.querySelectorAll('[data-testid="alert-row"]').length === 200);
    expect(await page.getByTestId("more-note").innerText()).toContain("Showing 200 of 205 alerts. The 5 not shown");
    await page.getByTestId("more-note").getByRole("button", { name: "Show older alerts" }).click();
    await page.waitForFunction(() => document.querySelectorAll('[data-testid="alert-row"]').length === 205);
    await settled(page);
    expect(await page.getByTestId("more-note").count()).toBe(0);
    expect(await rows.first().innerText()).toMatch(/^Critical/);
    // No alert twice.
    const labels = await page.evaluate(() => [...document.querySelectorAll('[data-testid="alert-row"] button')].length);
    expect(labels).toBe(205);
    await context.close();
  });
});
