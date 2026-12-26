import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser, Page } from "./browser.ts";
import { expectNothingRan, go, launch, nav, open, pageText, settled, signIn, world } from "./helpers.ts";
import { OTHER_TENANT } from "./seed.ts";

let browser: Browser;
beforeAll(async () => {
  browser = await launch();
});
afterAll(async () => {
  await browser.close();
});

const SCREENS: [string, string, RegExp][] = [
  ["Waiting for you", "Waiting for you", /\/actions/],
  ["Alerts", "Alerts", /\/alerts/],
  ["Computers", "Computers", /\/devices/],
  ["Help requests", "Help requests", /\/tickets/],
  ["Updates", "Updates", /\/manager-updates/],
  ["Safety settings", "Safety settings", /\/ai-kill-switch|\/isolation-allow-list/],
];

describe("the screens, with the clinic's data", () => {
  it("alerts: the list names each alert's severity in words and the computer; the detail says what was reported and what was done", async () => {
    const { context, page, watch } = await open(browser);
    const a = world().seeded.a;
    await signIn(page, a.manager);
    await nav(page, "Alerts");
    const rows = page.getByTestId("alert-row");
    expect(await rows.count()).toBe(2);
    const critical = rows.filter({ hasText: "EXAM-ROOM-2" });
    expect(await critical.innerText()).toMatch(/Critical[\s\S]*A decoy file was touched[\s\S]*EXAM-ROOM-2[\s\S]*Contained/);
    expect(await rows.filter({ hasText: "FRONT-DESK-01" }).innerText()).toMatch(/Medium[\s\S]*Open/);
    // Real table semantics.
    expect(await page.locator("table.list thead th[scope=col]").count()).toBeGreaterThanOrEqual(4);

    // Each "Open" button says which alert it opens.
    expect(await page.getByRole("button", { name: "Open alert: A decoy file was touched, EXAM-ROOM-2" }).count()).toBe(1);
    expect(await page.getByRole("button", { name: "Open alert: A decoy file was touched, FRONT-DESK-01" }).count()).toBe(1);
    expect(await page.getByRole("button", { name: "Open", exact: true }).count()).toBe(0);
    await critical.getByRole("button", { name: /Open/ }).click();
    await page.getByRole("heading", { level: 1, name: "Alert", exact: true }).waitFor();
    await settled(page);
    expect(page.url()).toBe(`${world().portalUrl}/#/alerts/${a.criticalAlert}`);
    const text = await pageText(page);
    expect(text).toContain("Act now.");
    expect(text).toContain("C:\\Users\\Public\\Documents\\Patient_Export_2026.xlsx");
    expect(text).toContain("wscript.exe");
    expect(text).toContain("These words came from the computer");
    const done = await page.getByTestId("what-was-done").innerText();
    // What happened comes first; what was decided comes after it, worded as a decision.
    expect(done).toMatch(/^What was done\s+Result so far\s+Done\. The computer reported that it carried this out\./);
    expect(done).toContain("Cyreva Desk decided to act automatically");
    expect(done).not.toContain("Carried out automatically");
    // Nobody approved this: it was automatic.
    expect(done).not.toMatch(/approved/i);
    expect(done).toContain("Cut this computer off from the network (device.isolate)");
    expect(done).toContain("Cyreva Desk's automatic detection");
    expect(done).toContain("isolated; 3 allowed destinations kept");
    expect(done).toContain("Cut off from the network (still reaches your allowed systems)");
    // The notice about this alert, with the model's words inside the labelled block.
    const block = page.getByTestId("ai-block");
    expect(await block.count()).toBe(1);
    expect(await block.innerText()).toContain("Written by the AI assistant. Check before acting on it.");
    expect(await block.innerText()).toContain("A script overwrote a decoy file on the exam room computer.");
    expect(await block.innerText()).toContain("Probably an attack");
    await page.getByRole("button", { name: "Back to the list" }).click();
    await page.getByRole("heading", { level: 1, name: "Alerts", exact: true }).waitFor();
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("an alert nobody has acted on says so; a medium alert is left to a person", async () => {
    const { context, page } = await open(browser);
    const a = world().seeded.a;
    await signIn(page, a.manager);
    await go(page, `#/alerts/${a.mediumAlert}`, "Alert");
    const text = await pageText(page);
    expect(text).toContain("Medium");
    expect(text).toContain("Passwords.xlsx");
    expect(text).toContain("No AI assessment was written.");
    expect(await page.getByTestId("ai-block").count()).toBe(0);
    await context.close();
  });

  it("computers: each computer's name, type, whether it is cut off (in words), when it was last seen, and what it reported", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Computers");
    const rows = page.getByTestId("device-row");
    expect(await rows.count()).toBe(5);
    const exam = rows.filter({ hasText: "EXAM-ROOM-2" });
    expect(await exam.innerText()).toContain("Cut off from the network (still reaches your allowed systems)");
    expect(await exam.innerText()).toMatch(/today|yesterday/);
    const desk = rows.filter({ hasText: "FRONT-DESK-01" });
    // Not an all-clear: only what Cyreva Desk has done, in plain ink.
    expect(await desk.innerText()).toContain("Not cut off by Cyreva Desk");
    expect(await pageText(page)).not.toContain("Connected as normal");
    expect(await page.locator(".net-ok").count()).toBe(0);
    expect(await desk.innerText()).toContain("Windows");
    expect(await rows.filter({ hasText: "DR-PATEL-LAPTOP" }).innerText()).toContain("Mac");
    // A computer that has been silent for days says so, before the time.
    const old = rows.filter({ hasText: "RECEPTION-OLD" });
    expect(await old.getByTestId("silent").innerText()).toBe("Not heard from for 19 days");
    expect(await old.innerText()).toContain("19 days ago");
    expect(await old.getByTestId("silent").locator(".shape").count()).toBe(1);
    // The others have reported lately and carry no such mark.
    expect(await page.getByTestId("silent").count()).toBe(1);
    // The state is words and a shape, not colour alone.
    expect(await exam.locator(".net .shape").count()).toBe(1);
    await desk.locator("summary").click();
    const facts = await desk.locator("dl").innerText();
    expect(facts).toContain("System version");
    expect(facts).toContain("Windows 11 Pro 23H2");
    expect(facts).toContain("Disk encryption");
    await context.close();
  });

  it("updates: the daily summary in the platform's words, and a security notice with the AI's part labelled", async () => {
    const { context, page, watch } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Updates");
    const cards = page.getByTestId("update-card");
    expect(await cards.count()).toBe(3);
    const brief = cards.filter({ hasText: "Daily summary" });
    expect(await brief.innerText()).toMatch(/2 security alerts were raised in the last 24 hours: 1 critical, 0 high, 1 medium, 0 low\./);
    expect(await brief.innerText()).toContain("Waiting on you");
    expect(await brief.getByTestId("ai-block").count()).toBe(0);
    const assessed = cards.filter({ hasText: "Probably an attack" });
    expect(await assessed.innerText()).toContain("Security notice: A decoy file was touched");
    expect(await assessed.innerText()).toContain("What Cyreva Desk recorded");
    expect(await assessed.getByTestId("ai-block").innerText()).toContain("Keep the exam room computer switched on and do not use it.");
    // The platform's facts are outside the AI's block.
    expect(await assessed.getByTestId("ai-block").innerText()).not.toContain("What Cyreva Desk recorded");
    const silent = cards.filter({ hasText: "No AI assessment was written." });
    expect(await silent.getByTestId("no-assessment").innerText()).toBe("No AI assessment was written. The AI assistant took too long.");
    expect(await silent.getByTestId("ai-block").count()).toBe(0);
    // From a notice to its alert.
    await assessed.getByRole("button", { name: "Open this alert" }).click();
    await page.getByRole("heading", { level: 1, name: "Alert", exact: true }).waitFor();
    expect(page.url()).toBe(`${world().portalUrl}/#/alerts/${world().seeded.a.criticalAlert}`);
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("refreshes on request and says when it was last updated", async () => {
    const { context, page, watch } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Computers");
    expect(await page.locator(".updated").first().innerText()).toMatch(/^Last updated \d\d:\d\d$/);
    const before = watch.requests.filter((r) => r.url().endsWith("/devices")).length;
    const again = page.waitForResponse((r) => r.url().endsWith("/devices"));
    await page.getByRole("button", { name: "Refresh" }).click();
    await again;
    await settled(page);
    expect(watch.requests.filter((r) => r.url().endsWith("/devices")).length).toBe(before + 1);
    expect(await page.getByTestId("device-row").count()).toBe(5);
    await context.close();
  });

  it("refreshes by itself every 30 seconds while the tab is visible", async () => {
    const { context, page, watch } = await open(browser);
    await page.clock.install();
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Computers");
    const before = watch.requests.filter((r) => r.url().endsWith("/devices")).length;
    const again = page.waitForResponse((r) => r.url().endsWith("/devices"));
    await page.clock.fastForward("00:31");
    await again;
    expect(watch.requests.filter((r) => r.url().endsWith("/devices")).length).toBe(before + 1);
    await context.close();
  });
});

describe("the screens of a clinic with nothing in it", () => {
  it("say so in a plain sentence each", async () => {
    const { context, page, watch } = await open(browser);
    await signIn(page, world().seeded.e.manager);
    expect(await page.getByTestId("clinic-name").innerText()).toBe("Northgate Physiotherapy · Lee Tran");
    await page.getByText("Nothing is waiting for your decision.").waitFor();
    await page.getByText("No request has been decided yet.").waitFor();
    await page.waitForFunction(() => document.querySelector('[data-testid="count-waiting"]')?.textContent === "(0)" && document.querySelector('[data-testid="count-alerts"]')?.textContent === "(0)");
    await nav(page, "Alerts");
    await page.getByText("No open alerts. Nothing needs your attention here.").waitFor();
    await nav(page, "Computers");
    await page.getByText("No computers are enrolled yet.").waitFor();
    await nav(page, "Help requests");
    await page.getByText("No help requests yet.").waitFor();
    await nav(page, "Updates");
    await page.getByText("No updates yet.").waitFor();
    await nav(page, "Safety settings");
    expect(await page.getByTestId("switch-state").innerText()).toBe("Automatic actions are allowed");
    expect(await page.getByTestId("allow-state").innerText()).toBe("Not set: computers will not be cut off automatically.");
    expect(await page.getByTestId("operator-state").innerText()).toContain("The AI assistant is switched off for your clinic.");
    await expectNothingRan(page, watch);
    await context.close();
  });
});

describe("the screens when the service fails", () => {
  async function failing(page: Page, match: RegExp, status: number, body: unknown, headers: Record<string, string> = {}): Promise<{ count: () => number; heal: () => Promise<void> }> {
    let n = 0;
    await page.route(
      (url) => match.test(url.pathname),
      (route) => {
        n++;
        return route.fulfill({ status, contentType: "application/json", headers, body: JSON.stringify(body) });
      },
    );
    return { count: () => n, heal: () => page.unrouteAll({ behavior: "wait" }) };
  }

  it.each(SCREENS)("%s: a busy service is named in words, a read is retried once, and 'Try again' recovers", async (name, heading, match) => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    const broken = await failing(page, match, 503, { error: "<img src=x onerror=window.__xss=1> internal detail" }, { "retry-after": "1" });
    await page.clock.install();
    await page.getByRole("navigation").getByRole("button", { name: new RegExp(`^${name}`) }).click();
    await page.getByRole("heading", { level: 1, name: heading }).waitFor();
    // The first answer is 503; the page waits the second the service named, then asks once more.
    await page.waitForFunction(() => document.querySelector('[aria-busy="true"]') !== null);
    await page.clock.runFor(1500);
    const alert = page.getByRole("alert").filter({ hasText: "The service is busy. Wait a moment and try again." }).first();
    await alert.waitFor();
    expect(await pageText(page)).not.toContain("internal detail");
    expect(broken.count() % 2).toBe(0);
    expect(broken.count()).toBeGreaterThanOrEqual(2);
    await broken.heal();
    for (const button of [page.getByRole("button", { name: "Try again" }).first()]) await button.click();
    // Screens with two regions have two "Try again" buttons.
    while ((await page.getByRole("button", { name: "Try again" }).count()) > 0) await page.getByRole("button", { name: "Try again" }).first().click();
    await settled(page);
    expect(await page.getByRole("alert").count()).toBe(0);
    await context.close();
  });

  it("cannot reach the service: says so", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await page.route((url) => url.pathname.endsWith("/devices"), (route) => route.abort("connectionrefused"));
    await page.getByRole("navigation").getByRole("button", { name: /^Computers/ }).click();
    await page.getByRole("alert").getByText("Cannot reach Cyreva Desk. Check your connection and try again.").waitFor();
    await context.close();
  });

  it("an answer that is not what the API sends is not shown as data", async () => {
    const { context, page, watch } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await page.route((url) => url.pathname.endsWith("/ai-kill-switch"), (route) => route.fulfill({ status: 200, contentType: "application/json", body: '{"on":"yes"}' }));
    await page.getByRole("navigation").getByRole("button", { name: /^Safety settings/ }).click();
    await page.getByRole("alert").getByText("The service sent an answer this page could not read.").waitFor();
    // A safety switch whose state is not known is not drawn at all.
    expect(await page.getByTestId("switch-state").count()).toBe(0);
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("the clinic is gone from this sign-in's view: says so", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await page.route((url) => url.pathname.endsWith("/devices"), (route) => route.fulfill({ status: 404, contentType: "application/json", body: '{"error":"clinic not found"}' }));
    await page.getByRole("navigation").getByRole("button", { name: /^Computers/ }).click();
    await page.getByRole("alert").getByText("This sign-in can no longer see the clinic.").waitFor();
    await context.close();
  });
});

describe("one clinic never sees another's", () => {
  it("no screen of clinic A shows anything of clinic B", async () => {
    const { context, page, watch } = await open(browser);
    const w = world();
    await signIn(page, w.seeded.a.manager);
    const seen: string[] = [await pageText(page)];
    for (const [name, heading] of SCREENS) {
      await nav(page, name, heading);
      if (name === "Computers") for (const s of [0, 1, 2, 3, 4]) await page.locator("summary").nth(s).click();
      seen.push(await pageText(page));
    }
    await go(page, "#/tickets/new", "Ask for help");
    seen.push(await page.evaluate(() => document.body.textContent ?? ""));
    const all = seen.join("\n");
    expect(all).toContain("FRONT-DESK-01");
    expect(all).not.toContain(OTHER_TENANT);
    expect(all).not.toContain("Lakeside");
    // Nor did any answer the page received.
    for (const r of watch.responses.filter((x) => new URL(x.url()).pathname.startsWith("/v1/"))) {
      const body = await r.text();
      expect(body, r.url()).not.toContain(OTHER_TENANT);
      expect(new URL(r.url()).pathname.includes(w.seeded.b.clinic)).toBe(false);
    }
    await context.close();
  });

  it("an address that names clinic B's alert or ticket shows nothing of it", async () => {
    const { context, page } = await open(browser);
    const w = world();
    await signIn(page, w.seeded.a.manager);
    for (const [hash, heading] of [
      [`#/alerts/${w.seeded.b.alert}`, "Alert"],
      [`#/tickets/${w.seeded.b.ticket}`, "Help requests"],
    ] as const) {
      await go(page, hash, heading);
      await page.getByRole("alert").getByText("This could not be found. It may have been removed.").waitFor();
      expect(await pageText(page)).not.toContain(OTHER_TENANT);
    }
    await context.close();
  });

  it("clinic A's token gets 404 for every route of clinic B through the portal, and writes change nothing", async () => {
    const w = world();
    const b = w.seeded.b;
    const headers = { authorization: `Bearer ${w.seeded.a.manager}`, "content-type": "application/json" };
    const reads = ["alerts", `alerts/${b.alert}`, "devices", "actions", "tickets", `tickets/${b.ticket}`, "manager-updates", "ai-kill-switch", "ai-operator", "isolation-allow-list"];
    for (const path of reads) {
      const res = await fetch(`${w.portalUrl}/v1/clinics/${b.clinic}/${path}`, { headers });
      expect(res.status, path).toBe(404);
      expect(await res.text(), path).not.toContain(OTHER_TENANT);
    }
    const writes: [string, string, unknown][] = [
      ["PUT", "ai-kill-switch", { on: true }],
      ["PUT", "isolation-allow-list", { allow: [] }],
      ["POST", "tickets", { subject: "from A" }],
      ["POST", `tickets/${b.ticket}/messages`, { body: "from A" }],
    ];
    for (const [method, path, body] of writes) {
      const res = await fetch(`${w.portalUrl}/v1/clinics/${b.clinic}/${path}`, { method, headers, body: JSON.stringify(body) });
      expect(res.status, path).toBe(404);
    }
    // Clinic B's own manager still sees its own, unchanged.
    const own = await fetch(`${w.portalUrl}/v1/clinics/${b.clinic}/ai-kill-switch`, { headers: { authorization: `Bearer ${b.manager}` } });
    expect(await own.json()).toEqual({ on: false, platformOn: false });
    const list = await (await fetch(`${w.portalUrl}/v1/clinics/${b.clinic}/isolation-allow-list`, { headers: { authorization: `Bearer ${b.manager}` } })).json();
    expect(list.allow).toEqual(["other-tenant.example"]);
  });

  it("clinic B's manager sees clinic B", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.b.manager);
    expect(await page.getByTestId("clinic-name").innerText()).toContain(OTHER_TENANT);
    await nav(page, "Computers");
    expect(await page.getByTestId("device-row").count()).toBe(1);
    expect(await pageText(page)).not.toContain("FRONT-DESK-01");
    await context.close();
  });
});
