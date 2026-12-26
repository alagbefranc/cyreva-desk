/**
 * The page says no more than is known: about a decision that got no answer,
 * about an action nothing can carry out, about what was done for an alert,
 * about a computer nobody has heard from, and about an answer it could not
 * read. Its own clinic ("Harbourview"), so that the shared ones stay as the
 * other files expect them.
 */
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser, Page } from "./browser.ts";
import { database, expectNothingRan, go, launch, nav, open, pageText, settled, signIn, world } from "./helpers.ts";
import { apiClient, decoyAlert, deviceReports, extraClinic, extraDevice, pendingRequest, pendingWipe, until } from "./seed.ts";

let browser: Browser;
let db: pg.Client;
let h: { clinic: string; manager: string; secondManager: string };
const devices = { desk: "", exam: "", never: "", silent: "", lines: "" };
const api = () => apiClient(world().apiUrl);
const tech = () => world().seeded.tokens.tech;
const LINES = "HV-FRONT-02\nFull ID\n0b0b0b0b-1111";

beforeAll(async () => {
  browser = await launch();
  db = await database();
  h = await extraClinic(db, "Harbourview Medical");
  devices.desk = await extraDevice(db, h.clinic, "HV-DESK-01", "1 minute");
  devices.exam = await extraDevice(db, h.clinic, "HV-EXAM-1", "2 minutes");
  devices.never = await extraDevice(db, h.clinic, "HV-NEW-LAPTOP", null, { platform: "macos" });
  devices.silent = await extraDevice(db, h.clinic, "HV-BACK-OFFICE", "3 days 2 hours");
  // A name from before names had to be one line.
  devices.lines = await extraDevice(db, h.clinic, LINES, "4 minutes", { raw: true });
  const put = await api()(h.manager, "PUT", `/v1/clinics/${h.clinic}/isolation-allow-list`, { allow: ["10.30.0.5", "ehr.harbourview.example"] });
  if (put.status !== 200) throw new Error(`allow-list: ${put.status}`);
  await db.query("insert into clinic_autonomy (clinic_id, action, granted_by) values ($1, 'device.isolate', 'technician:tech-1')", [h.clinic]);
});
afterAll(async () => {
  await browser.close();
  await db.end();
});

const card = (page: Page, mark: string) => page.getByTestId("approval-card").filter({ hasText: mark });
const decidedCard = (page: Page, mark: string) => page.getByTestId("decided-card").filter({ hasText: mark });
const status = async (id: string) => (await db.query<{ status: string }>("select status from action_requests where id = $1", [id])).rows[0]!.status;
const count = async (table: "commands" | "action_approvals" | "action_declines", id: string) =>
  Number((await db.query<{ n: string }>(`select count(*) as n from ${table} where action_request_id = $1`, [id])).rows[0]!.n);
const UNCONFIRMED = "We could not confirm whether your decision went through. Check the lists below before trying again.";

describe("a decision that got no definite answer", () => {
  it("approve, and the portal gives up waiting (504) although the API approved: busy while in flight, never 'Nothing was changed', and both lists are read again", async () => {
    const { context, page, watch } = await open(browser);
    const id = await pendingWipe(api(), tech(), h.clinic, devices.desk, { ticket: "HONEST-504" });
    await signIn(page, h.manager);
    const c = card(page, "ticket = HONEST-504");
    await c.waitFor();
    // The API does approve; the answer the page gets is the portal's "did not answer in time".
    let release = () => {};
    const gate = new Promise<void>((resolve) => (release = resolve));
    await page.route(
      (url) => url.pathname.endsWith(`/actions/${id}/approve`),
      async (route) => {
        await route.fetch();
        await gate;
        await route.fulfill({ status: 504, contentType: "application/json", body: '{"error":"the service did not answer in time"}' });
      },
    );
    await c.getByRole("button", { name: "Approve…" }).click();
    const dialog = page.getByRole("dialog", { name: "Approve this request?" });
    await dialog.getByLabel("I understand this cannot be undone.").check();
    await dialog.getByRole("button", { name: "Approve", exact: true }).click();

    // In flight: the card says so, and its buttons do nothing.
    await c.getByTestId("card-busy").getByText("Sending your decision…").waitFor();
    expect(await c.getAttribute("aria-busy")).toBe("true");
    for (const name of ["Approve…", "Refuse…"]) expect(await c.getByRole("button", { name }).getAttribute("aria-disabled")).toBe("true");
    await until("the API has approved", async () => (await status(id)) === "dispatched");
    // Pressed all the same (a second Enter, an impatient click): nothing opens and nothing more is sent.
    for (const name of ["Approve…", "Refuse…"]) await c.getByRole("button", { name }).evaluate((el) => el.click());
    expect(await page.getByRole("dialog").count()).toBe(0);
    expect(await c.getByTestId("card-busy").innerText()).toBe("Sending your decision…");

    release();
    await page.getByRole("alert").getByText(UNCONFIRMED).waitFor();
    await settled(page);
    expect(await pageText(page)).not.toMatch(/Nothing was changed/i);
    // Both lists were read again: the request is no longer waiting, and is under "decided" as approved.
    expect(await card(page, "ticket = HONEST-504").count()).toBe(0);
    expect(await decidedCard(page, "ticket = HONEST-504").innerText()).toMatch(/Decision\s+Approved by a manager/);
    // Sent once; approved once; one command.
    expect(watch.requests.filter((r) => r.method() === "POST")).toHaveLength(1);
    expect(await count("action_approvals", id)).toBe(1);
    expect(await count("commands", id)).toBe(1);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });

  it("refuse, and the connection breaks after the request arrived: 'could not confirm', and the list shows it was refused", async () => {
    const { context, page } = await open(browser);
    const id = await pendingWipe(api(), tech(), h.clinic, devices.desk, { ticket: "HONEST-DROP" });
    await signIn(page, h.manager);
    await page.route(
      (url) => url.pathname.endsWith(`/actions/${id}/decline`),
      async (route) => {
        await route.fetch();
        await route.abort("connectionreset");
      },
    );
    await card(page, "ticket = HONEST-DROP").getByRole("button", { name: "Refuse…" }).click();
    await page.getByRole("dialog", { name: "Refuse this request?" }).getByRole("button", { name: "Refuse the request" }).click();
    await page.getByRole("alert").getByText(UNCONFIRMED).waitFor();
    await settled(page);
    expect(await pageText(page)).not.toMatch(/Nothing was changed/i);
    expect(await card(page, "ticket = HONEST-DROP").count()).toBe(0);
    expect(await decidedCard(page, "ticket = HONEST-DROP").innerText()).toMatch(/Decision\s+Refused by a manager/);
    expect(await count("action_declines", id)).toBe(1);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });

  it("a failure inside the service (500) that changed nothing: 'could not confirm', and the card is still there to decide", async () => {
    const { context, page } = await open(browser);
    const id = await pendingWipe(api(), tech(), h.clinic, devices.desk, { ticket: "HONEST-500" });
    await signIn(page, h.manager);
    await page.route((url) => url.pathname.endsWith(`/actions/${id}/decline`), (route) => route.fulfill({ status: 500, contentType: "application/json", body: '{"error":"internal error"}' }));
    await card(page, "ticket = HONEST-500").getByRole("button", { name: "Refuse…" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Refuse the request" }).click();
    await page.getByRole("alert").getByText(UNCONFIRMED).waitFor();
    await settled(page);
    expect(await pageText(page)).not.toMatch(/Nothing was changed/i);
    const c = card(page, "ticket = HONEST-500");
    expect(await c.count()).toBe(1);
    // And it can be decided: the buttons work again.
    expect(await c.getByRole("button", { name: "Refuse…" }).getAttribute("aria-disabled")).toBe("false");
    expect(await c.getByTestId("card-busy").isVisible()).toBe(false);
    expect(await status(id)).toBe("pending_approval");
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });
});

describe("an action that nothing can carry out", () => {
  const NOT_YET = "Cyreva Desk cannot carry this out yet. Approving only records your decision: nothing is sent and nothing is changed. If it has to be done, it has to be done another way.";

  it("a report to the regulator: the card and the dialog promise nothing, approving records the decision, and nothing is said about a computer", async () => {
    const { context, page, watch } = await open(browser);
    const id = await pendingRequest(api(), tech(), h.clinic, "breach.notify_regulator", h.clinic, { incident: "HONEST-REG" });
    await signIn(page, h.manager);
    const c = card(page, "incident = HONEST-REG");
    await c.waitFor();
    expect(await c.getByTestId("echo").innerText()).toContain("Report a privacy breach to the regulator (breach.notify_regulator)");
    expect(await c.getByTestId("consequence").innerText()).toBe(NOT_YET);
    // Not the red of a warning about what will happen: nothing will.
    expect(await c.locator(".consequence.none").count()).toBe(1);
    expect(await c.innerText()).not.toMatch(/will be sent to the regulator|cannot be taken back|cannot be undone/);

    await c.getByRole("button", { name: "Approve…" }).click();
    const dialog = page.getByRole("dialog", { name: "Approve this request?" });
    await dialog.waitFor();
    expect(await dialog.getByTestId("consequence").innerText()).toBe(NOT_YET);
    expect(await dialog.innerText()).not.toMatch(/will be sent to the regulator|cannot be taken back|cannot be undone/);
    await dialog.getByLabel("I understand that my decision is recorded and cannot be changed.").check();
    await dialog.getByRole("button", { name: "Approve", exact: true }).click();
    await page.getByRole("status").getByText("Approved. Your decision is recorded. Cyreva Desk cannot carry this out yet, so nothing was sent and nothing was changed.").waitFor();
    await settled(page);
    expect(await pageText(page)).not.toContain("The request has been sent on");

    expect(await status(id)).toBe("approved_not_run");
    expect(await count("action_approvals", id)).toBe(1);
    expect(await count("commands", id)).toBe(0);
    const decided = decidedCard(page, "incident = HONEST-REG");
    const text = await decided.innerText();
    expect(text).toMatch(/Decision\s+Approved by a manager/);
    expect(text).toContain("Not carried out: Cyreva Desk cannot do this yet");
    expect(text).toContain("Nothing was sent: Cyreva Desk cannot carry this out yet");
    // The target is the clinic: no word of a computer checking in, picking up or answering.
    expect(text).not.toMatch(/computer|picked up|check in/i);
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("an erase, which the program on the computer refuses in this version: the card says so beside the warning", async () => {
    const { context, page } = await open(browser);
    await pendingWipe(api(), tech(), h.clinic, devices.exam, { ticket: "HONEST-WIPE" });
    await signIn(page, h.manager);
    const c = card(page, "ticket = HONEST-WIPE");
    expect(await c.getByTestId("consequence").innerText()).toContain("This cannot be undone.");
    expect(await c.getByTestId("not-supported").innerText()).toBe(
      "In this version the Cyreva program on the computer does not carry this out: it will answer that it refused. Approve only if you would want it done all the same.",
    );
    await context.close();
  });
});

describe("what was done about an alert", () => {
  const detail = { path: "C:\\Users\\Public\\Documents\\Payroll.xlsx", operation: "write", process: "wscript.exe", user: "HARBOUR\\frontdesk" };
  const answered = async (alert: string) => {
    await until("the responder answers the alert", async () => (await db.query("select 1 from alerts where id = $1 and action_request_id is not null", [alert])).rowCount === 1);
    return (await db.query<{ id: string }>("select action_request_id as id from alerts where id = $1", [alert])).rows[0]!.id;
  };
  const done = (page: Page) => page.getByTestId("what-was-done");
  const refresh = async (page: Page) => {
    await page.getByRole("button", { name: "Refresh" }).click();
    await settled(page);
  };

  it("queued is not done, failed is not done, and nothing automatic is called 'approved'", async () => {
    const { context, page } = await open(browser);
    const alert = await decoyAlert(db, devices.desk, "critical", detail);
    const request = await answered(alert);
    await signIn(page, h.manager);
    await go(page, `#/alerts/${alert}`, "Alert");

    // The command waits for the computer: the first line says nothing has been done.
    let text = await done(page).innerText();
    expect(await page.getByTestId("result-so-far").innerText()).toBe("Nothing has been done yet. The request is waiting for the computer to check in.");
    expect(text).toMatch(/^What was done\s+Result so far\s+Nothing has been done yet\./);
    expect(text).toMatch(/The computer now\s+Not cut off by Cyreva Desk/);
    expect(text).toMatch(/What Cyreva Desk decided\s+Cyreva Desk decided to act automatically/);
    expect(text).toMatch(/What became of the request\s+Sent on/);
    expect(text).not.toMatch(/Carried out|Approved/);

    // The computer reports that it failed.
    await deviceReports(db, request, "failed", "the firewall rules could not be applied");
    await refresh(page);
    text = await done(page).innerText();
    expect(await page.getByTestId("result-so-far").innerText()).toBe("It did not work. The computer reported a failure.");
    expect(text).toMatch(/The computer now\s+Not cut off by Cyreva Desk/);
    expect(text).toContain("the firewall rules could not be applied");
    expect(text).not.toMatch(/Carried out|Approved/);
    await context.close();
  });

  it("a practice run reads as practice", async () => {
    const { context, page } = await open(browser);
    const alert = await decoyAlert(db, devices.exam, "critical", detail);
    const request = await answered(alert);
    await deviceReports(db, request, "simulated", "would isolate; 2 allowed destinations");
    await signIn(page, h.manager);
    await go(page, `#/alerts/${alert}`, "Alert");
    expect(await page.getByTestId("result-so-far").innerText()).toBe("Practice run only. Nothing was changed.");
    const text = await done(page).innerText();
    expect(text).toMatch(/The computer now\s+Not cut off by Cyreva Desk/);
    expect(text).not.toMatch(/^Done|Carried out|Approved/m);
    await context.close();
  });
});

describe("computers nobody has heard from", () => {
  it("are said to be silent, or never to have reported; none is drawn as an all-clear", async () => {
    const { context, page } = await open(browser);
    await signIn(page, h.manager);
    await nav(page, "Computers");
    const rows = page.getByTestId("device-row");
    expect(await rows.filter({ hasText: "HV-NEW-LAPTOP" }).getByTestId("silent").innerText()).toBe("Has never reported");
    expect(await rows.filter({ hasText: "HV-BACK-OFFICE" }).getByTestId("silent").innerText()).toBe("Not heard from for 3 days");
    expect(await rows.filter({ hasText: "HV-DESK-01" }).getByTestId("silent").count()).toBe(0);
    expect(await page.getByTestId("silent").count()).toBe(2);
    const text = await pageText(page);
    expect(text).not.toContain("Connected as normal");
    // Nothing green, and "not cut off" is the same plain ink for every computer.
    expect(await page.locator(".net-ok").count()).toBe(0);
    const colours = await page.evaluate(() => [...document.querySelectorAll(".net-plain")].map((el) => getComputedStyle(el).color));
    expect(colours).toHaveLength(5);
    expect(new Set(colours).size).toBe(1);
    expect(colours[0]).toBe(await page.evaluate(() => getComputedStyle(document.querySelector("main h1")!).color));
    await context.close();
  });

  it("in the narrow layout every stacked cell says what it is", async () => {
    const { context, page } = await open(browser, { viewport: { width: 320, height: 720 } });
    await signIn(page, h.manager);
    const labels = () =>
      page.evaluate(() =>
        [...document.querySelectorAll("table.list tbody tr")].slice(0, 1).flatMap((row) => [...row.children].map((cell) => getComputedStyle(cell, "::before").content)),
      );
    await nav(page, "Computers");
    expect(await labels()).toEqual(['"Name: "', '"Type: "', '"Network: "', '"Last seen: "', '"Details: "']);
    await nav(page, "Alerts");
    expect((await labels()).slice(0, 5)).toEqual(['"Severity: "', '"What happened: "', '"Where: "', '"Status: "', '"When: "']);
    await nav(page, "Help requests");
    // At full width the headings do that, and the cells carry nothing extra.
    await page.setViewportSize({ width: 1280, height: 900 });
    await nav(page, "Computers");
    expect(new Set(await labels())).toEqual(new Set(["none"]));
    await context.close();
  });
});

describe("an answer the page cannot read", () => {
  const lists: [string, string, string][] = [
    ["Alerts", "/alerts", "No open alerts. Nothing needs your attention here."],
    ["Computers", "/devices", "No computers are enrolled yet."],
    ["Help requests", "/tickets", "No help requests yet."],
    ["Updates", "/manager-updates", "No updates yet."],
  ];
  for (const [name, path, allClear] of lists) {
    it(`${name}: an answer without its list is 'could not read', never '${allClear}'`, async () => {
      const { context, page } = await open(browser);
      await signIn(page, h.manager);
      for (const body of ["{}", `{"${path.slice(1).replace("manager-", "")}":null}`, '{"error":"x"}']) {
        await page.route((url) => url.pathname.endsWith(path), (route) => route.fulfill({ status: 200, contentType: "application/json", body }));
        await nav(page, name);
        await page.getByRole("main").getByRole("alert").getByText("The service sent an answer this page could not read.").waitFor();
        expect(await pageText(page), body).not.toContain(allClear);
        await page.unrouteAll({ behavior: "ignoreErrors" });
        await nav(page, "Safety settings");
      }
      await context.close();
    });
  }

  it("Waiting for you: an answer without its list is 'could not read', never 'Nothing is waiting for your decision.'", async () => {
    const { context, page } = await open(browser);
    await page.route((url) => url.pathname.endsWith("/actions"), (route) => route.fulfill({ status: 200, contentType: "application/json", body: "{}" }));
    await signIn(page, h.manager);
    expect(await page.getByRole("main").getByRole("alert").filter({ hasText: "The service sent an answer this page could not read." }).count()).toBe(2);
    const text = await pageText(page);
    expect(text).not.toContain("Nothing is waiting for your decision.");
    expect(text).not.toContain("No request has been decided yet.");
    await context.close();
  });

  it("entries it cannot read are counted and said, beside the ones it can", async () => {
    const { context, page } = await open(browser);
    await signIn(page, h.manager);
    await page.route(
      (url) => url.pathname.endsWith("/devices"),
      async (route) => {
        const real = await route.fetch();
        const body = await real.json();
        body.devices.push({ id: "not-an-id", hostname: "GHOST" }, 7);
        return route.fulfill({ response: real, json: body });
      },
    );
    await nav(page, "Computers");
    await page.getByText("2 entries could not be shown: this page could not read them. Tell Cyreva.").waitFor();
    expect(await page.getByTestId("device-row").count()).toBe(5);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });
});

describe("the service behind the portal is down", () => {
  it("a read says it is not answering, and nothing about changes", async () => {
    const { context, page } = await open(browser);
    await signIn(page, h.manager);
    await page.route((url) => url.pathname.endsWith("/devices"), (route) => route.fulfill({ status: 502, contentType: "application/json", body: '{"error":"the service could not be reached"}' }));
    await page.getByRole("navigation").getByRole("button", { name: /^Computers/ }).click();
    await page.getByRole("alert").getByText("Cyreva Desk is not answering right now. Wait a moment and try again.").waitFor();
    expect(await pageText(page)).not.toMatch(/Nothing was changed/i);
    await context.close();
  });
});

describe("a request that is no longer what the card shows", () => {
  it("the computer was renamed since the card was drawn: 'This request changed', and no dialog", async () => {
    const { context, page, watch } = await open(browser);
    const id = await pendingWipe(api(), tech(), h.clinic, devices.exam, { ticket: "HONEST-RENAMED" });
    await signIn(page, h.manager);
    const c = card(page, "ticket = HONEST-RENAMED");
    expect(await c.getByTestId("echo").innerText()).toContain("HV-EXAM-1");
    // The same request, the same id, the same parameters: only what the computer is called differs.
    await page.route(
      (url) => url.pathname.endsWith("/actions") && url.search.startsWith("?status=pending_approval&limit=100"),
      async (route) => {
        const real = await route.fetch();
        const body = await real.json();
        for (const row of body.actions) if (row.id === id) row.target = { ...row.target, name: "PAYROLL-SERVER" };
        return route.fulfill({ response: real, json: body });
      },
    );
    await c.getByRole("button", { name: "Approve…" }).click();
    await page.getByRole("alert").getByText("This request changed. Nothing was approved.").waitFor();
    expect(await page.getByRole("dialog").count()).toBe(0);
    await settled(page);
    // The list was read again: the card now shows the name the service gives.
    expect(await card(page, "ticket = HONEST-RENAMED").getByTestId("echo").innerText()).toContain("PAYROLL-SERVER");
    expect(watch.requests.filter((r) => r.method() === "POST")).toEqual([]);
    expect(await status(id)).toBe("pending_approval");
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });

  it("the dialog is drawn from the request as just read, not from the card", async () => {
    const { context, page } = await open(browser);
    const id = await pendingWipe(api(), tech(), h.clinic, devices.exam, { ticket: "HONEST-FRESH" });
    await signIn(page, h.manager);
    const c = card(page, "ticket = HONEST-FRESH");
    await c.waitFor();
    // Who asked is not part of what is approved; here it stands for anything on the row that the card does not compare.
    await page.route(
      (url) => url.pathname.endsWith("/actions") && url.search.startsWith("?status=pending_approval&limit=100"),
      async (route) => {
        const real = await route.fetch();
        const body = await real.json();
        for (const row of body.actions) if (row.id === id) Object.assign(row, { executable: false, executor: null, supported: false });
        return route.fulfill({ response: real, json: body });
      },
    );
    expect(await c.getByTestId("consequence").innerText()).toContain("This cannot be undone.");
    await c.getByRole("button", { name: "Approve…" }).click();
    const dialog = page.getByRole("dialog", { name: "Approve this request?" });
    await dialog.waitFor();
    expect(await dialog.getByTestId("consequence").innerText()).toContain("Cyreva Desk cannot carry this out yet.");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });
});

describe("a name with line breaks in it", () => {
  it("is shown on one line, on a card, in a dialog and in a table; only a message keeps its lines", async () => {
    const { context, page, watch } = await open(browser);
    await pendingWipe(api(), tech(), h.clinic, devices.lines, { ticket: "HONEST-LINES" });
    const made = await api()(h.manager, "POST", `/v1/clinics/${h.clinic}/tickets`, { subject: "Two lines", details: "First line.\nSecond line." });
    expect(made.status).toBe(201);
    await signIn(page, h.manager);
    const c = card(page, "ticket = HONEST-LINES");
    const oneLine = "HV-FRONT-02 Full ID 0b0b0b0b-1111";
    const echo = await c.getByTestId("echo").innerText();
    expect(echo).toContain(oneLine);
    // The name cannot draw a "Full ID" row of its own under the real one.
    expect(echo.split("\n").filter((line) => line.trim() === "Full ID")).toHaveLength(1);
    const spaces = (root: string) =>
      page.evaluate((sel) => [...document.querySelectorAll(`${sel} .untrusted`)].map((el) => `${getComputedStyle(el).whiteSpace}|${/[\r\n]/.test(el.textContent ?? "")}`), root);
    expect(new Set(await spaces('[data-testid="approval-card"]'))).toEqual(new Set(["normal|false"]));
    await c.getByRole("button", { name: "Refuse…" }).click();
    expect(await page.getByRole("dialog").getByTestId("echo").innerText()).toContain(oneLine);
    await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
    await nav(page, "Computers");
    expect(await page.getByTestId("device-row").filter({ hasText: "HV-FRONT-02" }).locator("th").innerText()).toBe(oneLine);
    expect(new Set(await spaces("table.list"))).toEqual(new Set(["normal|false"]));
    // A message is the one place a writer's own lines are kept.
    await go(page, `#/tickets/${made.json.ticket.id}`, "Help requests");
    await page.getByTestId("message").first().waitFor();
    expect(await spaces(".message-body")).toEqual(["pre-wrap|true"]);
    expect(await page.getByTestId("message").first().locator(".message-body").innerText()).toBe("First line.\nSecond line.");
    await expectNothingRan(page, watch);
    await context.close();
  });
});
