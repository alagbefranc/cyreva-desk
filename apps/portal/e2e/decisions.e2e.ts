import type pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser, Page } from "./browser.ts";
import { database, expectNothingRan, launch, open, settled, signIn, world } from "./helpers.ts";
import { apiClient, pendingWipe } from "./seed.ts";

let browser: Browser;
let db: pg.Client;
beforeAll(async () => {
  browser = await launch();
  db = await database();
});
afterAll(async () => {
  await browser.close();
  await db.end();
});

const api = () => apiClient(world().apiUrl);
/** A new erase request for the billing computer, as a technician files one. `mark` makes its card findable. */
async function newWipe(mark: string, extra: Record<string, string> = {}): Promise<{ id: string; params: Record<string, string>; target: string }> {
  const w = world();
  const params = { reason: "lost_or_stolen", ticket: mark, ...extra };
  const target = w.seeded.a.devices.billing!;
  return { id: await pendingWipe(api(), w.seeded.tokens.tech, w.seeded.a.clinic, target, params), params, target };
}
const card = (page: Page, mark: string) => page.getByTestId("approval-card").filter({ hasText: `ticket = ${mark}` });
const stored = async (id: string) =>
  (await db.query<{ action: string; target_id: string; params: Record<string, string>; status: string }>("select action, target_id, params, status from action_requests where id = $1", [id])).rows[0]!;
const commands = async (id: string) => (await db.query("select status from commands where action_request_id = $1", [id])).rows;
const audited = async (id: string, event: string) =>
  (await db.query("select 1 from audit_log where event = $2 and detail->>'request_id' = $1", [id, event])).rowCount ?? 0;

describe("approving a request to erase a computer", () => {
  it("shows the action, the target and every parameter on the card and again in the dialog; needs the box ticked; sends exactly the stored request; a command is queued", async () => {
    const { context, page, watch } = await open(browser);
    const w = world();
    const wipe = await newWipe("E2E-APPROVE", { "wipe.mode": "full" });
    await signIn(page, w.seeded.a.manager);
    const c = card(page, "E2E-APPROVE");
    await c.waitFor();
    const onCard = await c.getByTestId("echo").innerText();
    expect(onCard).toContain("Erase this computer completely (device.wipe)");
    expect(onCard).toContain("BILLING-PC");
    expect(onCard).toContain(wipe.target);
    expect(onCard).toContain("reason = lost_or_stolen");
    expect(onCard).toContain("ticket = E2E-APPROVE");
    expect(onCard).toContain("wipe.mode = full");
    expect(onCard).toContain("This cannot be undone.");
    expect(await c.innerText()).toContain("A Cyreva technician");

    // Nothing is sent until the dialog is confirmed.
    const posts = () => watch.requests.filter((r) => r.method() === "POST");
    await c.getByRole("button", { name: "Approve…" }).click();
    const dialog = page.getByRole("dialog", { name: "Approve this request?" });
    await dialog.waitFor();
    // The dialog shows the same thing again, parameters first of all.
    expect(await dialog.getByTestId("echo").innerText()).toBe(onCard);
    // Focus starts on the least destructive button.
    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Cancel");
    // Without the tick, nothing happens.
    await dialog.getByRole("button", { name: "Approve", exact: true }).click();
    await dialog.getByRole("alert").getByText("Tick the box first.").waitFor();
    expect(posts()).toHaveLength(0);
    expect((await stored(wipe.id)).status).toBe("pending_approval");

    await dialog.getByLabel("I understand this cannot be undone.").check();
    const sent = page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith(`/actions/${wipe.id}/approve`));
    await dialog.getByRole("button", { name: "Approve", exact: true }).click();
    const request = await sent;
    await page.getByRole("status").getByText("Approved. The request has been sent on. See below for what happened.").waitFor();
    await settled(page);

    // What was posted is what the database holds for this request: nothing more, nothing less.
    const row = await stored(wipe.id);
    const body = JSON.parse(request.postData()!);
    expect(body).toEqual({ action: row.action, targetId: row.target_id, params: row.params });
    expect(Object.keys(body)).toEqual(["action", "targetId", "params"]);
    expect(body.params).toEqual(wipe.params);
    expect(posts()).toHaveLength(1);
    // The request went on and a command for the computer is queued.
    expect(row.status).toBe("dispatched");
    expect(await commands(wipe.id)).toEqual([{ status: "queued" }]);
    expect(await audited(wipe.id, "action.approved")).toBe(1);

    // The card is gone from "waiting", and the request is under "decided" with its true state.
    expect(await card(page, "E2E-APPROVE").count()).toBe(0);
    const decided = page.getByTestId("decided-card").filter({ hasText: "ticket = E2E-APPROVE" });
    // The manager's decision, and where the request is now: two things, said separately.
    expect(await decided.innerText()).toMatch(/BILLING-PC[\s\S]*Decision\s+Approved by a manager[\s\S]*Sent on[\s\S]*Waiting for the computer to check in/);
    expect(await decided.innerText()).toContain("No result reported yet");
    // A decided card still shows what was approved, and when.
    expect(await decided.innerText()).toMatch(/Settings[\s\S]*wipe\.mode = full/);
    expect(await decided.innerText()).toMatch(/Decided\s+today \d\d:\d\d/);
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("cancelling the dialog, or pressing Escape, sends nothing and returns focus to the button that opened it", async () => {
    const { context, page, watch } = await open(browser);
    const wipe = await newWipe("E2E-CANCEL");
    await signIn(page, world().seeded.a.manager);
    const c = card(page, "E2E-CANCEL");
    await c.getByRole("button", { name: "Approve…" }).click();
    await page.getByRole("dialog").waitFor();
    await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
    await page.getByRole("dialog").waitFor({ state: "detached" });
    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Approve…");
    await c.getByRole("button", { name: "Refuse…" }).click();
    await page.getByRole("dialog", { name: "Refuse this request?" }).waitFor();
    await page.keyboard.press("Escape");
    await page.getByRole("dialog").waitFor({ state: "detached" });
    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Refuse…");
    expect(watch.requests.filter((r) => r.method() !== "GET")).toEqual([]);
    expect((await stored(wipe.id)).status).toBe("pending_approval");
    expect(await commands(wipe.id)).toEqual([]);
    await context.close();
  });

  it("with the keyboard alone", async () => {
    const { context, page } = await open(browser);
    const wipe = await newWipe("E2E-KEYS");
    await page.goto(world().portalUrl);
    await page.getByLabel("Manager sign-in token").waitFor();
    await page.keyboard.type(world().seeded.a.manager);
    await page.keyboard.press("Enter");
    await card(page, "E2E-KEYS").waitFor();
    await settled(page);
    // Tab to this card's Approve button.
    const target = card(page, "E2E-KEYS").getByRole("button", { name: "Approve…" });
    for (let i = 0; i < 80; i++) {
      if (await target.evaluate((el) => el === document.activeElement)) break;
      await page.keyboard.press("Tab");
    }
    expect(await target.evaluate((el) => el === document.activeElement)).toBe(true);
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: "Approve this request?" });
    await dialog.waitFor();
    // Cancel has focus. Shift+Tab goes back to the tick box; Space ticks it; Tab, Tab reaches Approve.
    await page.keyboard.press("Shift+Tab");
    expect(await page.evaluate(() => document.activeElement?.id)).toBe("dialog-tick");
    await page.keyboard.press("Space");
    expect(await dialog.getByLabel("I understand this cannot be undone.").isChecked()).toBe(true);
    await page.keyboard.press("Tab");
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Approve");
    await page.keyboard.press("Enter");
    await page.getByRole("status").getByText("Approved. The request has been sent on.", { exact: false }).waitFor();
    expect((await stored(wipe.id)).status).toBe("dispatched");
    expect(await commands(wipe.id)).toHaveLength(1);
    await context.close();
  });
});

describe("refusing a request", () => {
  it("closes it as declined: no command, an audit entry, and it can no longer be approved", async () => {
    const { context, page, watch } = await open(browser);
    const w = world();
    const wipe = await newWipe("E2E-REFUSE");
    await signIn(page, w.seeded.a.manager);
    const c = card(page, "E2E-REFUSE");
    await c.getByRole("button", { name: "Refuse…" }).click();
    const dialog = page.getByRole("dialog", { name: "Refuse this request?" });
    await dialog.waitFor();
    expect(await dialog.getByTestId("echo").innerText()).toContain("ticket = E2E-REFUSE");
    // What refusing does, in plain ink: not the red warning about what approving would do.
    expect(await dialog.getByTestId("refuse-effect").innerText()).toBe("Refusing closes this request. The computer will not be erased. To erase it later, a new request is needed.");
    expect(await dialog.getByTestId("consequence").count()).toBe(0);
    expect(await dialog.innerText()).not.toContain("This cannot be undone.");
    expect(await dialog.innerText()).not.toContain("Everything on this computer will be deleted");
    expect(await dialog.locator(".consequence:not(.none)").count()).toBe(0);
    const sent = page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith(`/actions/${wipe.id}/decline`));
    await dialog.getByRole("button", { name: "Refuse the request" }).click();
    const request = await sent;
    await page.getByRole("status").getByText("Refused. Nothing will be done.").waitFor();
    await settled(page);
    const row = await stored(wipe.id);
    expect(JSON.parse(request.postData()!)).toEqual({ action: row.action, targetId: row.target_id, params: row.params });
    expect(row.status).toBe("declined");
    expect(await commands(wipe.id)).toEqual([]);
    expect(await audited(wipe.id, "action.declined")).toBe(1);
    expect((await db.query("select 1 from action_declines where action_request_id = $1", [wipe.id])).rowCount).toBe(1);
    expect(await card(page, "E2E-REFUSE").count()).toBe(0);
    const decided = page.getByTestId("decided-card").first();
    expect(await decided.innerText()).toMatch(/Decision\s+Refused by a manager/);
    expect(await decided.innerText()).toContain("Refused by a manager; nothing was done");
    expect(await decided.innerText()).toContain("Nothing was sent");
    // A later approval is refused by the API.
    const late = await api()(w.seeded.a.secondManager, "POST", `/v1/clinics/${w.seeded.a.clinic}/actions/${wipe.id}/approve`, { action: "device.wipe", targetId: wipe.target, params: wipe.params });
    expect(late.status).toBe(409);
    expect(await commands(wipe.id)).toEqual([]);
    await expectNothingRan(page, watch);
    await context.close();
  });
});

describe("a request that changed or was decided meanwhile", () => {
  it("decided by someone else before the dialog opens: says so and asks nothing", async () => {
    const { context, page, watch } = await open(browser);
    const w = world();
    const wipe = await newWipe("E2E-GONE");
    await signIn(page, w.seeded.a.manager);
    await card(page, "E2E-GONE").waitFor();
    const other = await api()(w.seeded.a.secondManager, "POST", `/v1/clinics/${w.seeded.a.clinic}/actions/${wipe.id}/decline`, { action: "device.wipe", targetId: wipe.target, params: wipe.params });
    expect(other.status).toBe(200);
    await card(page, "E2E-GONE").getByRole("button", { name: "Approve…" }).click();
    await page.getByRole("alert").getByText("This request is no longer waiting. Someone already decided it.").waitFor();
    expect(await page.getByRole("dialog").count()).toBe(0);
    await settled(page);
    expect(await card(page, "E2E-GONE").count()).toBe(0);
    expect(watch.requests.filter((r) => r.method() === "POST")).toEqual([]);
    await context.close();
  });

  it("decided by someone else while the dialog is open: the API answers 409 and the page says 'Someone already decided this.'", async () => {
    const { context, page } = await open(browser);
    const w = world();
    const wipe = await newWipe("E2E-RACE");
    await signIn(page, w.seeded.a.manager);
    await card(page, "E2E-RACE").getByRole("button", { name: "Approve…" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    const other = await api()(w.seeded.a.secondManager, "POST", `/v1/clinics/${w.seeded.a.clinic}/actions/${wipe.id}/decline`, { action: "device.wipe", targetId: wipe.target, params: wipe.params });
    expect(other.status).toBe(200);
    await dialog.getByLabel("I understand this cannot be undone.").check();
    const answered = page.waitForResponse((r) => r.url().endsWith(`/actions/${wipe.id}/approve`));
    await dialog.getByRole("button", { name: "Approve", exact: true }).click();
    expect((await answered).status()).toBe(409);
    await page.getByRole("alert").getByText("Someone already decided this.").waitFor();
    await settled(page);
    expect(await card(page, "E2E-RACE").count()).toBe(0);
    expect((await stored(wipe.id)).status).toBe("declined");
    expect(await commands(wipe.id)).toEqual([]);
    await context.close();
  });

  it("an approval that does not match the stored request: 409, 'This request changed. Nothing was approved.', and nothing is dispatched", async () => {
    const { context, page } = await open(browser);
    const w = world();
    const wipe = await newWipe("E2E-MISMATCH");
    await signIn(page, w.seeded.a.manager);
    // Something between the page and the API alters one parameter of what is sent.
    await page.route(
      (url) => url.pathname.endsWith(`/actions/${wipe.id}/approve`),
      (route) => route.continue({ postData: JSON.stringify({ action: "device.wipe", targetId: wipe.target, params: { ...wipe.params, ticket: "ALTERED" } }) }),
    );
    await card(page, "E2E-MISMATCH").getByRole("button", { name: "Approve…" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("I understand this cannot be undone.").check();
    const answered = page.waitForResponse((r) => r.url().endsWith(`/actions/${wipe.id}/approve`));
    await dialog.getByRole("button", { name: "Approve", exact: true }).click();
    expect((await answered).status()).toBe(409);
    await page.getByRole("alert").getByText("This request changed. Nothing was approved.").waitFor();
    await settled(page);
    expect((await stored(wipe.id)).status).toBe("pending_approval");
    expect(await commands(wipe.id)).toEqual([]);
    expect(await audited(wipe.id, "action.approval_refused")).toBe(1);
    // The list was read again: the card is still there, as stored.
    expect(await card(page, "E2E-MISMATCH").getByTestId("echo").innerText()).toContain("ticket = E2E-MISMATCH");
    await context.close();
  });

  it("the row differs when it is read again before the dialog: says so and stops", async () => {
    const { context, page, watch } = await open(browser);
    const w = world();
    const wipe = await newWipe("E2E-DIFFERS");
    await signIn(page, w.seeded.a.manager);
    await card(page, "E2E-DIFFERS").waitFor();
    await page.route(
      (url) => url.pathname.endsWith("/actions") && url.search === "?status=pending_approval&limit=100",
      async (route) => {
        const real = await route.fetch();
        const body = await real.json();
        for (const row of body.actions) if (row.id === wipe.id) row.params = { ...row.params, ticket: "SOMETHING-ELSE" };
        return route.fulfill({ response: real, json: body });
      },
    );
    await card(page, "E2E-DIFFERS").getByRole("button", { name: "Approve…" }).click();
    await page.getByRole("alert").getByText("This request changed. Nothing was approved.").waitFor();
    expect(await page.getByRole("dialog").count()).toBe(0);
    expect(watch.requests.filter((r) => r.method() === "POST")).toEqual([]);
    expect((await stored(wipe.id)).status).toBe("pending_approval");
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  });
});

describe("what became of a request", () => {
  it("is shown as the API reports it: the erase the computer refused reads 'The computer refused'", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    const refused = page.getByTestId("decided-card").filter({ hasText: "DR-PATEL-LAPTOP" });
    const text = await refused.innerText();
    expect(text).toContain("Erase this computer completely (device.wipe)");
    expect(text).toContain("It did not work");
    expect(text).toContain("The computer has answered");
    expect(text).toContain("The computer refused");
    expect(text).toContain("device.wipe is not carried out by this agent version");
    await context.close();
  });
});
