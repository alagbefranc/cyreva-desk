import type pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser } from "./browser.ts";
import { database, expectNothingRan, launch, nav, open, pageText, settled, signIn, world } from "./helpers.ts";

let browser: Browser;
let db: pg.Client;
beforeAll(async () => {
  browser = await launch();
  db = await database();
});
afterAll(async () => {
  // Whatever a failed test left behind, the clinic's switch ends off.
  await db.query("update clinics set ai_kill_switch = false where id = $1", [world().seeded.a.clinic]).catch(() => {});
  await browser.close();
  await db.end();
});

const switchOn = async () => (await db.query<{ on: boolean }>("select ai_kill_switch as on from clinics where id = $1", [world().seeded.a.clinic])).rows[0]!.on;

describe("the kill switch", () => {
  it("stops automatic actions with one click and no question; allowing them again asks first", async () => {
    const { context, page, watch } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Safety settings");
    const state = page.getByTestId("switch-state");
    expect(await state.innerText()).toBe("Automatic actions are allowed");
    expect(await page.getByTestId("operator-state").innerText()).toMatch(/^The AI assistant is switched on for your clinic since .*\. Only Cyreva can switch it on\./);
    expect(await switchOn()).toBe(false);

    const put = page.waitForRequest((r) => r.method() === "PUT" && r.url().endsWith("/ai-kill-switch"));
    await page.getByRole("button", { name: "Stop all automatic actions now" }).click();
    expect((await put).postData()).toBe('{"on":true}');
    // No dialog stood in the way.
    await page.getByRole("status").getByText(/^Stopped\. /).waitFor();
    await page.waitForFunction(() => document.querySelector('[data-testid="switch-state"]')?.textContent === "Automatic actions are STOPPED");
    expect(await switchOn()).toBe(true);
    expect((await db.query("select 1 from audit_log where clinic_id = $1 and event = 'clinic.ai_kill_switch'", [world().seeded.a.clinic])).rowCount).toBeGreaterThan(0);

    // Off again: a question first, and "Cancel" changes nothing.
    await page.getByRole("button", { name: "Allow automatic actions again…" }).click();
    const dialog = page.getByRole("dialog", { name: "Allow automatic actions again?" });
    await dialog.waitFor();
    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Cancel");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await dialog.waitFor({ state: "detached" });
    expect(await switchOn()).toBe(true);
    expect(watch.requests.filter((r) => r.method() === "PUT")).toHaveLength(1);

    await page.getByRole("button", { name: "Allow automatic actions again…" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Allow automatic actions", exact: true }).click();
    await page.getByRole("status").getByText("Automatic actions are allowed again.").waitFor();
    await page.waitForFunction(() => document.querySelector('[data-testid="switch-state"]')?.textContent === "Automatic actions are allowed");
    expect(await switchOn()).toBe(false);
    expect(watch.requests.filter((r) => r.method() === "PUT").map((r) => r.postData())).toEqual(['{"on":true}', '{"on":false}']);
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("when the API says 'on, but the clean-up is still to come', says so and sends the same request again until it is done", async () => {
    await db.query("update clinics set ai_kill_switch = false where id = $1", [world().seeded.a.clinic]);
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Safety settings");
    // The first two answers are the API's own "switch is on, cancelling is pending" (503, then 429); the third goes through.
    const bodies: (string | null)[] = [];
    await page.route(
      (url) => url.pathname.endsWith("/ai-kill-switch"),
      async (route) => {
        if (route.request().method() !== "PUT") return route.continue();
        bodies.push(route.request().postData());
        if (bodies.length === 1) {
          // The real switch does go on, as it would have.
          await db.query("update clinics set ai_kill_switch = true where id = $1", [world().seeded.a.clinic]);
          return route.fulfill({ status: 503, contentType: "application/json", headers: { "retry-after": "1" }, body: JSON.stringify({ error: "busy", on: true, cancelPending: true }) });
        }
        if (bodies.length === 2) return route.fulfill({ status: 429, contentType: "application/json", body: JSON.stringify({ error: "busy", on: true, cancelPending: true }) });
        return route.continue();
      },
    );
    await page.getByRole("button", { name: "Stop all automatic actions now" }).click();
    await page.getByRole("status").getByText("Stopped. Finishing clean-up…").waitFor();
    await page.getByRole("status").getByText(/^Stopped\. (No automatic action was on its way\.|\d+ automatic)/).waitFor();
    expect(bodies).toEqual(['{"on":true}', '{"on":true}', '{"on":true}']);
    await page.waitForFunction(() => document.querySelector('[data-testid="switch-state"]')?.textContent === "Automatic actions are STOPPED");
    expect(await switchOn()).toBe(true);
    await context.close();
  });

  it("when the clean-up never finishes, stops asking after four tries, says the actions ARE stopped, and offers to finish", async () => {
    await db.query("update clinics set ai_kill_switch = false where id = $1", [world().seeded.a.clinic]);
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Safety settings");
    let puts = 0;
    await page.route(
      (url) => url.pathname.endsWith("/ai-kill-switch"),
      async (route) => {
        if (route.request().method() !== "PUT") return route.continue();
        if (++puts === 1) await db.query("update clinics set ai_kill_switch = true where id = $1", [world().seeded.a.clinic]);
        return route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ error: "busy", on: true, cancelPending: true }) });
      },
    );
    await page.getByRole("button", { name: "Stop all automatic actions now" }).click();
    await page.getByRole("alert").getByText("Automatic actions are stopped. The clean-up did not finish; use the button again to finish it.").waitFor();
    expect(puts).toBe(4);
    await page.waitForFunction(() => document.querySelector('[data-testid="switch-state"]')?.textContent === "Automatic actions are STOPPED");
    // The stop button is still offered, beside "allow again".
    await page.unrouteAll({ behavior: "wait" });
    await page.getByRole("button", { name: "Stop all automatic actions now" }).click();
    await page.getByRole("status").getByText(/^Stopped\. /).waitFor();
    await context.close();
    await db.query("update clinics set ai_kill_switch = false where id = $1", [world().seeded.a.clinic]);
  });

  it("when Cyreva has paused everyone, says so and offers no way to change it", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await page.route((url) => url.pathname.endsWith("/ai-kill-switch"), (route) => route.fulfill({ status: 200, contentType: "application/json", body: '{"on":false,"platformOn":true}' }));
    await nav(page, "Safety settings");
    expect(await page.getByTestId("switch-state").innerText()).toBe("Automatic actions are STOPPED");
    await page.getByText("Cyreva has paused automatic actions for everyone. You cannot change this here.").waitFor();
    await context.close();
  });
});

describe("what a cut-off computer may still reach", () => {
  const stored = async () => (await db.query<{ allow: string; set_by: string }>("select allow, set_by from clinic_isolation_allowlists where clinic_id = $1", [world().seeded.a.clinic])).rows[0]!;

  it("shows the list; a change is reviewed before it is saved; a bad entry is named by its line and nothing is saved", async () => {
    const { context, page, watch } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Safety settings");
    expect(await page.getByTestId("allow-state").innerText()).toBe("10.20.0.5\nehr.riverbend.example\nlabs.sharedhealth.example");
    // One sentence that reads as one: "Last set today 06:24, 8 minutes ago, by a Cyreva technician."
    expect(await page.getByTestId("allow-set").innerText()).toMatch(/^Last set today \d\d:\d\d, .+ ago, by a Cyreva technician\.$|^Last set today \d\d:\d\d, just now, by a Cyreva technician\.$/);
    expect(await pageText(page)).not.toMatch(/ on today/);

    await page.getByRole("button", { name: "Change the list…" }).click();
    const editor = page.getByLabel("One entry per line (at most 32)");
    expect(await editor.inputValue()).toBe("10.20.0.5\nehr.riverbend.example\nlabs.sharedhealth.example");
    expect(await editor.evaluate((el) => el === document.activeElement)).toBe(true);
    await editor.fill("10.20.0.5\nehr.riverbend.example\n\nPharmacy.Riverbend.example\nnot a host!\n");
    await page.getByRole("button", { name: "Review changes" }).click();
    const review = page.getByTestId("allow-review");
    expect(await review.innerText()).toMatch(/Will be added\s+pharmacy\.riverbend\.example\s+not a host!\s+Will be removed\s+labs\.sharedhealth\.example/);
    expect(watch.requests.filter((r) => r.method() === "PUT")).toHaveLength(0);
    await review.getByRole("button", { name: "Save the list" }).click();
    // The API names the bad entry by position (4th sent); it was typed on line 5.
    await page.getByRole("alert").getByText("Line 5 is not a host name, an address or a network that can be used. Nothing was saved.").waitFor();
    expect((await stored()).allow).toBe("10.20.0.5,ehr.riverbend.example,labs.sharedhealth.example");
    expect(await editor.evaluate((el) => el === document.activeElement)).toBe(true);

    await editor.fill("10.20.0.5\nehr.riverbend.example\n\nPharmacy.Riverbend.example\n");
    await page.getByRole("button", { name: "Review changes" }).click();
    const put = page.waitForRequest((r) => r.method() === "PUT" && r.url().endsWith("/isolation-allow-list"));
    await page.getByTestId("allow-review").getByRole("button", { name: "Save the list" }).click();
    // The save says which version of the list it was based on.
    expect(JSON.parse((await put).postData()!)).toEqual({ allow: ["10.20.0.5", "ehr.riverbend.example", "pharmacy.riverbend.example"], basedOnVersion: 1 });
    await page.getByRole("status").getByText("The list was saved.").waitFor();
    await settled(page);
    expect(await page.getByTestId("allow-state").innerText()).toBe("10.20.0.5\nehr.riverbend.example\npharmacy.riverbend.example");
    await page.getByTestId("allow-set").getByText(/by a manager of your clinic\.$/).waitFor();
    const row = await stored();
    expect(row.allow).toBe("10.20.0.5,ehr.riverbend.example,pharmacy.riverbend.example");
    expect(row.set_by).toMatch(/^manager:/);
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("warns in words before an empty list is saved, and says when nothing changes", async () => {
    const { context, page, watch } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await nav(page, "Safety settings");
    const before = (await stored()).allow;
    await page.getByRole("button", { name: "Change the list…" }).click();
    await page.getByRole("button", { name: "Review changes" }).click();
    await page.getByTestId("allow-review").getByText("Nothing changes. The list stays as it is.").waitFor();
    await page.getByLabel("One entry per line (at most 32)").fill("  \n");
    await page.getByRole("button", { name: "Review changes" }).click();
    await page.getByTestId("allow-review").getByRole("alert").getByText("The list will be empty. An isolated computer will reach nothing.").waitFor();
    await page.getByLabel("One entry per line (at most 32)").fill(Array.from({ length: 33 }, (_, i) => `10.0.0.${i + 1}`).join("\n"));
    await page.getByRole("button", { name: "Review changes" }).click();
    await page.getByRole("alert").getByText("There are more than 32 entries. Remove some.").waitFor();
    await page.getByRole("button", { name: "Cancel" }).click();
    expect(await page.getByLabel("One entry per line (at most 32)").count()).toBe(0);
    expect(watch.requests.filter((r) => r.method() === "PUT")).toHaveLength(0);
    expect((await stored()).allow).toBe(before);
    await context.close();
  });
});
