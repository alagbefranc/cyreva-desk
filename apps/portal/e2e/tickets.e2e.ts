import type pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser } from "./browser.ts";
import { database, expectNothingRan, go, launch, nav, open, pageText, settled, signIn, world } from "./helpers.ts";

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

describe("help requests", () => {
  it("lists the clinic's requests and shows a conversation, with the AI assistant's message labelled", async () => {
    const { context, page, watch } = await open(browser);
    const a = world().seeded.a;
    await signIn(page, a.manager);
    await nav(page, "Help requests");
    const row = page.getByTestId("ticket-row").filter({ hasText: "Front desk printer prints blank pages" });
    expect(await row.innerText()).toMatch(/High/);
    expect(await page.getByTestId("ticket-row").filter({ hasText: "Planned: Windows updates on Thursday evening" }).count()).toBe(1);
    await row.getByRole("button", { name: /Open/ }).click();
    await page.getByRole("heading", { level: 2, name: /Help request \d+: Front desk printer prints blank pages/ }).waitFor();
    await settled(page);
    expect(page.url()).toBe(`${world().portalUrl}/#/tickets/${a.ticket}`);
    const messages = page.getByTestId("message");
    expect(await messages.count()).toBe(3);
    expect(await messages.nth(0).innerText()).toMatch(/^Clinic manager[\s\S]*feeds paper but nothing is printed on it\.\nWe have already switched it off and on again\./);
    expect(await messages.nth(0).getByTestId("ai-block").count()).toBe(0);
    expect(await messages.nth(1).innerText()).toMatch(/^AI assistant/);
    expect(await messages.nth(1).getByTestId("ai-block").innerText()).toMatch(/^Written by the AI assistant\. Check before acting on it\.[\s\S]*dried-out cartridge/);
    expect(await messages.nth(2).innerText()).toMatch(/^Cyreva technician[\s\S]*replacement cartridge on Thursday/);
    expect(await messages.nth(2).getByTestId("ai-block").count()).toBe(0);
    await expectNothingRan(page, watch);
    await context.close();
  });

  it("opening a request and replying to it: both are in the database as the manager's, and on the page", async () => {
    const { context, page } = await open(browser);
    const a = world().seeded.a;
    await signIn(page, a.manager);
    await nav(page, "Help requests");
    await page.getByRole("button", { name: "Ask for help" }).click();
    await page.getByRole("heading", { level: 1, name: "Ask for help", exact: true }).waitFor();
    await page.getByText("Do not include patient names or health details.", { exact: false }).waitFor();

    // An empty subject is caught before anything is sent.
    await page.getByRole("button", { name: "Send request" }).click();
    await page.evaluate(() => (document.querySelector("form input[type=text]") as HTMLInputElement).removeAttribute("required"));
    await page.getByRole("button", { name: "Send request" }).click();
    await page.getByRole("alert").getByText("Write a subject first.").waitFor();

    const subject = "E2E: the label printer in exam room 2 is offline";
    const details = "It shows a red light since lunch.\nWe use it for specimen labels <b>every hour</b>.";
    await page.getByLabel("Subject (one line)").fill(subject);
    await page.getByLabel("What is the problem?").fill(details);
    await page.getByLabel("How urgent is it?").selectOption("urgent");
    await page.getByLabel("What is it about?").selectOption("it_support");
    await page.getByLabel("Which computer? (optional)").selectOption(a.devices.examRoom!);
    await page.getByRole("button", { name: "Send request" }).click();
    await page.getByRole("heading", { level: 2, name: new RegExp(`Help request \\d+: ${subject}`) }).waitFor();
    await settled(page);

    const ticket = (
      await db.query<{ id: string; subject: string; priority: string; category: string; opened_via: string; device_id: string; status: string }>(
        "select id, subject, priority, category, opened_via, device_id, status from tickets where clinic_id = $1 and subject = $2",
        [a.clinic, subject],
      )
    ).rows;
    expect(ticket).toHaveLength(1);
    expect(ticket[0]).toMatchObject({ priority: "urgent", category: "it_support", opened_via: "manager", device_id: a.devices.examRoom, status: "open" });
    expect(page.url()).toBe(`${world().portalUrl}/#/tickets/${ticket[0]!.id}`);
    const first = await db.query<{ author_kind: string; body: string; visibility: string }>("select author_kind, body, visibility from ticket_messages where ticket_id = $1 order by created_at", [ticket[0]!.id]);
    expect(first.rows).toEqual([{ author_kind: "manager", body: details, visibility: "public" }]);
    // The text is shown as typed, tags and all, as text.
    expect(await page.getByTestId("message").first().innerText()).toContain("specimen labels <b>every hour</b>.");
    expect(await page.locator("main b").count()).toBe(0);
    expect(await page.locator("dl").first().innerText()).toMatch(/Urgent/);

    // An empty reply is caught; a real one is sent once and appears.
    await page.getByRole("button", { name: "Send reply" }).click();
    await page.getByRole("alert").getByText("Write your reply first.").waitFor();
    const reply = "E2E reply: it works again after we changed the roll. Thank you.";
    await page.getByLabel("Your reply").fill(reply);
    await page.getByRole("button", { name: "Send reply" }).click();
    await page.getByRole("status").getByText("Your reply was sent.").waitFor();
    await settled(page);
    expect(await page.getByLabel("Your reply").inputValue()).toBe("");
    expect(await page.getByTestId("message").count()).toBe(2);
    expect(await page.getByTestId("message").last().innerText()).toMatch(new RegExp(`^Clinic manager[\\s\\S]*${reply}`));
    const all = await db.query<{ author_kind: string; body: string }>("select author_kind, body from ticket_messages where ticket_id = $1 order by created_at", [ticket[0]!.id]);
    expect(all.rows).toEqual([
      { author_kind: "manager", body: details },
      { author_kind: "manager", body: reply },
    ]);
    // It is in the list now, newest first.
    await page.getByRole("button", { name: "Back to the list" }).click();
    await page.getByRole("heading", { level: 1, name: "Help requests", exact: true }).waitFor();
    await settled(page);
    expect(await page.getByTestId("ticket-row").first().innerText()).toContain(subject);
    await context.close();
  });

  it("a reply with the keyboard alone", async () => {
    const { context, page } = await open(browser);
    const a = world().seeded.a;
    await signIn(page, a.manager);
    await go(page, `#/tickets/${a.ticket}`, "Help requests");
    await page.getByTestId("message").first().waitFor();
    const field = page.getByLabel("Your reply");
    for (let i = 0; i < 60; i++) {
      if (await field.evaluate((el) => el === document.activeElement)) break;
      await page.keyboard.press("Tab");
    }
    expect(await field.evaluate((el) => el === document.activeElement)).toBe(true);
    const reply = "E2E keyboard reply: the test page is blank too.";
    await page.keyboard.type(reply);
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Send reply");
    await page.keyboard.press("Enter");
    await page.getByRole("status").getByText("Your reply was sent.").waitFor();
    const got = await db.query("select 1 from ticket_messages where ticket_id = $1 and author_kind = 'manager' and body = $2", [a.ticket, reply]);
    expect(got.rowCount).toBe(1);
    await context.close();
  });

  it("every field has a label, and a send with no definite answer says so, looks for the request, and loses nothing that was typed", async () => {
    const { context, page } = await open(browser);
    await signIn(page, world().seeded.a.manager);
    await go(page, "#/tickets/new", "Ask for help");
    const unlabelled = await page.evaluate(() => [...document.querySelectorAll("input, textarea, select")].filter((el) => el.id === "" || document.querySelector(`label[for="${el.id}"]`) === null).length);
    expect(unlabelled).toBe(0);
    await page.route((url) => url.pathname.endsWith("/tickets"), (route) => (route.request().method() === "POST" ? route.fulfill({ status: 500, contentType: "application/json", body: '{"error":"boom <b>x</b>"}' }) : route.continue()));
    await page.getByLabel("Subject (one line)").fill("E2E: will not be saved");
    await page.getByRole("button", { name: "Send request" }).click();
    // A 500 says nothing about whether the request was made: the page does not claim "nothing was changed".
    await page.getByRole("alert").getByText("We could not confirm whether your request was sent. It is not in the list of help requests so far. Look at the list before sending it again.").waitFor();
    expect(await pageText(page)).not.toMatch(/Nothing was changed/);
    expect(await page.getByLabel("Subject (one line)").inputValue()).toBe("E2E: will not be saved");
    expect((await db.query("select 1 from tickets where subject = 'E2E: will not be saved'")).rowCount).toBe(0);
    await context.close();
  });
});
