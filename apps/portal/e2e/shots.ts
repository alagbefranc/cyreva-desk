/**
 * Screenshots of every main screen against the seeded world, for looking at
 * the layout: `pnpm --filter @cyreva/portal shots -- <directory>`.
 * Needs what the end-to-end tests need (TEST_DATABASE_URL, Playwright).
 */
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { chromium, type Page } from "./browser.ts";
import { apiClient, pendingRequest } from "./seed.ts";
import { startWorld } from "./world.ts";

const out = resolve(process.argv[2] ?? "portal-shots");
mkdirSync(out, { recursive: true });
const world = await startWorld();
const browser = await chromium.launch();
const written: string[] = [];
try {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2, timezoneId: "America/Winnipeg", locale: "en-CA" });
  const page = await context.newPage();
  const shot = async (name: string, p: Page = page) => {
    const path = join(out, `${name}.png`);
    await p.screenshot({ path, fullPage: true });
    written.push(path);
  };
  const settled = () => page.locator('[data-region="data"][aria-busy="true"]').waitFor({ state: "detached" }).catch(() => {});
  const go = async (hash: string, heading: string | RegExp) => {
    await page.evaluate((h) => {
      location.hash = h;
    }, hash);
    await page.getByRole("heading", { level: 1, name: heading }).waitFor();
    await page.waitForFunction(() => document.querySelector('[data-region="data"][aria-busy="true"]') === null);
  };
  const a = world.seeded.a;

  await page.goto(world.portalUrl);
  await page.getByLabel("Manager sign-in token").waitFor();
  await shot("01-sign-in");
  await page.getByLabel("Manager sign-in token").fill(a.manager);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { level: 1, name: "Waiting for you" }).waitFor();
  await settled();
  await page.getByTestId("approval-card").first().waitFor();
  await shot("02-waiting-for-you");
  await page.getByRole("button", { name: "Approve…" }).first().click();
  await page.getByRole("dialog").waitFor();
  await shot("03-approve-dialog");
  await page.getByRole("button", { name: "Cancel" }).click();

  await go("#/alerts", "Alerts");
  await page.getByTestId("alert-row").first().waitFor();
  await shot("04-alerts");
  await go(`#/alerts/${a.criticalAlert}`, "Alert");
  await page.getByTestId("what-was-done").waitFor();
  await shot("05-alert-detail");
  await go("#/computers", "Computers");
  await page.getByTestId("device-row").first().waitFor();
  await page.locator("summary").first().click();
  await shot("06-computers");
  await go("#/tickets", "Help requests");
  await page.getByTestId("ticket-row").first().waitFor();
  await shot("07-help-requests");
  await go(`#/tickets/${a.ticket}`, "Help requests");
  await page.getByTestId("message").first().waitFor();
  await shot("08-help-request-conversation");
  await go("#/tickets/new", "Ask for help");
  await shot("09-ask-for-help");
  await go("#/updates", "Updates");
  await page.getByTestId("update-card").first().waitFor();
  await shot("10-updates");
  await go("#/safety", "Safety settings");
  await page.getByTestId("switch-state").waitFor();
  await page.getByTestId("allow-state").waitFor();
  await shot("11-safety-settings");

  // The same at a phone's width: nothing should scroll sideways.
  await page.setViewportSize({ width: 320, height: 720 });
  await go("#/waiting", "Waiting for you");
  await page.getByTestId("approval-card").first().waitFor();
  await shot("12-narrow-waiting-for-you");
  await go("#/alerts", "Alerts");
  await page.getByTestId("alert-row").first().waitFor();
  await shot("13-narrow-alerts");

  // An approval of something nothing can carry out: the dialog promises nothing.
  await page.setViewportSize({ width: 1280, height: 900 });
  await pendingRequest(apiClient(world.apiUrl), world.seeded.tokens.tech, a.clinic, "breach.notify_regulator", a.clinic, { incident: "INC-2041" });
  await go("#/waiting", "Waiting for you");
  const report = page.getByTestId("approval-card").filter({ hasText: "breach.notify_regulator" });
  await report.waitFor();
  await report.getByRole("button", { name: "Approve…" }).click();
  await page.getByRole("dialog").waitFor();
  await shot("15-not-executable-approval");
  await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();

  // Automatic actions stopped: the banner is on every screen, here on Alerts.
  await go("#/safety", "Safety settings");
  await page.getByRole("button", { name: "Stop all automatic actions now" }).click();
  await page.getByTestId("stopped-banner").getByText("Automatic actions are stopped for this clinic.").waitFor();
  await go("#/alerts", "Alerts");
  await page.getByTestId("alert-row").first().waitFor();
  await shot("14-stopped-banner");
  await context.close();
} finally {
  await browser.close();
  await world.stop();
}
for (const path of written) console.log(path);
