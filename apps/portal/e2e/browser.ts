/**
 * Playwright, loaded with `require`: in CI and on a developer machine it is
 * installed outside this workspace and found through NODE_PATH, which an ESM
 * `import` does not consult. It is deliberately not a dependency in
 * package.json (docs/adr/0012-manager-portal.md).
 */
import { createRequire } from "node:module";

type Playwright = typeof import("./playwright-types.ts");
export const { chromium } = createRequire(import.meta.url)("playwright") as Playwright;
export type { Browser, BrowserContext, ConsoleMessage, Dialog, Locator, Page, Request, Response, Route } from "./playwright-types.ts";
