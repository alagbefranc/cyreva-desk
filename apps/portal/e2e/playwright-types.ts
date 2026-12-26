/**
 * The part of Playwright's API these tests use, written out by hand.
 * Playwright is not a dependency of this workspace (it is installed beside
 * it, see browser.ts), so its own type declarations are not there when the
 * workspace is type-checked.
 */
type Role = "button" | "heading" | "textbox" | "checkbox" | "dialog" | "alert" | "status" | "navigation" | "main" | "table" | "row" | "cell" | "combobox" | "link" | "list" | "listitem" | "group" | "columnheader" | "rowheader";
interface ByRole {
  name?: string | RegExp;
  exact?: boolean;
  level?: number;
}
interface Finders {
  locator(selector: string, options?: { hasText?: string | RegExp }): Locator;
  getByRole(role: Role, options?: ByRole): Locator;
  getByText(text: string | RegExp, options?: { exact?: boolean }): Locator;
  getByLabel(text: string | RegExp, options?: { exact?: boolean }): Locator;
  getByTestId(id: string): Locator;
}
export interface Locator extends Finders {
  click(options?: { timeout?: number; noWaitAfter?: boolean }): Promise<void>;
  fill(text: string): Promise<void>;
  press(key: string): Promise<void>;
  check(): Promise<void>;
  focus(): Promise<void>;
  selectOption(value: string): Promise<string[]>;
  textContent(): Promise<string | null>;
  innerText(): Promise<string>;
  inputValue(): Promise<string>;
  getAttribute(name: string): Promise<string | null>;
  count(): Promise<number>;
  isVisible(): Promise<boolean>;
  isDisabled(): Promise<boolean>;
  isChecked(): Promise<boolean>;
  first(): Locator;
  last(): Locator;
  nth(n: number): Locator;
  filter(options: { hasText?: string | RegExp; has?: Locator }): Locator;
  waitFor(options?: { state?: "attached" | "detached" | "visible" | "hidden"; timeout?: number }): Promise<void>;
  evaluate<T>(fn: (el: any) => T): Promise<T>;
  allInnerTexts(): Promise<string[]>;
  screenshot(options?: { path?: string }): Promise<Uint8Array>;
  boundingBox(): Promise<{ x: number; y: number; width: number; height: number } | null>;
}
export interface Request {
  url(): string;
  method(): string;
  headers(): Record<string, string>;
  allHeaders(): Promise<Record<string, string>>;
  postData(): string | null;
  resourceType(): string;
}
export interface Response {
  url(): string;
  status(): number;
  headers(): Record<string, string>;
  allHeaders(): Promise<Record<string, string>>;
  headerValues(name: string): Promise<string[]>;
  text(): Promise<string>;
  json(): Promise<any>;
  request(): Request;
}
export interface Route {
  request(): Request;
  continue(options?: { postData?: string }): Promise<void>;
  abort(reason?: string): Promise<void>;
  fetch(): Promise<Response>;
  fulfill(options: { status?: number; contentType?: string; body?: string; headers?: Record<string, string>; json?: unknown; response?: Response }): Promise<void>;
}
export interface ConsoleMessage {
  type(): string;
  text(): string;
}
export interface Dialog {
  message(): string;
  dismiss(): Promise<void>;
}
export interface Frame {
  url(): string;
  content(): Promise<string>;
  locator(selector: string): Locator;
}
type UrlMatch = string | RegExp | ((url: URL) => boolean);
export interface Page extends Finders {
  goto(url: string, options?: { waitUntil?: "load" | "domcontentloaded" | "networkidle" | "commit" }): Promise<Response | null>;
  reload(): Promise<Response | null>;
  url(): string;
  title(): Promise<string>;
  content(): Promise<string>;
  close(): Promise<void>;
  on(event: "request", handler: (r: Request) => void): void;
  on(event: "response", handler: (r: Response) => void): void;
  on(event: "console", handler: (m: ConsoleMessage) => void): void;
  on(event: "dialog", handler: (d: Dialog) => void): void;
  on(event: "pageerror", handler: (e: Error) => void): void;
  route(url: UrlMatch, handler: (route: Route) => unknown, options?: { times?: number }): Promise<void>;
  unroute(url: UrlMatch): Promise<void>;
  unrouteAll(options?: { behavior?: "wait" | "ignoreErrors" | "default" }): Promise<void>;
  evaluate<T>(fn: () => T | Promise<T>): Promise<T>;
  evaluate<T, A>(fn: (arg: A) => T | Promise<T>, arg: A): Promise<T>;
  waitForFunction<A>(fn: (arg: A) => unknown, arg?: A, options?: { timeout?: number }): Promise<unknown>;
  waitForResponse(match: (r: Response) => boolean, options?: { timeout?: number }): Promise<Response>;
  waitForRequest(match: (r: Request) => boolean, options?: { timeout?: number }): Promise<Request>;
  screenshot(options?: { path?: string; fullPage?: boolean }): Promise<Uint8Array>;
  setViewportSize(size: { width: number; height: number }): Promise<void>;
  frames(): Frame[];
  keyboard: { press(key: string): Promise<void>; type(text: string): Promise<void> };
  clock: { install(options?: { time?: number | Date }): Promise<void>; fastForward(ticks: number | string): Promise<void>; runFor(ticks: number | string): Promise<void> };
}
export interface BrowserContext {
  newPage(): Promise<Page>;
  close(): Promise<void>;
  cookies(): Promise<{ name: string }[]>;
}
export interface Browser {
  newContext(options?: {
    viewport?: { width: number; height: number };
    deviceScaleFactor?: number;
    javaScriptEnabled?: boolean;
    timezoneId?: string;
    locale?: string;
    reducedMotion?: "reduce" | "no-preference";
  }): Promise<BrowserContext>;
  close(): Promise<void>;
}
export interface BrowserType {
  launch(options?: object): Promise<Browser>;
}
export declare const chromium: BrowserType;
