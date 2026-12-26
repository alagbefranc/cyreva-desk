/** The pieces every screen is made of: a region with its four states, a confirmation dialog, a notice. */
import { ApiError, errorMessage } from "./api.ts";
import { h, refreshTimes, replace, type Child } from "./dom.ts";
import type { Route } from "./route.ts";
import { S } from "./strings.ts";
import { clock } from "./time.ts";

export interface App {
  clinicId: string;
  go: (route: Route) => void;
  /** Reads the counts in the navigation again. */
  refreshCounts: () => void;
  /** Says something to a screen reader without moving focus. */
  announce: (text: string) => void;
}

export interface View {
  /** The page's one h1. */
  title: string;
  el: HTMLElement;
  /**
   * The automatic refresh, called every 30 seconds while the tab is visible
   * and no dialog is open. A view passes it on to its regions' `auto`, which
   * leave a region alone while the keyboard focus is inside it.
   */
  refresh?: () => Promise<void>;
}

export interface Region<T> {
  el: HTMLElement;
  /** Loads again. `quiet` keeps what is shown until the new data is there, and on failure keeps it with a note. */
  load: (quiet?: boolean) => Promise<void>;
  /** The automatic refresh: a quiet load, unless the keyboard focus is inside the data, in which case nothing is touched. */
  auto: () => Promise<void>;
  /** Draws what was last loaded again (something outside the data that the drawing depends on has changed). */
  redraw: () => void;
  data: () => T | undefined;
}

/** What can hold the keyboard focus inside a region. */
const FOCUSABLE = "button, summary, input, textarea, select, [tabindex]";

interface Place {
  /** The `data-key` of the row or card the element is in, or null for the region itself. */
  key: string | null;
  /** Its position among the elements of its kind in that row. */
  index: number;
}

function scopeOf(el: Element, body: Element): Element {
  const keyed = el.closest("[data-key]");
  return keyed !== null && body.contains(keyed) ? keyed : body;
}
function placeOf(el: Element, body: Element, selector: string): Place {
  const scope = scopeOf(el, body);
  return { key: scope === body ? null : scope.getAttribute("data-key"), index: [...scope.querySelectorAll(selector)].indexOf(el) };
}
function findPlace(place: Place, body: Element, selector: string): Element | null {
  let scope: Element | null = body;
  if (place.key !== null) {
    // Compared as text, never put into a selector.
    scope = [...body.querySelectorAll("[data-key]")].find((el) => el.getAttribute("data-key") === place.key) ?? null;
  }
  return scope === null ? null : (scope.querySelectorAll(selector)[place.index] ?? null);
}

/** What must survive a list being drawn again: where the focus is, and which details are open. */
function remember(body: Element): { focus: Place | null; open: Place[] } {
  const active = document.activeElement;
  return {
    focus: active !== null && active !== body && body.contains(active) ? placeOf(active, body, FOCUSABLE) : null,
    open: [...body.querySelectorAll("details[open]")].map((d) => placeOf(d, body, "details")),
  };
}
function restore(body: Element, kept: { focus: Place | null; open: Place[] }, fallback: HTMLElement): void {
  for (const place of kept.open) {
    const d = findPlace(place, body, "details");
    if (d instanceof HTMLDetailsElement) d.open = true;
  }
  if (kept.focus === null) return;
  const el = findPlace(kept.focus, body, FOCUSABLE);
  // The row is gone (a request that was just decided): the focus stays in this region rather than falling to the top of the page.
  (el instanceof HTMLElement ? el : fallback).focus();
}

/** Two loads are the same when they would be drawn the same. Times are data; "2 hours ago" is not. */
function signature(data: unknown): string {
  return JSON.stringify(data, (_k, v: unknown) => (v instanceof Map ? [...v.entries()] : v)) ?? "";
}

/**
 * A part of a screen that shows data from the API. Four states:
 * loading ("Loading…", aria-busy), data or its empty sentence (`render`
 * decides which), and error (the cause in words, with "Try again").
 *
 * A load that brings the same data as is shown draws nothing again: the
 * elements stay, so the focus, an opened "details" and a half-read row stay
 * with them, and only the "… ago" of each time is brought up to date. When
 * the data did change, the list is drawn again and the focus and the opened
 * details are put back by the key of the row they were in.
 */
export function region<T>(load: () => Promise<T>, render: (data: T) => Child): Region<T> {
  const status = h("p", { class: "updated" }, S.notUpdatedYet);
  const note = h("div", {});
  const body = h("div", { class: "region-body", region: "data", ariaBusy: true }, h("p", { class: "loading" }, S.loading));
  const button = h("button", { type: "button", class: "quiet", onClick: () => void run(false) }, S.refresh);
  const el = h("section", { class: "region" }, h("div", { class: "toolbar" }, button, status), note, body);
  let data: T | undefined;
  let shown: string | null = null;
  let generation = 0;

  function draw(got: T): void {
    const kept = remember(body);
    replace(body, render(got));
    restore(body, kept, button);
  }

  async function run(quiet: boolean): Promise<void> {
    const mine = ++generation;
    if (!quiet || data === undefined) {
      body.setAttribute("aria-busy", "true");
      if (data === undefined) replace(body, h("p", { class: "loading" }, S.loading));
    }
    try {
      const got = await load();
      if (mine !== generation) return;
      const sig = signature(got);
      const same = data !== undefined && sig === shown;
      data = got;
      shown = sig;
      replace(note);
      if (same) refreshTimes(body);
      else draw(got);
      replace(status, `${S.lastUpdated} ${clock(new Date())}`);
    } catch (err) {
      if (mine !== generation) return;
      // The sign-in ended: the whole screen is about to be replaced.
      if (err instanceof ApiError && err.kind === "signin") return;
      if (quiet && data !== undefined) {
        replace(note, h("p", { class: "notice warn", role: "status" }, S.couldNotRefresh, " ", errorMessage(err)));
      } else {
        data = undefined;
        shown = null;
        replace(note);
        replace(
          body,
          h(
            "div",
            { class: "notice error", role: "alert" },
            h("p", {}, errorMessage(err)),
            h("button", { type: "button", onClick: () => void run(false) }, S.tryAgain),
          ),
        );
      }
    } finally {
      if (mine === generation) body.setAttribute("aria-busy", "false");
    }
  }
  return {
    el,
    load: (quiet = false) => run(quiet),
    auto: () => (body.contains(document.activeElement) ? Promise.resolve() : run(true)),
    redraw: () => {
      if (data !== undefined) draw(data);
    },
    data: () => data,
  };
}

/** A place for one message about what just happened. `role="alert"` for a failure, `status` otherwise. */
export function messageBox(): { el: HTMLElement; ok: (text: string) => void; error: (text: string) => void; clear: () => void; clearError: () => void } {
  const el = h("div", { class: "message-box" });
  return {
    el,
    ok: (text) => replace(el, h("p", { class: "notice ok", role: "status" }, text)),
    error: (text) => replace(el, h("p", { class: "notice error", role: "alert" }, text)),
    clear: () => replace(el),
    // A failure that has since been put right by a successful load is no longer true.
    clearError: () => {
      if (el.querySelector(".error") !== null) replace(el);
    },
  };
}

/** The line a list shows when some of its entries could not be read. */
export function droppedNote(dropped: number): Child {
  return dropped > 0 ? h("p", { class: "notice warn", testid: "dropped-note" }, S.dropped(dropped)) : null;
}

export interface ConfirmOptions {
  title: string;
  body: Child;
  confirmLabel: string;
  /** A box that must be ticked before the confirm button does anything. */
  tick?: string;
  danger?: boolean;
}

/** True while a confirmation is open: the page does not refresh underneath it. */
export function dialogOpen(): boolean {
  return document.querySelector("dialog[open]") !== null;
}

/**
 * A native modal dialog. Focus starts on Cancel, the least destructive
 * choice; Escape cancels; focus goes back to where it was.
 */
export function confirmDialog(opts: ConfirmOptions): Promise<boolean> {
  return new Promise((resolve) => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const titleId = "dialog-title";
    let result = false;
    const problem = h("p", { class: "notice error", role: "alert" });
    problem.hidden = true;
    const box = opts.tick === undefined ? null : h("input", { type: "checkbox", id: "dialog-tick" });
    const cancel = h("button", { type: "button", onClick: () => dialog.close() }, S.cancel);
    const confirm = h(
      "button",
      {
        type: "button",
        class: opts.danger ? "danger" : "primary",
        onClick: () => {
          if (box !== null && !box.checked) {
            replace(problem, S.waiting.tickFirst);
            problem.hidden = false;
            box.focus();
            return;
          }
          result = true;
          dialog.close();
        },
      },
      opts.confirmLabel,
    );
    const dialog = h(
      "dialog",
      { ariaLabelledby: titleId, class: "confirm" },
      h("h2", { id: titleId }, opts.title),
      h("div", { class: "dialog-body", region: "data" }, opts.body),
      box === null ? null : h("p", { class: "tick" }, box, h("label", { for: "dialog-tick" }, opts.tick ?? "")),
      problem,
      h("div", { class: "dialog-buttons" }, cancel, confirm),
    );
    dialog.addEventListener("close", () => {
      dialog.remove();
      if (opener !== null && opener.isConnected) opener.focus();
      resolve(result);
    });
    document.body.appendChild(dialog);
    dialog.showModal();
    cancel.focus();
  });
}

/** A button that goes to another screen. Routes are fixed words and ids, so this is a button, never a link built from data. */
export function goButton(app: App, route: Route, label: Child, ariaLabel?: string): HTMLElement {
  return h("button", { type: "button", class: "quiet", onClick: () => app.go(route), ...(ariaLabel === undefined ? {} : { ariaLabel }) }, label);
}
