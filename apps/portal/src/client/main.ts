/**
 * The manager portal, first slice (ADR 0012).
 *
 * DEVELOPMENT SIGN-IN: the manager pastes an API token. It is held in memory
 * by api.ts and nowhere else, and is forgotten on sign-out, on any 401,
 * after 15 minutes without input, and on reload.
 *
 * When a sign-in ends by itself (a 401, the idle limit) the screen the
 * manager was on is remembered, in memory, as one of the fixed routes: the
 * same person signing in again in the same tab is taken back to it, and
 * what they had typed into "Ask for help" is still there (draft.ts).
 */
import { ApiError, apiGet, clearToken, clinicPath, errorMessage, hasToken, setSignInEndedHandler, setToken } from "./api.ts";
import * as D from "./decode.ts";
import type { Untrusted } from "./decode.ts";
import { h, replace, untrustedText } from "./dom.ts";
import { clearDrafts } from "./draft.ts";
import { startIdleTimer, type IdleTimer } from "./idle.ts";
import { parseRoute, routeHash, section, type Route } from "./route.ts";
import { S } from "./strings.ts";
import { dialogOpen, type App, type View } from "./ui.ts";
import { alertView, alertsView, openAlertCount } from "./views/alerts.ts";
import { computersView } from "./views/computers.ts";
import { safetyView } from "./views/safety.ts";
import { newTicketView, ticketView, ticketsView } from "./views/tickets.ts";
import { updatesView } from "./views/updates.ts";
import { waitingView } from "./views/waiting.ts";

const REFRESH_MS = 30_000;
const root = document.getElementById("app")!;

interface Session {
  clinicId: string;
  clinicName: Untrusted | null;
  userName: Untrusted | null;
  /** Whose session this is: the clinic and the token's principal. Compared, never shown. */
  owner: string;
}

let stopSession: () => void = () => {};
/** Where a sign-in that ended by itself left off, and whose it was. A route is fixed words and ids. */
let resume: { owner: string; route: Route } | null = null;

// Sign-in ------------------------------------------------------------------------------------

function showSignIn(message: string | null): void {
  stopSession();
  stopSession = () => {};
  clearToken();
  document.title = `${S.signIn.title} · ${S.product}`;
  const problem = h("p", { class: "notice error", role: "alert" });
  problem.hidden = true;
  // No name attribute: even a form submitted with scripts off could not put the token in a URL or a body.
  const field = h("input", { type: "password", id: "token", autocomplete: "off", spellcheck: false, ariaDescribedby: "token-help" });
  const submit = h("button", { type: "submit", class: "primary" }, S.signIn.submit);
  const say = (text: string) => {
    replace(problem, text);
    problem.hidden = false;
  };
  const form = h(
    "form",
    {
      class: "card form signin",
      method: "post",
      onSubmit: async (e) => {
        e.preventDefault();
        problem.hidden = true;
        const typed = field.value.trim();
        // The field is emptied at once: the token is in memory from here on, and nowhere on the page.
        field.value = "";
        if (typed === "" || /\s/.test(typed) || typed.length > 400) {
          say(typed === "" ? S.signIn.empty : S.signIn.wrong);
          field.focus();
          return;
        }
        submit.disabled = true;
        replace(submit, S.signIn.checking);
        setToken(typed);
        try {
          const me = D.me(await apiGet("/v1/me"));
          if (me.kind !== "manager" || me.clinicId === null) {
            clearToken();
            say(S.signIn.notManager);
          } else {
            const owner = `${me.clinicId}:${me.principalId ?? ""}`;
            // Back to where the same person left off; anyone else starts at the start, with nothing kept.
            const back = resume !== null && resume.owner === owner ? resume.route : null;
            if (back === null) clearDrafts();
            else history.replaceState(null, "", routeHash(back));
            resume = null;
            showShell({ clinicId: me.clinicId, clinicName: me.clinicName, userName: me.userName, owner });
            return;
          }
        } catch (err) {
          clearToken();
          say(err instanceof ApiError && err.kind === "signin" ? S.signIn.wrong : errorMessage(err));
        }
        submit.disabled = false;
        replace(submit, S.signIn.submit);
        field.focus();
      },
    },
    h("div", { class: "field" }, h("label", { for: "token" }, S.signIn.tokenLabel), field, h("p", { class: "hint", id: "token-help" }, S.signIn.tokenHelp)),
    problem,
    h("div", { class: "buttons" }, submit),
  );
  const heading = h("h1", { tabIndex: -1 }, S.signIn.title);
  replace(
    root,
    h(
      "main",
      { id: "main", class: "signin-page" },
      heading,
      h("p", { class: "lead" }, S.signIn.lead),
      message === null ? null : h("p", { class: "notice warn", role: "status", testid: "signin-message" }, message),
      form,
      h(
        "section",
        { class: "card dev-note" },
        h("h2", {}, h("span", { class: "tag dev" }, S.devSignIn), " ", S.signIn.limitsTitle),
        h("ul", {}, ...S.signIn.limits.map((l) => h("li", {}, l))),
      ),
    ),
  );
  // Leave no route in the address: where to go back to, if anywhere, is kept in `resume`.
  if (location.hash !== "") history.replaceState(null, "", location.pathname);
  field.focus();
}

// The signed-in shell ---------------------------------------------------------------------------

function showShell(session: Session): void {
  const live = h("p", { class: "visually-hidden", ariaLive: "polite", role: "status" });
  const counts = { waiting: h("span", { class: "count", testid: "count-waiting" }), alerts: h("span", { class: "count", testid: "count-alerts" }) };
  const countWords = h("span", { class: "visually-hidden", ariaLive: "polite" });
  const heading = h("h1", { tabIndex: -1 });
  const viewHost = h("div", {});
  // On every screen while automatic actions are stopped, for this clinic or for everyone.
  const banner = h("p", { class: "banner stopped", role: "status", testid: "stopped-banner" });
  banner.hidden = true;
  let view: View | null = null;
  let ended = false;

  const app: App = {
    clinicId: session.clinicId,
    go: (route) => {
      const hash = routeHash(route);
      if (location.hash === hash) show();
      else location.hash = hash;
    },
    refreshCounts: () => void refreshCounts(),
    announce: (text) => {
      replace(live, text);
    },
  };

  const items: { name: ReturnType<typeof section>; label: string; count?: HTMLElement; button: HTMLButtonElement }[] = [];
  const item = (name: ReturnType<typeof section>, label: string, count?: HTMLElement) => {
    const button = h("button", { type: "button", class: "nav-item", onClick: () => app.go({ name }) }, h("span", {}, label), count ?? null);
    items.push({ name, label, button, ...(count ? { count } : {}) });
    return h("li", {}, button);
  };
  const nav = h(
    "nav",
    { ariaLabel: S.nav.label },
    h(
      "ul",
      {},
      item("waiting", S.nav.waiting, counts.waiting),
      item("alerts", S.nav.alerts, counts.alerts),
      item("computers", S.nav.computers),
      item("tickets", S.nav.tickets),
      item("updates", S.nav.updates),
      item("safety", S.nav.safety),
    ),
    countWords,
  );

  async function refreshCounts(): Promise<void> {
    void refreshBanner();
    try {
      // The API's own counts (`total`), asked with the smallest page: exact however long the lists are.
      const [pending, alerts] = await Promise.all([
        apiGet(`${clinicPath(session.clinicId, "actions")}?status=pending_approval&limit=1`).then(D.actions),
        openAlertCount(session.clinicId),
      ]);
      if (ended) return;
      const w = pending.total === null ? (pending.hasMore ? `${pending.rows.length}+` : String(pending.rows.length)) : String(pending.total);
      const a = alerts === null ? "?" : String(alerts);
      replace(counts.waiting, `(${w})`);
      replace(counts.alerts, `(${a})`);
      const words = `${S.nav.countWaiting(w)}. ${S.nav.countAlerts(a)}.`;
      // Said again only when it changed.
      if (countWords.textContent !== words) replace(countWords, words);
    } catch {
      // The counts are a convenience; each screen reports its own failures.
    }
  }

  /** The same read as Safety settings makes. A failed read leaves the banner as it was: the state is not guessed. */
  async function refreshBanner(): Promise<void> {
    try {
      const state = D.killSwitch(await apiGet(clinicPath(session.clinicId, "ai-kill-switch")));
      if (ended) return;
      const text = state.platformOn ? S.banner.platform : state.on ? S.banner.clinic : "";
      if (banner.textContent !== text) replace(banner, text);
      banner.hidden = text === "";
    } catch {
      // Safety settings reports its own failures.
    }
  }

  function make(route: Route): View {
    switch (route.name) {
      case "waiting":
        return waitingView(app);
      case "alerts":
        return alertsView(app);
      case "alert":
        return alertView(app, route.id);
      case "computers":
        return computersView(app);
      case "tickets":
        return ticketsView(app);
      case "ticket-new":
        return newTicketView(app);
      case "ticket":
        return ticketView(app, route.id);
      case "updates":
        return updatesView(app);
      case "safety":
        return safetyView(app);
    }
  }

  function show(): void {
    if (ended) return;
    const route = parseRoute(location.hash);
    // Whatever was in the address becomes one of the fixed routes.
    if (location.hash !== routeHash(route)) history.replaceState(null, "", routeHash(route));
    view = make(route);
    for (const i of items) {
      if (i.name === section(route)) i.button.setAttribute("aria-current", "page");
      else i.button.removeAttribute("aria-current");
    }
    replace(heading, view.title);
    replace(viewHost, view.el);
    document.title = `${view.title} · ${S.product}`;
    heading.focus();
  }

  const onHash = () => show();
  const timer = setInterval(() => {
    if (document.visibilityState !== "visible" || dialogOpen() || !hasToken()) return;
    void refreshCounts();
    void view?.refresh?.();
  }, REFRESH_MS);

  let idle: IdleTimer | null = null;
  const touch = () => idle?.touch();
  const inputs = ["keydown", "pointerdown", "wheel", "touchstart"] as const;

  const end = (message: string, byItself: boolean) => {
    if (ended) return;
    ended = true;
    if (byItself) resume = { owner: session.owner, route: parseRoute(location.hash) };
    else {
      // Signing out is the manager's own choice: nothing of theirs stays in this tab.
      resume = null;
      clearDrafts();
    }
    showSignIn(message);
  };
  stopSession = () => {
    ended = true;
    clearInterval(timer);
    idle?.stop();
    window.removeEventListener("hashchange", onHash);
    for (const name of inputs) window.removeEventListener(name, touch, true);
    setSignInEndedHandler(() => {});
    document.querySelectorAll("dialog[open]").forEach((d) => (d as HTMLDialogElement).close());
  };
  setSignInEndedHandler(() => end(S.signIn.ended, true));
  idle = startIdleTimer(() => end(S.signIn.idle, true), { now: () => Date.now(), setTimer: (fn, ms) => setTimeout(fn, ms), clearTimer: (t) => clearTimeout(t as number) });
  for (const name of inputs) window.addEventListener(name, touch, { capture: true, passive: true });
  window.addEventListener("hashchange", onHash);

  replace(
    root,
    h(
      "header",
      { class: "top" },
      h("p", { class: "brand" }, S.product),
      h(
        "p",
        { class: "clinic", region: "data", testid: "clinic-name" },
        session.clinicName === null ? "" : untrustedText(session.clinicName, 120),
        session.userName === null ? null : [h("span", { class: "sep", ariaHidden: true }, " · "), untrustedText(session.userName, 80)],
      ),
      h("p", { class: "tag dev" }, S.devSignIn),
      h("button", { type: "button", onClick: () => end(S.signIn.signedOut, false) }, S.signOut),
    ),
    banner,
    h("div", { class: "layout" }, nav, h("main", { id: "main" }, heading, viewHost)),
    live,
  );
  show();
  void refreshCounts();
}

showSignIn(null);

// The skip link is part of the page itself (it works with scripts off). With
// scripts on, its "#main" must not be read as a route: move focus instead.
document.querySelector(".skip")?.addEventListener("click", (e) => {
  e.preventDefault();
  document.querySelector<HTMLElement>("#main h1")?.focus();
});
