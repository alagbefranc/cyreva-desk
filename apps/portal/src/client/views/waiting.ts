/**
 * "Waiting for you": requests that do nothing until a manager decides, and
 * what became of the ones already decided.
 */
import { ApiError, apiGet, apiSend, clinicPath, errorMessage } from "../api.ts";
import * as D from "../decode.ts";
import { Untrusted, type ActionRow, type Page } from "../decode.ts";
import { dl, h, phraseText, replace, timeText, untrustedText, type Child } from "../dom.ts";
import { buildEcho, echoJson, echoParams, sameEcho, type Echo } from "../echo.ts";
import { hiddenCount, MAX_PAGES, readPages } from "../pages.ts";
import { CONSEQUENCES, REFUSE_EFFECTS, S, UNKNOWN_CONSEQUENCE } from "../strings.ts";
import { confirmDialog, droppedNote, messageBox, region, type App, type View } from "../ui.ts";

const W = S.waiting;
const has = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
const PENDING_PAGE = 100;
const DECIDED_PAGE = 10;

function paramList(params: [string, string][]): Child {
  if (params.length === 0) return W.noSettings;
  return h(
    "ul",
    { class: "params" },
    ...params.map(([name, value]) => h("li", { class: "mono" }, untrustedText(new Untrusted(name), 300), " = ", untrustedText(new Untrusted(value), 300))),
  );
}

/**
 * What approving would do, and no more than the system can do. Where the
 * API says nothing can carry the action out (`executable: false`) the
 * consequence is not promised at all: an approval records a decision. Where
 * the API does not say, the worst is assumed.
 */
export function consequence(row: Pick<ActionRow, "action" | "executable" | "supported">): { text: string; note: string | null; promised: boolean } {
  if (row.executable === false) return { text: W.notExecutable, note: null, promised: false };
  return {
    text: has(CONSEQUENCES, row.action) ? CONSEQUENCES[row.action]! : UNKNOWN_CONSEQUENCE,
    note: row.supported === false ? W.notSupported : null,
    promised: true,
  };
}

/** What refusing does: it closes the request, and the thing asked for does not happen. */
export function refuseText(action: string): string {
  return `${W.refuseLead} ${has(REFUSE_EFFECTS, action) ? REFUSE_EFFECTS[action]! : W.refuseDefault}`;
}

/**
 * What is asked, drawn from the echo object and the row it was built from:
 * the action in words with its code, the target's name and full id, and
 * every parameter verbatim. The card and the approval dialog both call this.
 * `consequences` is false in the dialog that refuses: what would happen on
 * approval is not put above "nothing will be done".
 */
export function echoView(echo: Echo, row: ActionRow, consequences = true): HTMLElement {
  const c = consequence(row);
  return h(
    "div",
    { class: "echo", testid: "echo" },
    h("p", { class: "echo-action" }, h("strong", {}, phraseText(row.actionPhrase)), " (", untrustedText(new Untrusted(echo.action), 80), ")"),
    dl([
      [
        [W.target, row.targetKind === null ? null : [": ", phraseText(row.targetKind)]],
        [row.targetName === null ? W.targetNameMissing : row.targetName],
      ],
      [W.targetId, h("span", { class: "mono" }, untrustedText(new Untrusted(echo.targetId), 600))],
      [W.settings, paramList(echoParams(echo))],
    ]),
    consequences ? h("p", { class: c.promised ? "consequence" : "consequence none", testid: "consequence" }, c.text) : null,
    consequences && c.note !== null ? h("p", { class: "notice warn", testid: "not-supported" }, c.note) : null,
  );
}

const nameOf = (row: ActionRow): string | null => (row.targetName === null ? null : row.targetName.text);

export function waitingView(app: App): View {
  const said = messageBox();
  const pendingPath = `${clinicPath(app.clinicId, "actions")}?status=pending_approval&limit=${PENDING_PAGE}`;
  const decidedPath = `${clinicPath(app.clinicId, "actions")}?status=decided&limit=${DECIDED_PAGE}`;
  // "Show older" adds a page; every load reads that many pages again from the first.
  let pendingPages = 1;
  let decidedPages = 1;

  // One decision at a time.
  let deciding = false;

  /** The request as it stands now, wherever in the list it is; undefined when it no longer waits. */
  async function findPending(id: string): Promise<ActionRow | undefined> {
    const page = await readPages(pendingPath, MAX_PAGES, D.actions, (rows) => rows.some((r) => r.id === id));
    return page.rows.find((r) => r.id === id && r.status === "pending_approval");
  }

  /** A card's buttons and its line of progress. */
  interface CardState {
    busy: (text: string) => void;
    idle: () => void;
  }

  async function decide(row: ActionRow, echo: Echo, verb: "approve" | "decline", state: CardState): Promise<void> {
    if (deciding) return;
    deciding = true;
    said.clear();
    const changed = verb === "approve" ? W.changed : W.changedRefuse;
    try {
      // Read the request again before asking: it must still be waiting, and still be what the card shows.
      state.busy(W.checking);
      app.announce(W.checking);
      const now = await findPending(row.id);
      if (now === undefined) {
        said.error(W.gone);
        await reload();
        return;
      }
      // The name is not part of what is sent, but it is what a person reads: a request whose
      // computer or person is now called something else is not the request the card showed.
      if (!sameEcho(buildEcho(now), echo) || nameOf(now) !== nameOf(row)) {
        said.error(changed);
        await reload();
        return;
      }
      state.idle();
      // The dialog is drawn from the row just read, not from the card.
      const promised = consequence(now).promised;
      const ok = await confirmDialog(
        verb === "approve"
          ? { title: W.approveTitle, body: echoView(echo, now), confirmLabel: W.approveConfirm, tick: promised ? W.understand : W.understandFinal, danger: true }
          : { title: W.refuseTitle, body: [echoView(echo, now, false), h("p", { testid: "refuse-effect" }, refuseText(echo.action))], confirmLabel: W.refuseConfirm },
      );
      if (!ok) return;
      // The same object that was just shown, as JSON. Sent once.
      state.busy(W.sending);
      app.announce(W.sending);
      const answer = D.approveResult(await apiSend("POST", clinicPath(app.clinicId, "actions", row.id, verb), echoJson(echo)));
      if (verb === "decline") said.ok(W.refused);
      // Whether anything was sent is the API's answer; failing that, what the row said.
      else said.ok((answer.executable ?? now.executable) === false ? W.approvedRecorded : W.approved);
      await reload();
    } catch (err) {
      if (err instanceof ApiError && err.kind === "signin") return;
      if (err instanceof ApiError && err.status === 409) {
        if (err.serverError === "approval does not match the stored request") said.error(changed);
        else if (err.serverError === "action is not waiting for approval") said.error(W.alreadyDecided);
        else if (err.serverError === "requester cannot approve their own request") said.error(W.ownRequest);
        else said.error(W.notAccepted);
      } else {
        // No definite answer: the decision may have gone through. Never "nothing was changed".
        said.error(err instanceof ApiError && err.kind === "unconfirmed" ? W.unconfirmed : errorMessage(err));
      }
      // Whatever went wrong, both lists are read again: what is on screen is then what the service holds.
      await reload();
    } finally {
      deciding = false;
      state.idle();
    }
  }

  function card(row: ActionRow): HTMLElement {
    const echo = buildEcho(row);
    const progress = h("p", { class: "busy-line", role: "status", testid: "card-busy" });
    progress.hidden = true;
    // While a decision is on its way the buttons do nothing and say so. They are
    // not `disabled`: a disabled button loses the keyboard focus the dialog gave back to it.
    const state: CardState = {
      busy: (text) => {
        for (const b of [refuse, approve]) b.setAttribute("aria-disabled", "true");
        el.setAttribute("aria-busy", "true");
        replace(progress, text);
        progress.hidden = false;
      },
      idle: () => {
        for (const b of [refuse, approve]) b.setAttribute("aria-disabled", "false");
        el.setAttribute("aria-busy", "false");
        replace(progress);
        progress.hidden = true;
      },
    };
    const approve = h("button", { type: "button", class: "danger", ariaDisabled: false, onClick: () => void decide(row, echo, "approve", state) }, W.approve);
    const refuse = h("button", { type: "button", ariaDisabled: false, onClick: () => void decide(row, echo, "decline", state) }, W.refuse);
    const el = h(
      "article",
      { class: "card approval", testid: "approval-card", key: row.id },
      h("h2", {}, W.cardHeading),
      echoView(echo, row),
      dl([
        [W.askedBy, phraseText(row.requestedBy)],
        [W.askedAt, timeText(row.createdAt)],
      ]),
      progress,
      h("div", { class: "buttons" }, refuse, approve),
    );
    return el;
  }

  /** "N more are not shown", with the way to reach them. */
  function more(page: Page<ActionRow>, note: (shown: number, total: number) => string, label: string, grow: () => Promise<void>): Child {
    const hidden = hiddenCount(page);
    if (!page.hasMore && (hidden === null || hidden === 0)) return null;
    let going = false;
    const button = h(
      "button",
      {
        type: "button",
        onClick: async () => {
          if (going) return;
          going = true;
          button.setAttribute("aria-disabled", "true");
          await grow();
          going = false;
          button.setAttribute("aria-disabled", "false");
        },
      },
      label,
    );
    return h(
      "div",
      { class: "notice warn more", testid: "more-note", key: "more" },
      h("p", {}, page.total === null ? S.alerts.hiddenUnknown : note(page.rows.length, page.total)),
      page.hasMore ? button : null,
    );
  }

  const pending = region(
    async () => {
      const page = await readPages(pendingPath, pendingPages, D.actions);
      return { ...page, rows: page.rows.filter((r) => r.status === "pending_approval") };
    },
    (page): Child => [
      droppedNote(page.dropped),
      page.rows.length === 0 && page.dropped === 0 ? h("p", { class: "empty" }, W.empty) : page.rows.map(card),
      more(page, W.moreNote, W.older, async () => {
        pendingPages += 1;
        await pending.load(true);
      }),
    ],
  );

  function decided(row: ActionRow): HTMLElement {
    const facts: [Child, Child][] = [
      [[W.target, row.targetKind === null ? null : [": ", phraseText(row.targetKind)]], row.targetName === null ? W.targetNameMissing : row.targetName],
      [W.settings, paramList(echoParams(buildEcho(row)))],
      [W.askedAt, timeText(row.createdAt)],
      // "Approved" is said only when an approval is on record.
      [W.managerDecision, row.decision === "approved" ? W.decisionApproved : row.decision === "declined" ? W.decisionDeclined : W.decisionNone],
      ...(row.decidedAt === null ? [] : [[W.decidedAt, timeText(row.decidedAt)] as [Child, Child]]),
      [W.decision, phraseText(row.statusPhrase)],
    ];
    if (row.executable === false) {
      // Nothing can carry this out: no word of delivery or of a computer.
      facts.push([W.delivery, W.cannotYet]);
    } else {
      facts.push([W.delivery, row.commandStatus === null ? W.noCommand : phraseText(row.commandStatus)]);
      // A request that sent nothing, or whose command was withdrawn, has no result to come.
      if (row.resultStatus !== null) facts.push([W.result, phraseText(row.resultStatus)]);
      else if (row.commandStatus !== null && row.status !== "cancelled" && row.status !== "declined") facts.push([W.result, W.noResultYet]);
      if (row.resultDetail !== null) facts.push([row.onComputer ? W.resultDetail : W.resultDetailOther, untrustedText(row.resultDetail, 2000)]);
    }
    return h(
      "article",
      { class: "card", testid: "decided-card", key: row.id },
      h("h3", {}, phraseText(row.actionPhrase), " (", untrustedText(new Untrusted(row.action), 80), ")"),
      dl(facts),
    );
  }

  const recent = region(
    // Asked of the API by status: every request that needed a manager's decision and no longer waits for one.
    () => readPages(decidedPath, decidedPages, D.actions),
    (page): Child => [
      droppedNote(page.dropped),
      page.rows.length === 0 && page.dropped === 0 ? h("p", { class: "empty" }, W.recentEmpty) : page.rows.map(decided),
      more(page, W.recentMore, W.recentOlder, async () => {
        decidedPages += 1;
        await recent.load(true);
      }),
    ],
  );

  async function reload(quiet = true): Promise<void> {
    await Promise.all([pending.load(quiet), recent.load(quiet)]);
    app.refreshCounts();
  }

  const el = h(
    "div",
    {},
    h("p", { class: "lead" }, W.lead),
    said.el,
    pending.el,
    h("h2", { class: "section-title" }, W.recentTitle),
    h("p", { class: "lead" }, W.recentLead),
    recent.el,
  );
  void pending.load();
  void recent.load();
  return {
    title: W.title,
    el,
    refresh: async () => {
      // Not underneath a decision that is on its way.
      if (deciding) return;
      await Promise.all([pending.auto(), recent.auto()]);
    },
  };
}
