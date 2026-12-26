/** Updates: incident notices and daily summaries. */
import { apiGet, clinicPath } from "../api.ts";
import * as D from "../decode.ts";
import type { Update } from "../decode.ts";
import { aiBlock, dl, h, phraseText, timeText, untrustedText, type Child } from "../dom.ts";
import { S } from "../strings.ts";
import { droppedNote, goButton, region, type App, type View } from "../ui.ts";

const U = S.updates;

/**
 * One update. What the platform recorded and what a model wrote are kept
 * apart: the model's words are always inside the labelled block.
 */
export function updateCard(app: App, u: Update, linkToAlert = true): HTMLElement {
  if (u.kind === "daily_brief") {
    return h(
      "article",
      { class: "card", testid: "update-card", key: u.id },
      h("h2", {}, U.brief),
      h("p", { class: "meta" }, timeText(u.createdAt)),
      h("h3", {}, U.summary),
      h("ul", {}, ...u.summary.map((s) => h("li", {}, untrustedText(s, 600)))),
      h("h3", {}, U.waitingOnYou),
      h("ul", {}, ...u.waitingOnManager.map((s) => h("li", {}, untrustedText(s, 600)))),
    );
  }
  if (u.kind === "other") {
    return h("article", { class: "card", testid: "update-card", key: u.id }, h("h2", {}, U.unknownKind), h("p", { class: "meta" }, timeText(u.createdAt)), h("p", {}, S.notRecognised, " (", u.rawKind, ")"));
  }
  const facts: [Child, Child][] = [
    [U.severity, phraseText(u.severity)],
    [U.alertStatus, phraseText(u.alertStatus)],
    [U.about, phraseText(u.about)],
  ];
  if (u.action === null) {
    facts.push([U.actionTaken, U.noAction]);
  } else {
    facts.push([U.actionTaken, [phraseText(u.action.action), " (", u.action.actionCode, ")"]]);
    facts.push([U.requestedBy, phraseText(u.action.requestedBy)]);
    facts.push([U.decision, phraseText(u.action.decision)]);
    facts.push([U.actionStatus, phraseText(u.action.status)]);
  }
  return h(
    "article",
    { class: "card", testid: "update-card", key: u.id },
    h("h2", {}, U.notice, ": ", phraseText(u.alertKind)),
    h("p", { class: "meta" }, timeText(u.createdAt)),
    h("h3", {}, U.facts),
    dl(facts),
    u.action?.waitingForAPerson ? h("p", { class: "notice warn" }, U.needsPerson) : null,
    u.body === null
      ? h("p", { class: "notice", testid: "no-assessment" }, U.noAssessment, u.notAssessedBecause === null ? null : [" ", phraseText(u.notAssessedBecause)])
      : aiBlock(
          dl([
            [U.assessment, phraseText(u.body.assessment)],
            [U.whatHappened, u.body.whatHappened],
            [U.shouldDo, u.body.managerShouldDo],
            ...(u.body.managerActionNeeded === null ? [] : [[U.actionNeeded, u.body.managerActionNeeded ? S.yes : S.no] as [Child, Child]]),
          ]),
        ),
    linkToAlert && u.alertId !== null ? h("p", {}, goButton(app, { name: "alert", id: u.alertId }, U.viewAlert)) : null,
  );
}

export function updatesView(app: App): View {
  const list = region(
    async () => D.updates(await apiGet(clinicPath(app.clinicId, "manager-updates"))),
    ({ rows, dropped }): Child => [droppedNote(dropped), rows.length === 0 && dropped === 0 ? h("p", { class: "empty" }, U.empty) : rows.map((u) => updateCard(app, u))],
  );
  void list.load();
  return { title: U.title, el: h("div", {}, h("p", { class: "lead" }, U.lead), list.el), refresh: () => list.auto() };
}
