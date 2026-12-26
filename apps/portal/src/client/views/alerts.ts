/** Alerts: the ones that are not closed, and one alert with what was done about it. */
import { apiGet, clinicPath } from "../api.ts";
import * as D from "../decode.ts";
import type { Alert, Device, Phrase, Untrusted } from "../decode.ts";
import { dl, h, oneLine, phraseText, timeText, untrustedText, type Child } from "../dom.ts";
import { resultSoFar, resultWithoutRequest, wasApproved } from "../outcome.ts";
import { readPages } from "../pages.ts";
import { S } from "../strings.ts";
import { silence } from "../time.ts";
import { droppedNote, goButton, region, type App, type View } from "../ui.ts";
import { updateCard } from "./updates.ts";

const A = S.alerts;
const OPEN_STATUSES = ["open", "responding", "contained"] as const;
const PAGE = 100;
const SEVERITY_CLASS: Record<string, string> = { critical: "sev sev-critical", high: "sev sev-high", medium: "sev sev-medium", low: "sev sev-low" };
const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const rank = (a: Alert): number => (a.severity !== null && Object.prototype.hasOwnProperty.call(SEVERITY_RANK, a.severity) ? SEVERITY_RANK[a.severity]! : 4);

/** Severity as a word with a shape before it: never colour alone. */
export function severityBadge(a: Pick<Alert, "severity" | "severityPhrase">): HTMLElement {
  const cls = a.severity !== null && Object.prototype.hasOwnProperty.call(SEVERITY_CLASS, a.severity) ? SEVERITY_CLASS[a.severity]! : "sev";
  return h("span", { class: cls }, h("span", { class: "shape", ariaHidden: true }), phraseText(a.severityPhrase));
}

function where(a: Alert, names: Map<string, Untrusted>): Untrusted | string {
  if (a.deviceId !== null) return names.get(a.deviceId) ?? A.unknownDevice;
  if (a.accountId !== null) {
    const name = a.account.find(([k]) => k.text === "displayName")?.[1];
    return name !== undefined && name.text !== "" ? name : A.account;
  }
  return A.unknownDevice;
}

const deviceNames = (devices: Device[]) => new Map(devices.map((d) => [d.id, d.hostname]));
const words = (p: Phrase): string => (p.known ? p.text : S.notRecognised);

/** The most serious first, then the newest: the order the API gives each status, kept when the three are put together. */
export function bySeverityThenNewest(x: Alert, y: Alert): number {
  return rank(x) - rank(y) || (y.createdAt?.getTime() ?? 0) - (x.createdAt?.getTime() ?? 0) || (x.id < y.id ? -1 : x.id > y.id ? 1 : 0);
}

export interface OpenAlerts {
  alerts: Alert[];
  /** How many alerts are not closed in all, or null when the API did not say. */
  total: number | null;
  /** True when a status has more alerts than were read. */
  hasMore: boolean;
  dropped: number;
}

/**
 * Every alert that is not closed: one read per status and page, since the
 * API filters by one status at a time. The API orders each status by
 * severity and then by time, so what a page leaves out is the least serious
 * and oldest of that status, never a critical alert behind newer low ones.
 */
export async function openAlerts(clinicId: string, pages = 1): Promise<OpenAlerts> {
  const lists = await Promise.all(OPEN_STATUSES.map((s) => readPages(`${clinicPath(clinicId, "alerts")}?status=${s}&limit=${PAGE}`, pages, D.alerts)));
  const seen = new Set<string>();
  const alerts = lists
    .flatMap((l) => l.rows)
    .filter((a) => (seen.has(a.id) ? false : (seen.add(a.id), true)))
    .sort(bySeverityThenNewest);
  return {
    alerts,
    total: lists.every((l) => l.total !== null) ? lists.reduce((n, l) => n + (l.total ?? 0), 0) : null,
    hasMore: lists.some((l) => l.hasMore),
    dropped: lists.reduce((n, l) => n + l.dropped, 0),
  };
}

/** How many alerts are not closed: the API's own count, asked with the smallest page. Null when it did not say. */
export async function openAlertCount(clinicId: string): Promise<number | null> {
  const lists = await Promise.all(OPEN_STATUSES.map(async (s) => D.alerts(await apiGet(`${clinicPath(clinicId, "alerts")}?status=${s}&limit=1`))));
  return lists.every((l) => l.total !== null) ? lists.reduce((n, l) => n + (l.total ?? 0), 0) : null;
}

export function alertsView(app: App): View {
  let pages = 1;
  const list = region(
    async () => {
      const [open, devices] = await Promise.all([openAlerts(app.clinicId, pages), apiGet(clinicPath(app.clinicId, "devices")).then(D.devices)]);
      return { ...open, names: deviceNames(devices.rows) };
    },
    ({ alerts, total, hasMore, dropped, names }): Child => {
      if (alerts.length === 0 && dropped === 0 && !hasMore) return h("p", { class: "empty" }, A.empty);
      const hidden = total === null ? null : Math.max(total - alerts.length - dropped, 0);
      let going = false;
      const older = h(
        "button",
        {
          type: "button",
          onClick: async () => {
            if (going) return;
            going = true;
            older.setAttribute("aria-disabled", "true");
            pages += 1;
            await list.load(true);
            going = false;
            older.setAttribute("aria-disabled", "false");
          },
        },
        A.older,
      );
      return [
        droppedNote(dropped),
        h(
          "table",
          { class: "list" },
          h("caption", { class: "visually-hidden" }, A.title),
          h(
            "thead",
            {},
            h("tr", {}, ...[A.severity, A.what, A.where, A.status, A.when, ""].map((t) => h("th", { scope: "col" }, t === "" ? h("span", { class: "visually-hidden" }, A.open) : t))),
          ),
          h(
            "tbody",
            {},
            ...alerts.map((a) => {
              const place = where(a, names);
              // Every "Open" button says which alert it opens: a list of a hundred buttons all named "Open" tells a screen reader nothing.
              const label = A.openLabel(words(a.kind), oneLine(typeof place === "string" ? place : place.text).slice(0, 80));
              return h(
                "tr",
                { testid: "alert-row", key: a.id },
                h("td", { label: A.severity }, severityBadge(a)),
                h("th", { scope: "row", label: A.what }, phraseText(a.kind)),
                h("td", { label: A.where }, place),
                h("td", { label: A.status }, phraseText(a.statusPhrase)),
                h("td", { label: A.when }, timeText(a.createdAt)),
                h("td", {}, goButton(app, { name: "alert", id: a.id }, A.open, label)),
              );
            }),
          ),
        ),
        hasMore || (hidden !== null && hidden > 0)
          ? h(
              "div",
              { class: "notice warn more", testid: "more-note", key: "more" },
              h("p", {}, total === null ? A.hiddenUnknown : A.hiddenNote(alerts.length, total)),
              hasMore ? older : null,
            )
          : null,
      ];
    },
  );
  void list.load();
  return { title: A.title, el: h("div", {}, h("p", { class: "lead" }, A.lead), list.el), refresh: () => list.auto() };
}

function fields(rows: [Untrusted, Untrusted][]): Child {
  if (rows.length === 0) return h("p", {}, A.noDetail);
  // The names are the reporter's own words as much as the values are.
  return dl(rows.map(([k, v]) => [untrustedText(k, 100), untrustedText(v, 2000)] as [Child, Child]), "facts reported");
}

export function alertView(app: App, id: string): View {
  const detail = region(
    async () => {
      const [one, devices, updates] = await Promise.all([
        apiGet(clinicPath(app.clinicId, "alerts", id)).then(D.alertDetail),
        apiGet(clinicPath(app.clinicId, "devices")).then(D.devices),
        apiGet(clinicPath(app.clinicId, "manager-updates")).then(D.updates),
      ]);
      const notice = updates.rows.find((u) => u.kind === "incident_notice" && u.alertId === id) ?? null;
      const device = devices.rows.find((d) => d.id === one.alert.deviceId) ?? null;
      return { ...one, names: deviceNames(devices.rows), lastSeenAt: device === null ? undefined : device.lastSeenAt, notice };
    },
    ({ alert: a, action, names, lastSeenAt, notice }): Child => {
      const r = a.response;
      const done: [Child, Child][] = [];
      // First what has actually happened, and how the computer is now. A decision to act is not an action.
      const soFar = action !== null ? resultSoFar(action) : resultWithoutRequest(r?.outcomeCode ?? null, r?.resultCode ?? null);
      if (soFar !== null) done.push([A.resultFirst, h("strong", { testid: "result-so-far" }, soFar)]);
      if (action !== null && action.resultDetail !== null) done.push([action.onComputer ? A.resultDetail : S.waiting.resultDetailOther, untrustedText(action.resultDetail, 2000)]);
      if (a.deviceIsolated !== null) done.push([A.deviceNow, deviceState(a.deviceIsolated, lastSeenAt)]);
      // Then how it came about: what was decided, why, and where the request is.
      if (r !== null) {
        done.push([A.decisionLine, [phraseText(r.outcome), r.respondedAt === null ? null : [" (", timeText(r.respondedAt), ")"]]]);
        if (r.reason !== null) done.push([A.reason, untrustedText(r.reason, 600)]);
      }
      if (action !== null) {
        done.push([A.request, [phraseText(action.action), " (", action.actionCode, "), ", phraseText(action.requestedBy)]]);
        // "Approved" only when an approval is on record: an automatic action was sent on, not approved.
        done.push([A.becameOf, [wasApproved(action) ? `${A.approvedFirst} ` : null, phraseText(action.status)]]);
        done.push([S.waiting.delivery, action.commandStatus === null ? S.waiting.noCommand : phraseText(action.commandStatus)]);
      }
      return [
        h(
          "section",
          { class: "card" },
          h("h2", {}, phraseText(a.kind)),
          dl([
            [A.severity, [severityBadge(a), " ", phraseText(a.severityAdvice)]],
            [A.status, phraseText(a.statusPhrase)],
            [A.where, [where(a, names), a.isAdmin ? ` ${A.adminAccount}` : null]],
            [A.raised, timeText(a.createdAt)],
            [A.lastReported, [timeText(a.lastReportedAt), ". ", A.reportCount(a.reportCount)]],
            ...(a.escalation === null ? [] : [[A.escalation, phraseText(a.escalation)] as [Child, Child]]),
          ]),
        ),
        h(
          "section",
          { class: "card" },
          h("h2", {}, A.reported),
          h("p", { class: "hint" }, A.reportedHelp),
          a.account.length > 0 ? fields(a.account) : null,
          fields(a.detail),
          a.lastDetail === null ? null : [h("h3", {}, A.latestReport), fields(a.lastDetail)],
        ),
        h("section", { class: "card", testid: "what-was-done" }, h("h2", {}, A.whatWasDone), done.length === 0 ? h("p", {}, A.nothingDoneYet) : dl(done)),
        a.resolution === null
          ? null
          : h(
              "section",
              { class: "card" },
              h("h2", {}, A.resolution),
              dl([
                [A.status, [phraseText(a.statusPhrase), " (", timeText(a.resolution.at), ")"]],
                ...(a.resolution.reason === null || a.resolution.reason.text === ""
                  ? []
                  : [[A.resolvedReason, untrustedText(a.resolution.reason, 2000)] as [Child, Child]]),
              ]),
            ),
        h("section", {}, h("h2", { class: "section-title" }, A.notice), notice === null ? h("p", { class: "empty" }, A.noNotice) : updateCard(app, notice, false)),
      ];
    },
  );
  void detail.load();
  return {
    title: A.detailTitle,
    el: h("div", {}, h("p", {}, goButton(app, { name: "alerts" }, S.back)), detail.el),
    refresh: () => detail.auto(),
  };
}

/**
 * Whether Cyreva Desk has cut a computer off, in words with a shape: never
 * colour alone. "Not cut off" is not an all-clear and is not drawn as one:
 * it says only what Cyreva Desk has done, not how the computer is.
 */
export function isolatedState(isolated: boolean): HTMLElement {
  return h(
    "span",
    { class: isolated ? "net net-cut" : "net net-plain" },
    h("span", { class: "shape", ariaHidden: true }),
    isolated ? S.computers.isolated : S.computers.notCutOff,
  );
}

/** "Has never reported" or "Not heard from for N days", or nothing for a computer that has reported lately. */
export function silenceBadge(lastSeenAt: Date | null): HTMLElement | null {
  const s = silence(lastSeenAt);
  if (s === null) return null;
  return h(
    "span",
    { class: "seen seen-silent", testid: "silent" },
    h("span", { class: "shape", ariaHidden: true }),
    s.kind === "never" ? S.computers.neverReported : S.computers.silentFor(s.days),
  );
}

/** A computer's state in an alert: cut off or not, and whether it has gone silent. `lastSeenAt` undefined: the computer is no longer listed. */
function deviceState(isolated: boolean, lastSeenAt: Date | null | undefined): Child {
  const silent = lastSeenAt === undefined ? null : silenceBadge(lastSeenAt);
  return [isolatedState(isolated), silent === null ? null : [h("span", { ariaHidden: true }, " · "), silent]];
}
