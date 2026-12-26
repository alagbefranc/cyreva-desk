/** Safety settings: the kill switch, the AI assistant's state, and what a cut-off computer may still reach. */
import { ApiError, apiGet, apiSend, clinicPath, errorMessage, pause } from "../api.ts";
import { ALLOW_MAX_ENTRIES, allowListChange, badEntryLine, parseAllowList } from "../allowlist.ts";
import * as D from "../decode.ts";
import { Untrusted } from "../decode.ts";
import { h, newId, phraseText, replace, timeText, untrustedText, type Child } from "../dom.ts";
import { S } from "../strings.ts";
import { confirmDialog, messageBox, region, type App, type View } from "../ui.ts";

const F = S.safety;
/** The first PUT and at most three repeats of it, as the API asks while its clean-up is pending. */
const CLEANUP_REPEATS = 3;

export function safetyView(app: App): View {
  const switchPath = clinicPath(app.clinicId, "ai-kill-switch");
  const listPath = clinicPath(app.clinicId, "isolation-allow-list");
  const switchSaid = messageBox();
  const listSaid = messageBox();

  let cleanupLeft = false;
  // True while stop() or allow() reads the switch again themselves: their own message stays.
  let ownMessage = false;
  /** A write that got no definite answer never says "nothing was changed": it says nobody knows, and the state is read again. */
  const switchFailure = (err: unknown) => {
    if (err instanceof ApiError && err.kind === "signin") return;
    switchSaid.error(err instanceof ApiError && err.kind === "unconfirmed" ? F.switchUnconfirmed : errorMessage(err));
  };
  async function rereadSwitch(): Promise<void> {
    ownMessage = true;
    try {
      await killSwitch.load(true);
    } finally {
      ownMessage = false;
    }
    // The banner in the shell says the same thing on every screen.
    app.refreshCounts();
  }

  async function stop(button: HTMLButtonElement): Promise<void> {
    // One click, no question: stopping is always safe.
    button.disabled = true;
    cleanupLeft = false;
    switchSaid.ok(F.stopping);
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          const done = D.killSwitchResult(await apiSend("PUT", switchPath, JSON.stringify({ on: true })));
          switchSaid.ok(F.stoppedDone(done.cancelled));
          break;
        } catch (err) {
          // "The switch is on; the clean-up is still to come; send it again": the one write that is repeated.
          const pending = err instanceof ApiError && err.kind === "busy" && D.killSwitchResult(err.body).cancelPending && D.killSwitchResult(err.body).on === true;
          if (!pending) throw err;
          if (attempt >= CLEANUP_REPEATS) {
            cleanupLeft = true;
            switchSaid.error(F.cleanupLeft);
            break;
          }
          switchSaid.ok(F.cleanup);
          await pause(1000);
        }
      }
    } catch (err) {
      switchFailure(err);
    }
    await rereadSwitch();
  }

  async function allow(): Promise<void> {
    switchSaid.clear();
    if (!(await confirmDialog({ title: F.allowTitle, body: h("p", {}, F.allowBody), confirmLabel: F.allowConfirm }))) return;
    try {
      await apiSend("PUT", switchPath, JSON.stringify({ on: false }));
      switchSaid.ok(F.allowedDone);
    } catch (err) {
      switchFailure(err);
    }
    await rereadSwitch();
  }

  const killSwitch = region(
    async () => {
      const [state, operator] = await Promise.all([apiGet(switchPath).then(D.killSwitch), apiGet(clinicPath(app.clinicId, "ai-operator")).then(D.operatorState)]);
      // A failure message from before is no longer true once the state has been read again (a Refresh, the automatic one).
      if (!ownMessage) switchSaid.clearError();
      return { state, operator };
    },
    ({ state, operator }): Child => {
      const stopped = state.on || state.platformOn;
      const stopButton = h("button", { type: "button", class: "danger big", onClick: () => void stop(stopButton) }, F.stopNow);
      return [
        h(
          "p",
          { class: stopped ? "switch-state stopped" : "switch-state allowed", testid: "switch-state", role: "status" },
          h("span", { class: "shape", ariaHidden: true }),
          stopped ? F.stopped : F.allowed,
        ),
        state.platformOn ? h("p", { class: "notice warn" }, F.platformPaused) : null,
        state.on
          ? h(
              "div",
              { class: "buttons start" },
              state.platformOn ? null : h("button", { type: "button", onClick: () => void allow() }, F.allowAgain),
              // Only when a clean-up was left unfinished: sending the stop again finishes it.
              cleanupLeft ? stopButton : null,
            )
          : h("div", { class: "buttons start" }, stopButton),
        h("h3", {}, F.operatorTitle),
        h(
          "p",
          { testid: "operator-state" },
          operator.enabled ? [F.operatorOn, operator.enabledAt === null ? "." : [` ${F.operatorSince} `, timeText(operator.enabledAt), "."]] : F.operatorOff,
          " ",
          F.operatorHelp,
        ),
      ];
    },
  );
  // The allow-list: shown, edited one entry per line, reviewed, then saved.
  const editorId = newId("allow");
  const editorArea = h("div", {});
  const entryList = (entries: readonly string[]) => h("ul", { class: "entries" }, ...entries.map((e) => h("li", { class: "mono" }, untrustedText(new Untrusted(e), 300))));

  // True while the editor is on screen: the list is not read again underneath it by the automatic refresh.
  let editing = false;
  const closeEditor = () => {
    editing = false;
    replace(editorArea);
  };
  const readList = async () => D.allowList(await apiGet(listPath));

  /**
   * The editor. Someone else (a technician, another manager) can change the
   * list while it is open. So the list is read again when "Review changes"
   * is pressed and once more before the save, the review compares with what
   * was just read, and the save says which version it was based on: the API
   * refuses it (409) if the list has changed since. In each case the page
   * stops, says so, shows the current list and keeps what was typed.
   */
  function showEditor(current: D.AllowList): void {
    listSaid.clear();
    editing = true;
    // What the review compares with and the save is based on.
    let base = current;
    const area = h("textarea", { id: editorId, rows: 8, spellcheck: false, value: current.allow.join("\n") });
    const review = h("div", {});
    const reviewButton = h("button", { type: "submit" }, F.review);

    /** The list is not what the editor was working from: stop, show the current one, keep the text. */
    async function stopChanged(latest: D.AllowList | null): Promise<void> {
      replace(review);
      try {
        base = latest ?? (await readList());
      } catch {
        // The next "Review changes" reads it again.
      }
      listSaid.error(F.listChanged);
      await allowList.load(true);
      area.focus();
    }
    const failed = (err: unknown) => {
      if (!(err instanceof ApiError && err.kind === "signin")) listSaid.error(errorMessage(err));
    };

    const form = h(
      "form",
      {
        class: "form",
        onSubmit: async (e) => {
          e.preventDefault();
          if (reviewButton.disabled) return;
          listSaid.clear();
          const parsed = parseAllowList(area.value);
          if (parsed.entries.length > ALLOW_MAX_ENTRIES || parsed.sent.length > ALLOW_MAX_ENTRIES) {
            listSaid.error(F.tooMany);
            area.focus();
            return;
          }
          // Read the list again: the review must compare with what is stored now.
          reviewButton.disabled = true;
          app.announce(F.reading);
          let latest: D.AllowList;
          try {
            latest = await readList();
          } catch (err) {
            failed(err);
            replace(review);
            return;
          } finally {
            reviewButton.disabled = false;
          }
          if (latest.version !== base.version) return stopChanged(latest);
          base = latest;
          const reviewed = base;
          const change = allowListChange(reviewed.allow, parsed.entries);
          const unchanged = reviewed.set && change.added.length === 0 && change.removed.length === 0;
          const save = h(
            "button",
            {
              type: "button",
              class: "primary",
              onClick: async () => {
                if (save.disabled) return;
                save.disabled = true;
                replace(save, F.saving);
                try {
                  // Once more before the save, so that a change made since the review stops here, with nothing sent.
                  const now = await readList();
                  if (now.version !== reviewed.version) return await stopChanged(now);
                  // And the save itself says what it was based on: the API refuses it if the list changed in between.
                  await apiSend("PUT", listPath, JSON.stringify({ allow: parsed.sent, basedOnVersion: reviewed.version }));
                  closeEditor();
                  listSaid.ok(F.saved);
                  await allowList.load(true);
                } catch (err) {
                  if (err instanceof ApiError && err.status === 409) return await stopChanged(null);
                  const line = err instanceof ApiError && err.status === 400 ? badEntryLine(err.serverError, parsed) : null;
                  if (line !== null) listSaid.error(F.badLine(line));
                  else if (err instanceof ApiError && err.status === 400) listSaid.error(F.tooLong);
                  else if (err instanceof ApiError && err.kind === "unconfirmed") {
                    // Nobody knows whether it was saved: read the list again and let the manager look.
                    listSaid.error(F.listUnconfirmed);
                    await allowList.load(true);
                    base = allowList.data() ?? base;
                  } else failed(err);
                  replace(review);
                  area.focus();
                }
              },
            },
            F.save,
          );
          replace(
            review,
            h(
              "section",
              { class: "card review", testid: "allow-review" },
              h("h3", { tabIndex: -1 }, F.reviewTitle),
              unchanged ? h("p", {}, F.noChange) : null,
              h("h3", { class: "small" }, F.added),
              change.added.length === 0 ? h("p", {}, F.nothingAdded) : entryList(change.added),
              h("h3", { class: "small" }, F.removed),
              change.removed.length === 0 ? h("p", {}, F.nothingRemoved) : entryList(change.removed),
              parsed.entries.length === 0 ? h("p", { class: "notice error", role: "alert" }, F.emptyWarning) : null,
              !reviewed.set ? h("p", { class: "notice warn" }, F.firstSetNote) : null,
              h("div", { class: "buttons" }, save),
            ),
          );
          review.querySelector("h3")?.focus();
        },
      },
      h("div", { class: "field" }, h("label", { for: editorId }, F.editorLabel), area),
      h(
        "div",
        { class: "buttons start" },
        reviewButton,
        h("button", { type: "button", onClick: () => (closeEditor(), listSaid.clear()) }, S.cancel),
      ),
      review,
    );
    replace(editorArea, form);
    area.focus();
  }

  const allowList = region(
    readList,
    (list): Child => [
      !list.set
        ? h("p", { class: "notice warn", testid: "allow-state" }, F.notSet)
        : list.allow.length === 0
          ? h("p", { class: "notice warn", testid: "allow-state" }, F.emptyList)
          : h("div", { testid: "allow-state" }, entryList(list.allow)),
      // "Last set today 06:24, 8 minutes ago, by a Cyreva technician."
      list.set && list.setBy !== null ? h("p", { class: "meta", testid: "allow-set" }, F.lastSet, " ", timeText(list.setAt), ", ", F.lastSetBy, " ", phraseText(list.setBy), ".") : null,
      h("p", {}, h("button", { type: "button", onClick: () => showEditor(list) }, F.edit)),
    ],
  );

  void killSwitch.load();
  void allowList.load();
  return {
    title: F.title,
    el: h(
      "div",
      {},
      h("section", { class: "card" }, h("h2", {}, F.switchTitle), h("p", { class: "lead" }, F.switchLead), switchSaid.el, killSwitch.el),
      h("section", { class: "card" }, h("h2", {}, F.allowTitleList), h("p", { class: "lead" }, F.allowLead), listSaid.el, allowList.el, editorArea),
    ),
    // The list is not read again underneath an open editor: the editor reads it itself, at the review and before the save.
    refresh: async () => {
      await Promise.all([killSwitch.auto(), editing ? Promise.resolve() : allowList.auto()]);
    },
  };
}
