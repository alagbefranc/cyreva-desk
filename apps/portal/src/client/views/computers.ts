/** Computers: what is enrolled, whether each is cut off, when it last reported, and what it reported about itself. */
import { apiGet, clinicPath } from "../api.ts";
import * as D from "../decode.ts";
import { dl, h, phraseText, timeText, untrustedText, type Child } from "../dom.ts";
import { S } from "../strings.ts";
import { droppedNote, region, type App, type View } from "../ui.ts";
import { isolatedState, silenceBadge } from "./alerts.ts";

const C = S.computers;

export function computersView(app: App): View {
  const list = region(
    async () => D.devices(await apiGet(clinicPath(app.clinicId, "devices"))),
    ({ rows: devices, dropped }): Child => {
      if (devices.length === 0 && dropped === 0) return h("p", { class: "empty" }, C.empty);
      return [
        droppedNote(dropped),
        h(
          "table",
          { class: "list" },
          h("caption", { class: "visually-hidden" }, C.title),
          h("thead", {}, h("tr", {}, ...[C.name, C.type, C.network, C.lastSeen, C.details].map((t) => h("th", { scope: "col" }, t)))),
          h(
            "tbody",
            {},
            ...devices.map((d) => {
              // A computer nobody has heard from is said to be silent, in words, before the time itself.
              const silent = silenceBadge(d.lastSeenAt);
              return h(
                "tr",
                { testid: "device-row", key: d.id },
                h("th", { scope: "row", label: C.name }, untrustedText(d.hostname, 200)),
                h("td", { label: C.type }, phraseText(d.platform)),
                h("td", { label: C.network }, isolatedState(d.isolated)),
                h("td", { label: C.lastSeen }, silent, silent === null || d.lastSeenAt === null ? null : h("span", { class: "seen-when" }, " ", timeText(d.lastSeenAt)), silent === null ? timeText(d.lastSeenAt) : null),
                h(
                  "td",
                  { label: C.details },
                  d.facts.length === 0
                    ? C.noFacts
                    : h(
                        "details",
                        {},
                        h("summary", {}, C.showDetails),
                        dl(d.facts.map(([name, value]) => [phraseText(name), untrustedText(value, 600)] as [Child, Child]), "facts small"),
                      ),
                ),
              );
            }),
          ),
        ),
      ];
    },
  );
  void list.load();
  return { title: C.title, el: h("div", {}, h("p", { class: "lead" }, C.lead), list.el), refresh: () => list.auto() };
}
