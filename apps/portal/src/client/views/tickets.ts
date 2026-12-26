/** Help requests: the list, a new request, and one request with its conversation. */
import { ApiError, apiGet, apiSend, clinicPath, errorMessage } from "../api.ts";
import * as D from "../decode.ts";
import { ModelWritten, type Message, type Ticket } from "../decode.ts";
import { aiBlock, CLAMP_BLOCK, dl, h, newId, phraseText, replace, timeText, untrustedText, type Child } from "../dom.ts";
import { clearDrafts, readTicketDraft, saveTicketDraft } from "../draft.ts";
import { S, TICKET_CATEGORIES, TICKET_PRIORITIES } from "../strings.ts";
import { BODY_MAX_BYTES, bodyProblem, normalBody, SUBJECT_MAX_CHARS, subjectProblem } from "../text.ts";
import { droppedNote, goButton, messageBox, region, type App, type View } from "../ui.ts";

const K = S.tickets;
const PAGE = 50;

export function ticketsView(app: App): View {
  // Older pages, once asked for, stay on screen; a refresh reads the first page again.
  let older: Ticket[] = [];
  let noMore = false;
  const said = messageBox();

  const row = (t: Ticket) =>
    h(
      "tr",
      { testid: "ticket-row", key: t.id },
      h("td", { label: K.number }, String(t.number)),
      h("th", { scope: "row", label: K.subject }, untrustedText(t.subject, 200), t.securityFlag ? h("span", { class: "tag" }, K.securityFlag) : null),
      h("td", { label: K.status }, phraseText(t.status)),
      h("td", { label: K.priority }, phraseText(t.priority)),
      h("td", { label: K.opened }, timeText(t.createdAt)),
      h("td", {}, goButton(app, { name: "ticket", id: t.id }, K.openTicket, `${K.openTicket} ${K.detailTitle(t.number)}`)),
    );

  const list = region(
    async () => D.tickets(await apiGet(`${clinicPath(app.clinicId, "tickets")}?limit=${PAGE}`)),
    ({ rows: first, dropped }): Child => {
      const firstIds = new Set(first.map((t) => t.id));
      const all = [...first, ...older.filter((t) => !firstIds.has(t.id))];
      if (all.length === 0) return [droppedNote(dropped), dropped > 0 ? null : h("p", { class: "empty" }, K.empty)];
      const last = all[all.length - 1]!;
      const more = h(
        "button",
        {
          type: "button",
          onClick: async () => {
            more.disabled = true;
            said.clear();
            try {
              const next = D.tickets(await apiGet(`${clinicPath(app.clinicId, "tickets")}?limit=${PAGE}&beforeNumber=${last.number}`)).rows;
              if (next.length === 0) noMore = true;
              older = [...older, ...next];
              // The older pages are kept beside the data: draw the list again with them.
              list.redraw();
            } catch (err) {
              if (!(err instanceof ApiError && err.kind === "signin")) said.error(errorMessage(err));
              more.disabled = false;
            }
          },
        },
        K.older,
      );
      return [
        droppedNote(dropped),
        h(
          "table",
          { class: "list" },
          h("caption", { class: "visually-hidden" }, K.title),
          h(
            "thead",
            {},
            h("tr", {}, ...[K.number, K.subject, K.status, K.priority, K.opened, ""].map((t) => h("th", { scope: "col" }, t === "" ? h("span", { class: "visually-hidden" }, K.openTicket) : t))),
          ),
          h("tbody", {}, ...all.map(row)),
        ),
        noMore ? h("p", { class: "hint" }, K.noOlder) : all.length >= PAGE ? h("p", { key: "more" }, more) : null,
      ];
    },
  );
  void list.load();
  return {
    title: K.title,
    el: h(
      "div",
      {},
      h("p", { class: "lead" }, K.lead),
      h("p", {}, h("button", { type: "button", class: "primary", onClick: () => app.go({ name: "ticket-new" }) }, K.newButton)),
      said.el,
      list.el,
    ),
    refresh: () => list.auto(),
  };
}

function options(table: Readonly<Record<string, string>>): HTMLOptionElement[] {
  return Object.keys(table).map((value) => h("option", { value }, table[value]!));
}

export function newTicketView(app: App): View {
  const said = messageBox();
  const ids = { subject: newId("subject"), details: newId("details"), category: newId("category"), priority: newId("priority"), device: newId("device") };
  const subject = h("input", { type: "text", id: ids.subject, maxLength: SUBJECT_MAX_CHARS, required: true, autocomplete: "off" });
  const details = h("textarea", { id: ids.details, rows: 8, maxLength: BODY_MAX_BYTES });
  const category = h("select", { id: ids.category, value: "it_support" }, ...options(TICKET_CATEGORIES));
  const priority = h("select", { id: ids.priority, value: "normal" }, ...options(TICKET_PRIORITIES));
  const device = h("select", { id: ids.device }, h("option", { value: "" }, K.noDevice));
  const send = h("button", { type: "submit", class: "primary" }, K.send);

  // What was typed here before and not sent (a sign-in that ended in the middle of writing) is put back.
  const draft = readTicketDraft();
  if (draft !== null) {
    subject.value = draft.subject;
    details.value = draft.details;
    if (Object.prototype.hasOwnProperty.call(TICKET_CATEGORIES, draft.category)) category.value = draft.category;
    if (Object.prototype.hasOwnProperty.call(TICKET_PRIORITIES, draft.priority)) priority.value = draft.priority;
  }
  const keep = () => saveTicketDraft({ subject: subject.value, details: details.value, category: category.value, priority: priority.value, device: device.value });

  // The clinic's computers, to choose from. The form works without them.
  apiGet(clinicPath(app.clinicId, "devices"))
    .then(D.devices)
    .then((devices) => {
      for (const d of devices.rows) {
        const o = h("option", { value: d.id });
        // An option holds text only; the hostname goes in as text, on one line.
        o.textContent = d.hostname.text.replace(/\s+/g, " ").slice(0, 100);
        device.appendChild(o);
      }
      if (draft !== null && devices.rows.some((d) => d.id === draft.device)) device.value = draft.device;
    })
    .catch(() => {});

  /** After a send with no definite answer: is a request with this subject, opened by a manager just now, in the list? */
  async function findSent(s: string, since: number): Promise<string | null> {
    try {
      const { rows } = D.tickets(await apiGet(`${clinicPath(app.clinicId, "tickets")}?limit=${PAGE}`));
      const made = rows.find((t) => t.subject.text === s && t.createdAt !== null && t.createdAt.getTime() >= since - 5000);
      return made === undefined ? null : made.id;
    } catch {
      return null;
    }
  }

  const form = h(
    "form",
    {
      class: "card form",
      onInput: keep,
      onChange: keep,
      onSubmit: async (e) => {
        e.preventDefault();
        if (send.disabled) return;
        said.clear();
        keep();
        const started = Date.now();
        const s = subject.value.trim();
        const body = normalBody(details.value);
        const problem = subjectProblem(s) ?? bodyProblem(body);
        if (problem !== null) {
          said.error(problem);
          (subjectProblem(s) !== null ? subject : details).focus();
          return;
        }
        send.disabled = true;
        replace(send, K.sending);
        try {
          const made = D.createdTicket(
            await apiSend(
              "POST",
              clinicPath(app.clinicId, "tickets"),
              JSON.stringify({
                subject: s,
                ...(body === "" ? {} : { details: body }),
                category: category.value,
                priority: priority.value,
                ...(D.isUuid(device.value) ? { deviceId: device.value } : {}),
              }),
            ),
          );
          clearDrafts();
          app.announce(K.created);
          app.go({ name: "ticket", id: made.id });
        } catch (err) {
          if (err instanceof ApiError && err.kind === "invalid") said.error(K.badCharacters);
          else if (err instanceof ApiError && err.kind === "unconfirmed") {
            // No definite answer: the request may have been made. Look for it before a second one can be sent.
            const found = await findSent(s, started);
            if (found !== null) {
              clearDrafts();
              app.announce(K.foundAfterAll);
              app.go({ name: "ticket", id: found });
              return;
            }
            said.error(K.unconfirmedNew);
          } else if (!(err instanceof ApiError && err.kind === "signin")) said.error(errorMessage(err));
          send.disabled = false;
          replace(send, K.send);
        }
      },
    },
    h("p", { class: "hint" }, K.newLead),
    draft === null ? null : h("p", { class: "notice", role: "status", testid: "draft-kept" }, K.draftKept),
    h("div", { class: "field" }, h("label", { for: ids.subject }, K.subjectLabel), subject),
    h("div", { class: "field" }, h("label", { for: ids.details }, K.detailsLabel), details),
    h("div", { class: "field" }, h("label", { for: ids.category }, K.categoryLabel), category),
    h("div", { class: "field" }, h("label", { for: ids.priority }, K.priorityLabel), priority),
    h("div", { class: "field" }, h("label", { for: ids.device }, K.deviceLabel), device),
    said.el,
    h("div", { class: "buttons" }, h("button", { type: "button", onClick: () => (clearDrafts(), app.go({ name: "tickets" })) }, S.cancel), send),
  );
  return { title: K.newTitle, el: h("div", {}, form) };
}

function messageCard(m: Message): HTMLElement {
  const head = h("p", { class: "meta" }, h("strong", {}, phraseText(m.author)), " · ", timeText(m.createdAt));
  // A message of the AI assistant's is model-written: inside the labelled block, always.
  if (m.body instanceof ModelWritten) return h("li", { class: "message", testid: "message" }, head, aiBlock(h("p", { class: "message-body" }, m.body)));
  // The one place a writer's own line breaks are kept: the body of a message.
  return h("li", { class: "message", testid: "message" }, head, h("p", { class: "message-body" }, untrustedText(m.body, CLAMP_BLOCK, true)));
}

export function ticketView(app: App, id: string): View {
  const said = messageBox();
  const heading = h("h2", {});
  const thread = region(
    async () => D.ticketDetail(await apiGet(clinicPath(app.clinicId, "tickets", id))),
    ({ ticket: t, messages, moreMessages }): Child => {
      replace(heading, K.detailTitle(t.number), ": ", untrustedText(t.subject, 200));
      return [
        dl([
          [K.status, phraseText(t.status)],
          [K.priority, phraseText(t.priority)],
          [K.about, [phraseText(t.category), t.securityFlag ? ` · ${K.securityFlag}` : null]],
          [K.openedVia, [phraseText(t.openedVia), ", ", timeText(t.createdAt)]],
        ]),
        h("h3", {}, K.conversation),
        messages.length === 0 ? h("p", { class: "empty" }, K.noMessages) : h("ol", { class: "thread" }, ...messages.map(messageCard)),
        moreMessages ? h("p", { class: "notice warn" }, K.moreMessages) : null,
      ];
    },
  );
  const replyId = newId("reply");
  const reply = h("textarea", { id: replyId, rows: 5, maxLength: BODY_MAX_BYTES });
  const send = h("button", { type: "submit", class: "primary" }, K.reply);
  const form = h(
    "form",
    {
      class: "card form",
      onSubmit: async (e) => {
        e.preventDefault();
        said.clear();
        const body = normalBody(reply.value);
        if (body.trim() === "") {
          said.error(K.replyMissing);
          reply.focus();
          return;
        }
        const problem = bodyProblem(body);
        if (problem !== null) {
          said.error(problem);
          reply.focus();
          return;
        }
        send.disabled = true;
        try {
          await apiSend("POST", clinicPath(app.clinicId, "tickets", id, "messages"), JSON.stringify({ body }));
          reply.value = "";
          said.ok(K.replied);
          await thread.load(true);
        } catch (err) {
          if (err instanceof ApiError && err.kind === "invalid") said.error(K.badCharacters);
          else if (err instanceof ApiError && err.kind === "unconfirmed") {
            // The reply may have arrived: the conversation is read again and the text is kept.
            said.error(K.unconfirmedReply);
            await thread.load(true);
          } else if (!(err instanceof ApiError && err.kind === "signin")) said.error(errorMessage(err));
        } finally {
          send.disabled = false;
        }
      },
    },
    h("div", { class: "field" }, h("label", { for: replyId }, K.replyLabel), reply),
    said.el,
    h("div", { class: "buttons" }, send),
  );
  void thread.load();
  return {
    title: K.title,
    el: h("div", {}, h("p", {}, goButton(app, { name: "tickets" }, S.back)), h("section", { class: "card" }, heading, thread.el), form),
    // The conversation is read again; what is being typed in the reply is not touched.
    refresh: () => thread.auto(),
  };
}
