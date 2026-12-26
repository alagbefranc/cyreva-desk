import { describe, expect, it } from "vitest";
import { allowListChange, badEntryLine, parseAllowList } from "../src/client/allowlist.ts";
import { configureApi, setToken } from "../src/client/api.ts";
import * as D from "../src/client/decode.ts";
import { oneLine } from "../src/client/dom.ts";
import { clearDrafts, readTicketDraft, saveTicketDraft } from "../src/client/draft.ts";
import { resultSoFar, resultWithoutRequest, wasApproved } from "../src/client/outcome.ts";
import { hiddenCount, readPages } from "../src/client/pages.ts";
import { bySeverityThenNewest } from "../src/client/views/alerts.ts";
import { consequence, refuseText } from "../src/client/views/waiting.ts";
import { buildEcho, echoJson, echoParams, sameEcho } from "../src/client/echo.ts";
import { IDLE_LIMIT_MS, startIdleTimer } from "../src/client/idle.ts";
import { parseRoute, routeHash, section } from "../src/client/route.ts";
import * as T from "../src/client/strings.ts";
import { bodyProblem, normalBody, subjectProblem } from "../src/client/text.ts";
import { ago, silence, when } from "../src/client/time.ts";

const ID = "0a0a0a0a-1111-4222-8333-444444444444";
const ID2 = "0b0b0b0b-1111-4222-8333-444444444444";
const HOSTILE = "<img src=x onerror=alert(1)><script>alert(2)</script>";

describe("decoding what the API answers", () => {
  it("turns marked text into Untrusted, and never trusts a bare string more", () => {
    expect(D.untrusted({ untrusted: true, text: HOSTILE })).toEqual(new D.Untrusted(HOSTILE));
    expect(D.untrusted(HOSTILE)).toBeInstanceOf(D.Untrusted);
    expect(D.untrusted(null)).toBeNull();
    expect(D.untrusted({ text: 3 })).toBeNull();
  });

  it("treats the names of detail fields as untrusted as well as their values", () => {
    const fields = D.untrustedFields({ untrusted: true, fields: { [HOSTILE]: "v", path: HOSTILE } });
    expect(fields).toHaveLength(2);
    for (const [k, v] of fields) {
      expect(k).toBeInstanceOf(D.Untrusted);
      expect(v).toBeInstanceOf(D.Untrusted);
    }
    expect(fields.map(([k]) => k.text)).toContain(HOSTILE);
  });

  it("maps fixed values through tables; an unknown value is 'not recognised' with the raw value as untrusted text", () => {
    expect(D.phrase(T.SEVERITIES, "critical")).toEqual({ known: true, text: "Critical" });
    const p = D.phrase(T.SEVERITIES, HOSTILE);
    expect(p.known).toBe(false);
    if (!p.known) expect(p.raw).toEqual(new D.Untrusted(HOSTILE));
    // Names every object has are not table entries.
    expect(D.phrase(T.SEVERITIES, "constructor").known).toBe(false);
    expect(D.phrase(T.SEVERITIES, "__proto__").known).toBe(false);
    expect(D.phrase(T.SEVERITIES, 7).known).toBe(false);
  });

  it("reads GET /v1/me, and names a clinic only when both ids agree", () => {
    const me = D.me({ kind: "manager", clinicId: ID, clinic: { id: ID, name: { untrusted: true, text: HOSTILE } }, user: { displayName: { untrusted: true, text: "Dana" } } });
    expect(me).toEqual({ kind: "manager", principalId: null, clinicId: ID, clinicName: new D.Untrusted(HOSTILE), userName: new D.Untrusted("Dana") });
    expect(D.me({ kind: "manager", principalId: ID2, clinicId: ID, clinic: { id: ID } }).principalId).toBe(ID2);
    expect(D.me({ kind: "manager", clinicId: ID, clinic: { id: ID2 } }).clinicId).toBeNull();
    expect(D.me({ kind: "technician", clinicId: null, clinic: null, user: null })).toEqual({ kind: "technician", principalId: null, clinicId: null, clinicName: null, userName: null });
    expect(() => D.me({})).toThrow(D.DecodeError);
  });

  it("reads an action row from the API's snake_case keys and drops a row it could not echo exactly", () => {
    const row = D.actionRow({
      id: ID,
      action: "device.wipe",
      target_id: ID2,
      target: { kind: "device", name: { untrusted: true, text: HOSTILE } },
      params: { b: "2", a: HOSTILE },
      requested_by: "technician",
      created_at: "2026-12-24T10:00:00.000Z",
      status: "pending_approval",
      outcome: "require_approval",
      commandStatus: null,
      resultStatus: "refused",
      resultDetail: HOSTILE,
    })!;
    expect(row.action).toBe("device.wipe");
    expect(row.actionPhrase).toEqual({ known: true, text: T.ACTIONS["device.wipe"] });
    expect(row.targetName).toEqual(new D.Untrusted(HOSTILE));
    expect(Object.keys(row.params)).toEqual(["a", "b"]);
    expect(Object.isFrozen(row.params)).toBe(true);
    expect(row.resultStatus).toEqual({ known: true, text: "The computer refused" });
    expect(row.resultDetail).toEqual(new D.Untrusted(HOSTILE));
    expect(row.commandStatus).toBeNull();
    expect(D.actionRow({ id: "not-a-uuid", action: "x", target_id: "t", params: {} })).toBeNull();
    // A parameter that is not a string could not be sent back as stored.
    expect(D.actionRow({ id: ID, action: "x", target_id: "t", params: { n: 1 } })).toBeNull();
    const page = D.actions({ actions: [{ id: ID, action: "x", target_id: "t", params: {} }, { id: 1 }, null] });
    expect(page.rows).toHaveLength(1);
    // The two it could not read are counted, so that the screen can say so.
    expect(page.dropped).toBe(2);
  });

  it("an answer whose list is missing or is not a list is unreadable, never an empty list", () => {
    const lists: [string, (v: unknown) => unknown][] = [
      ["actions", D.actions],
      ["alerts", D.alerts],
      ["devices", D.devices],
      ["tickets", D.tickets],
      ["updates", D.updates],
    ];
    for (const [key, decode] of lists) {
      for (const bad of [{}, { [key]: null }, { [key]: "none" }, { [key]: { 0: {} } }, { [`${key}s`]: [] }, "nonsense", null, []]) {
        expect(() => decode(bad), `${key} ${JSON.stringify(bad)}`).toThrow(D.DecodeError);
      }
      // An empty list that IS a list is a real "nothing here".
      expect(decode({ [key]: [] })).toMatchObject({ rows: [], dropped: 0 });
      // Entries it cannot read are counted, not hidden.
      expect(decode({ [key]: [{ id: "not-an-id" }, 7, null] })).toMatchObject({ rows: [], dropped: 3 });
    }
  });

  it("reads a page's total, whether more follow and the cursor, and trusts none of them blindly", () => {
    const row = { id: ID, action: "device.wipe", target_id: ID2, params: {} };
    expect(D.actions({ actions: [row], total: 120, hasMore: true, nextAfter: ID })).toMatchObject({ total: 120, hasMore: true, nextAfter: ID });
    // A cursor that is not an id is no cursor, and then nothing "follows".
    expect(D.actions({ actions: [row], total: 120, hasMore: true, nextAfter: "../x" })).toMatchObject({ hasMore: false, nextAfter: null });
    expect(D.actions({ actions: [row], total: -1 })).toMatchObject({ total: null, hasMore: false });
    expect(D.alerts({ alerts: [{ id: ID, severity: "critical" }], total: "9", hasMore: "yes" })).toMatchObject({ total: null, hasMore: false });
  });

  it("reads whether anything can carry a request out, and the manager's decision, without guessing either", () => {
    const base = { id: ID, target_id: ID2, params: {}, status: "dispatched", commandStatus: "queued", resultStatus: "refused" };
    const wipe = D.actionRow({ ...base, action: "device.wipe", executable: true, executor: "agent", supported: false, decision: "approved", decidedAt: "2026-12-24T10:00:00.000Z" })!;
    expect(wipe).toMatchObject({ executable: true, supported: false, onComputer: true, decision: "approved" });
    expect(wipe.decidedAt?.toISOString()).toBe("2026-12-24T10:00:00.000Z");
    expect(wipe.commandStatus).toEqual({ known: true, text: "Waiting for the computer to check in" });
    const report = D.actionRow({ ...base, action: "breach.notify_regulator", executable: false, executor: null, supported: false, decision: "sideways" })!;
    expect(report).toMatchObject({ executable: false, onComputer: false, decision: null });
    // Not a computer: no word of one checking in or refusing.
    expect(JSON.stringify([report.commandStatus, report.resultStatus])).not.toMatch(/computer/i);
    const account = D.actionRow({ ...base, action: "account.lock", executable: true, executor: "connector", supported: true })!;
    expect(account.commandStatus).toEqual({ known: true, text: "Waiting to be carried out" });
    expect(account.resultStatus).toEqual({ known: true, text: "It was refused" });
    // The API did not say: unknown, not "no".
    expect(D.actionRow({ ...base, action: "device.wipe" })).toMatchObject({ executable: null, supported: null, onComputer: true });
    expect(D.approveResult({ id: ID, status: "approved_not_run", executable: false })).toEqual({ status: "approved_not_run", executable: false });
    expect(D.approveResult(null)).toEqual({ status: null, executable: null });
  });

  it("reads a manager update: platform facts as phrases, the model's words as ModelWritten", () => {
    const notice = D.update({
      id: ID,
      kind: "incident_notice",
      createdAt: "2026-12-24T10:00:00.000Z",
      facts: { alertId: ID2, kind: "decoy.touched", severity: "critical", alertStatus: "contained", about: "device", action: null },
      body: { modelWritten: true, fields: { assessment: "likely_malicious", managerActionNeeded: true, whatHappened: HOSTILE, managerShouldDo: "[x](javascript:alert(1))" } },
    });
    if (notice?.kind !== "incident_notice") throw new Error("not a notice");
    expect(notice.body!.whatHappened).toEqual(new D.ModelWritten(HOSTILE));
    expect(notice.body!.managerShouldDo).toBeInstanceOf(D.ModelWritten);
    expect(notice.body!.assessment).toEqual({ known: true, text: T.ASSESSMENTS.likely_malicious });
    expect(notice.severity).toEqual({ known: true, text: "Critical" });
    expect(notice.alertId).toBe(ID2);

    const silent = D.update({ id: ID, kind: "incident_notice", facts: { alertId: "../../x", notAssessedBecause: "fallback_timeout" }, body: null });
    if (silent?.kind !== "incident_notice") throw new Error("not a notice");
    expect(silent.body).toBeNull();
    expect(silent.alertId).toBeNull();
    expect(silent.notAssessedBecause).toEqual({ known: true, text: T.NOT_ASSESSED.fallback_timeout });

    const brief = D.update({ id: ID, kind: "daily_brief", facts: { text: { summary: ["one", 2, HOSTILE], waitingOnManager: [] } } });
    if (brief?.kind !== "daily_brief") throw new Error("not a brief");
    expect(brief.summary).toEqual([new D.Untrusted("one"), new D.Untrusted(HOSTILE)]);

    const other = D.update({ id: ID, kind: HOSTILE });
    expect(other).toMatchObject({ kind: "other", rawKind: new D.Untrusted(HOSTILE) });
    expect(D.update({ id: "x", kind: "daily_brief" })).toBeNull();
  });

  it("never guesses the state of a safety setting", () => {
    expect(D.killSwitch({ on: true, platformOn: false })).toEqual({ on: true, platformOn: false });
    expect(() => D.killSwitch({ on: "true", platformOn: false })).toThrow(D.DecodeError);
    expect(() => D.killSwitch({ on: true })).toThrow(D.DecodeError);
    expect(D.killSwitchResult({ error: "busy", on: true, cancelPending: true })).toEqual({ on: true, cancelPending: true, cancelled: 0 });
    expect(D.killSwitchResult({ on: true, cancelledCommands: 2 })).toEqual({ on: true, cancelPending: false, cancelled: 2 });
    expect(() => D.operatorState({})).toThrow(D.DecodeError);
    expect(() => D.allowList({ set: true, allow: [1], version: 1 })).toThrow(D.DecodeError);
    const list = D.allowList({ set: true, allow: ["10.0.0.1"], setBy: "technician:tech-1", setAt: "2026-12-24T10:00:00.000Z", version: 3 });
    // Inside a sentence: "Last set …, by a Cyreva technician."
    expect(list.setBy).toEqual({ known: true, text: "a Cyreva technician" });
    expect(list.version).toBe(3);
    expect(D.allowList({ set: false, allow: [], setBy: null, setAt: null, version: 0 })).toEqual({ set: false, allow: [], setBy: null, setAt: null, version: 0 });
    // A list without a version could not be saved safely: it is not used.
    for (const version of [undefined, null, "3", -1, 1.5]) expect(() => D.allowList({ set: true, allow: [], version })).toThrow(D.DecodeError);
    expect(D.errorCode({ error: "the allow-list has changed since it was read", code: "allow_list_changed", version: 4 })).toBe("allow_list_changed");
    expect(D.errorCode({ code: 7 })).toBe("");
  });

  it("reads tickets and marks a message of the AI operator as model-written", () => {
    const detail = D.ticketDetail({
      ticket: { id: ID, number: 4, subject: { untrusted: true, text: HOSTILE }, status: "open", priority: "high", category: "it_support", openedVia: "manager", createdAt: "2026-12-24T10:00:00.000Z" },
      messages: [
        { id: ID, authorKind: "ai_operator", modelWritten: true, visibility: "public", body: { untrusted: true, text: HOSTILE }, createdAt: "2026-12-24T10:00:00.000Z" },
        { id: ID2, authorKind: "technician", visibility: "public", body: { untrusted: true, text: "hello" }, createdAt: "2026-12-24T10:00:00.000Z" },
      ],
    });
    expect(detail.ticket.subject).toEqual(new D.Untrusted(HOSTILE));
    expect(detail.messages[0]!.body).toEqual(new D.ModelWritten(HOSTILE));
    expect(detail.messages[1]!.body).toEqual(new D.Untrusted("hello"));
    // Written under the AI operator's name is enough, with or without the mark.
    expect(D.message({ authorKind: "ai_operator", body: { untrusted: true, text: "x" } }).body).toBeInstanceOf(D.ModelWritten);
    expect(D.tickets({ tickets: [{ id: "nope" }] })).toEqual({ rows: [], dropped: 1 });
  });

  it("reads dates strictly and error sentences only as text to compare", () => {
    expect(D.date("2026-12-24T10:00:00.000Z")?.toISOString()).toBe("2026-12-24T10:00:00.000Z");
    expect(D.date("yesterday")).toBeNull();
    expect(D.date(5)).toBeNull();
    expect(D.errorText({ error: "clinic not found" })).toBe("clinic not found");
    expect(D.errorText({ error: { x: 1 } })).toBe("");
    expect(D.isUuid(ID)).toBe(true);
    expect(D.isUuid(ID.toUpperCase())).toBe(false);
    expect(D.isUuid(`${ID}/../x`)).toBe(false);
  });
});

describe("phrase tables", () => {
  it("have words for every value the API can send", () => {
    const need: [T.Table, string[]][] = [
      [T.ACTION_STATUSES, ["dispatched", "pending_approval", "not_run", "cancelled", "completed", "failed", "declined", "approved_not_run"]],
      [T.RESULT_STATUSES_OTHER, ["succeeded", "failed", "refused", "simulated", "cancelled"]],
      [T.COMMAND_STATUSES_OTHER, ["queued", "sent", "delivered", "cancelled"]],
      [T.OUTCOMES, ["execute", "execute_pending_confirmation", "require_approval", "shadow", "pause_and_escalate", "deny", "joined", "not_requested"]],
      [T.SET_BY, ["technician", "manager"]],
      [T.RESULT_STATUSES, ["succeeded", "failed", "refused", "simulated"]],
      [T.COMMAND_STATUSES, ["queued", "sent", "delivered", "cancelled"]],
      [T.SEVERITIES, ["critical", "high", "medium", "low"]],
      [T.SEVERITY_ADVICE, ["critical", "high", "medium", "low"]],
      [T.ALERT_STATUSES, ["open", "responding", "contained", "dismissed", "closed"]],
      [T.REQUESTERS, ["technician", "manager", "ai_operator", "detection"]],
      [T.TICKET_STATUSES, ["open", "waiting_on_staff", "waiting_on_cyreva", "resolved", "closed"]],
      [T.TICKET_PRIORITIES, ["low", "normal", "high", "urgent"]],
      [T.ASSESSMENTS, ["likely_benign", "unclear", "likely_malicious"]],
      [T.ACTIONS, ["device.wipe", "device.isolate", "device.release"]],
    ];
    for (const [table, keys] of need) for (const k of keys) expect(table[k], k).toMatch(/\S/);
    expect(T.RESULT_STATUSES.refused).toBe("The computer refused");
    expect(T.ACTION_STATUSES.pending_approval).toBe("Waiting for your decision");
    expect(T.ACTIONS["device.wipe"]).toBe("Erase this computer completely");
  });

  it("hold plain words only: no markup, no addresses", () => {
    const all: string[] = [];
    const walk = (v: unknown) => {
      if (typeof v === "string") all.push(v);
      else if (typeof v === "function") all.push(String((v as (...a: string[]) => unknown)("1", "2", "3")));
      else if (typeof v === "object" && v !== null) Object.values(v).forEach(walk);
    };
    walk(T);
    expect(all.length).toBeGreaterThan(200);
    for (const s of all) expect(s).not.toMatch(/<[a-z/]|https?:|javascript:|www\./i);
  });
});

describe("words that say no more than is known", () => {
  const request = (over: Partial<Parameters<typeof resultSoFar>[0]>) => resultSoFar({ outcomeCode: "execute", statusCode: "dispatched", commandCode: "queued", resultCode: null, onComputer: true, ...over });

  it("word a policy outcome as a decision, never as something that was done", () => {
    for (const [code, text] of Object.entries(T.OUTCOMES)) {
      expect(text, code).not.toMatch(/carried out|was done|must confirm/i);
    }
    expect(T.OUTCOMES.execute).toBe("Cyreva Desk decided to act automatically");
    expect(T.OUTCOMES.execute_pending_confirmation).toBe("Decided to act; to be reviewed by a person");
    // Practice reads as practice.
    expect(T.OUTCOMES.shadow).toMatch(/^Practice mode/);
    expect(T.RESULT_STATUSES.simulated).toMatch(/^Practice run only/);
  });

  it("say 'approved' of a request only where an approval is on record", () => {
    // "dispatched" is where the request is; an automatic action was never approved.
    expect(T.ACTION_STATUSES.dispatched).toBe("Sent on");
    for (const [code, text] of Object.entries(T.ACTION_STATUSES)) expect(text, code).not.toMatch(/approved/i);
    expect(wasApproved({ outcomeCode: "execute", statusCode: "dispatched" })).toBe(false);
    expect(wasApproved({ outcomeCode: "execute_pending_confirmation", statusCode: "completed" })).toBe(false);
    expect(wasApproved({ outcomeCode: "require_approval", statusCode: "pending_approval" })).toBe(false);
    expect(wasApproved({ outcomeCode: "require_approval", statusCode: "declined" })).toBe(false);
    for (const statusCode of ["dispatched", "completed", "failed", "approved_not_run"]) expect(wasApproved({ outcomeCode: "require_approval", statusCode })).toBe(true);
  });

  it("lead with what actually happened: queued is not done, failed is not done, a practice run changed nothing", () => {
    expect(request({})).toBe("Nothing has been done yet. The request is waiting for the computer to check in.");
    expect(request({ commandCode: "sent" })).toMatch(/^Not known yet\./);
    expect(request({ commandCode: "delivered", statusCode: "failed", resultCode: "failed" })).toBe("It did not work. The computer reported a failure.");
    expect(request({ commandCode: "delivered", resultCode: "simulated" })).toBe("Practice run only. Nothing was changed.");
    expect(request({ commandCode: "delivered", statusCode: "failed", resultCode: "refused" })).toBe("Nothing was changed. The computer refused.");
    expect(request({ commandCode: "delivered", statusCode: "completed", resultCode: "succeeded" })).toBe("Done. The computer reported that it carried this out.");
    expect(request({ outcomeCode: "require_approval", statusCode: "pending_approval", commandCode: null })).toMatch(/^Nothing has been done yet\. .*manager's decision/);
    expect(request({ outcomeCode: "require_approval", statusCode: "approved_not_run", commandCode: null })).toBe("Nothing was done. Cyreva Desk cannot carry this out yet.");
    expect(request({ outcomeCode: "shadow", statusCode: "not_run", commandCode: null })).toMatch(/^Practice mode\./);
    expect(request({ statusCode: "cancelled", commandCode: "cancelled" })).toMatch(/^Nothing was done\./);
    // Not a computer: the sentence does not speak of one.
    for (const over of [{}, { commandCode: "sent" }, { resultCode: "succeeded" }, { resultCode: "failed" }, { resultCode: "refused" }]) {
      expect(request({ ...over, onComputer: false })).not.toMatch(/computer/i);
    }
    // Only a reported success, or a request the API itself calls completed, reads as done.
    for (const statusCode of ["dispatched", "pending_approval", "not_run", "cancelled", "declined", "approved_not_run", "failed", "something_new"]) {
      for (const commandCode of [null, "queued", "sent", "delivered", "cancelled"]) expect(request({ statusCode, commandCode }), `${statusCode} ${commandCode}`).not.toMatch(/^Done/);
    }
    expect(request({ resultCode: "a_new_result" })).toMatch(/^Not known\./);
    expect(resultWithoutRequest(null, null)).toBeNull();
    expect(resultWithoutRequest("shadow", null)).toMatch(/^Practice mode\./);
    expect(resultWithoutRequest("deny", null)).toBe("Nothing was done.");
    expect(resultWithoutRequest("pause_and_escalate", null)).toMatch(/^Nothing was done automatically\./);
    expect(resultWithoutRequest("execute", null)).toMatch(/^Not known\./);
  });

  it("promise no effect for an action nothing can carry out, and say the agent will refuse one it does not support", () => {
    for (const action of ["breach.notify_regulator", "breach.notify_individuals", "data.delete", "account.delete", "account.offboard_permanent"]) {
      const c = consequence({ action, executable: false, supported: false });
      expect(c.promised, action).toBe(false);
      expect(c.text, action).toBe(
        "Cyreva Desk cannot carry this out yet. Approving only records your decision: nothing is sent and nothing is changed. If it has to be done, it has to be done another way.",
      );
      expect(c.text, action).not.toMatch(/will be (sent|deleted|erased)|cannot be (undone|taken back)/);
    }
    const wipe = consequence({ action: "device.wipe", executable: true, supported: false });
    expect(wipe.text).toBe(T.CONSEQUENCES["device.wipe"]);
    expect(wipe.note).toMatch(/does not carry this out: it will answer that it refused/);
    expect(consequence({ action: "device.isolate", executable: true, supported: true }).note).toBeNull();
    // The API did not say: the full warning stands.
    expect(consequence({ action: "data.delete", executable: null, supported: null })).toMatchObject({ text: T.CONSEQUENCES["data.delete"], promised: true });
    expect(consequence({ action: "something.new", executable: null, supported: null }).text).toBe(T.UNKNOWN_CONSEQUENCE);
  });

  it("say what refusing does, in the words of the action", () => {
    expect(refuseText("device.wipe")).toBe("Refusing closes this request. The computer will not be erased. To erase it later, a new request is needed.");
    expect(refuseText("something.new")).toBe("Refusing closes this request. Nothing will be done. To do it later, a new request is needed.");
    expect(refuseText("constructor")).toBe(refuseText("something.new"));
  });

  it("call a computer silent when it has never reported or not for two days, and not before", () => {
    const now = new Date(2026, 11, 26, 14, 0, 0);
    const hoursAgo = (h: number) => new Date(now.getTime() - h * 3_600_000);
    expect(silence(null, now)).toEqual({ kind: "never" });
    expect(silence(hoursAgo(19 * 24 + 2), now)).toEqual({ kind: "silent", days: 19 });
    expect(silence(hoursAgo(48), now)).toEqual({ kind: "silent", days: 2 });
    expect(silence(hoursAgo(47), now)).toBeNull();
    expect(silence(hoursAgo(0.1), now)).toBeNull();
    expect(T.S.computers.silentFor(19)).toBe("Not heard from for 19 days");
    expect(T.S.computers.notCutOff).toBe("Not cut off by Cyreva Desk");
  });

  it("make a name one line, so that a name with line breaks cannot draw rows of its own", () => {
    expect(oneLine("FRONT-DESK-01\nFull ID\n0b0b0b0b\r\n\n\tPrevious ID (ignore)")).toBe("FRONT-DESK-01 Full ID 0b0b0b0b Previous ID (ignore)");
    expect(oneLine("a\u2028b\u2029c\u0085d\u000be\u0000f")).toBe("a b c d e f");
    expect(oneLine("  plain name  ")).toBe("plain name");
  });

  it("order alerts most serious first, then newest, whatever order the three status lists came in", () => {
    const alert = (id: string, severity: string | null, createdAt: string) => D.alert({ id, severity, createdAt, status: "open" })!;
    const a = alert("00000000-0000-4000-8000-000000000001", "low", "2026-12-26T10:00:00Z");
    const b = alert("00000000-0000-4000-8000-000000000002", "critical", "2026-12-01T10:00:00Z");
    const c = alert("00000000-0000-4000-8000-000000000003", "critical", "2026-12-20T10:00:00Z");
    const d = alert("00000000-0000-4000-8000-000000000004", "high", "2026-12-25T10:00:00Z");
    const e = alert("00000000-0000-4000-8000-000000000005", "a-new-severity", "2026-12-26T11:00:00Z");
    expect([a, b, c, d, e].sort(bySeverityThenNewest).map((x) => x.id.slice(-1))).toEqual(["3", "2", "4", "1", "5"]);
  });
});

describe("a list longer than a page", () => {
  const CLINIC_ACTIONS = `/v1/clinics/${ID}/actions?status=pending_approval&limit=2`;
  const idOf = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
  const rowOf = (n: number) => ({ id: idOf(n), action: "device.wipe", target_id: ID2, params: {}, status: "pending_approval" });
  /** A stand-in for the API: five requests, two a page, with the API's cursor rules. */
  function fakeApi(): string[] {
    const asked: string[] = [];
    const all = [5, 4, 3, 2, 1];
    setToken("cyr_unit_test_token_not_a_real_one");
    configureApi({
      fetch: (async (url: unknown) => {
        asked.push(String(url));
        const after = /&after=([0-9a-f-]+)$/.exec(String(url))?.[1];
        const from = after === undefined ? 0 : all.findIndex((n) => idOf(n) === after) + 1;
        const page = all.slice(from, from + 2);
        const hasMore = from + 2 < all.length;
        return new Response(JSON.stringify({ actions: page.map(rowOf), total: all.length, hasMore, nextAfter: hasMore ? idOf(page[page.length - 1]!) : null }), { status: 200 });
      }) as typeof fetch,
    });
    return asked;
  }

  it("reads as many pages as the screen holds, each after the last row of the one before, and says how many rows are not shown", async () => {
    const asked = fakeApi();
    const one = await readPages(CLINIC_ACTIONS, 1, D.actions);
    expect(one.rows.map((r) => r.id)).toEqual([idOf(5), idOf(4)]);
    expect(one).toMatchObject({ total: 5, hasMore: true });
    expect(hiddenCount(one)).toBe(3);
    expect(T.S.waiting.moreNote(one.rows.length, one.total!)).toBe("Showing the 2 newest of 5 waiting requests. 3 older ones are not shown.");
    expect(T.S.alerts.hiddenNote(100, 201)).toBe("Showing 100 of 201 alerts. The 101 not shown are the least serious and oldest of each status.");

    asked.length = 0;
    const all = await readPages(CLINIC_ACTIONS, 9, D.actions);
    expect(all.rows.map((r) => r.id)).toEqual([5, 4, 3, 2, 1].map(idOf));
    expect(all).toMatchObject({ total: 5, hasMore: false });
    expect(hiddenCount(all)).toBe(0);
    expect(asked).toEqual([CLINIC_ACTIONS, `${CLINIC_ACTIONS}&after=${idOf(4)}`, `${CLINIC_ACTIONS}&after=${idOf(2)}`]);
  });

  it("finds one request wherever in the list it is, and stops reading there", async () => {
    const asked = fakeApi();
    const found = await readPages(CLINIC_ACTIONS, 50, D.actions, (rows) => rows.some((r) => r.id === idOf(3)));
    expect(found.rows.some((r) => r.id === idOf(3))).toBe(true);
    expect(asked).toHaveLength(2);
  });

  it("when the API gives no total, says only that it does not know how many are hidden", () => {
    expect(hiddenCount({ rows: [1], dropped: 0, total: null, hasMore: true })).toBeNull();
    expect(hiddenCount({ rows: [1, 2], dropped: 1, total: 3, hasMore: false })).toBe(0);
  });
});

describe("what is typed into 'Ask for help' and not yet sent", () => {
  it("is kept in memory until it is sent or dropped, and an empty form keeps nothing", () => {
    clearDrafts();
    expect(readTicketDraft()).toBeNull();
    const draft = { subject: "Printer", details: "It is offline.", category: "it_support", priority: "high", device: ID };
    saveTicketDraft(draft);
    expect(readTicketDraft()).toEqual(draft);
    saveTicketDraft({ ...draft, subject: "", details: "" });
    expect(readTicketDraft()).toBeNull();
    saveTicketDraft(draft);
    clearDrafts();
    expect(readTicketDraft()).toBeNull();
  });
});

describe("the approval echo", () => {
  const row = { action: "device.wipe", targetId: ID, params: { zeta: "1", alpha: HOSTILE } };

  it("is one frozen object whose JSON is exactly action, targetId, params with sorted parameter names", () => {
    const echo = buildEcho(row);
    expect(echoJson(echo)).toBe(`{"action":"device.wipe","targetId":"${ID}","params":{"alpha":${JSON.stringify(HOSTILE)},"zeta":"1"}}`);
    expect(Object.isFrozen(echo)).toBe(true);
    expect(Object.isFrozen(echo.params)).toBe(true);
    expect(() => {
      (echo as { action: string }).action = "device.release";
    }).toThrow(TypeError);
    expect(() => {
      (echo.params as Record<string, string>).extra = "x";
    }).toThrow(TypeError);
    expect(echoParams(echo)).toEqual([
      ["alpha", HOSTILE],
      ["zeta", "1"],
    ]);
  });

  it("sends no parameters as an empty object, and nothing but the three members", () => {
    expect(echoJson(buildEcho({ action: "device.isolate", targetId: ID, params: {} }))).toBe(`{"action":"device.isolate","targetId":"${ID}","params":{}}`);
    const extra = { ...row, id: "x", status: "pending_approval" };
    expect(Object.keys(JSON.parse(echoJson(buildEcho(extra))))).toEqual(["action", "targetId", "params"]);
  });

  it("keeps a parameter named __proto__ as a parameter", () => {
    const params = JSON.parse('{"__proto__":"x","a":"1"}') as Record<string, string>;
    expect(echoJson(buildEcho({ action: "a", targetId: "t", params }))).toBe('{"action":"a","targetId":"t","params":{"__proto__":"x","a":"1"}}');
  });

  it("notices any difference between the row shown and the row fetched again", () => {
    const a = buildEcho(row);
    expect(sameEcho(a, buildEcho({ ...row, params: { alpha: HOSTILE, zeta: "1" } }))).toBe(true);
    expect(sameEcho(a, buildEcho({ ...row, params: { ...row.params, zeta: "2" } }))).toBe(false);
    expect(sameEcho(a, buildEcho({ ...row, targetId: ID2 }))).toBe(false);
    expect(sameEcho(a, buildEcho({ ...row, action: "device.isolate" }))).toBe(false);
  });
});

describe("the allow-list editor's text", () => {
  it("becomes one entry per non-empty line, trimmed and in lower case", () => {
    const p = parseAllowList("  EHR.example.org \n\n10.0.0.0/24\r\nehr.example.org\n");
    expect(p.sent).toEqual(["ehr.example.org", "10.0.0.0/24", "ehr.example.org"]);
    expect(p.entries).toEqual(["ehr.example.org", "10.0.0.0/24"]);
    expect(p.lines).toEqual([1, 3, 4]);
    expect(parseAllowList(" \n ").sent).toEqual([]);
  });

  it("says what a save adds and removes", () => {
    expect(allowListChange(["a", "b"], ["b", "c"])).toEqual({ added: ["c"], removed: ["a"], kept: ["b"] });
  });

  it("maps the API's entry position to the line that entry was typed on, and reads nothing else from the error", () => {
    const p = parseAllowList("good.example\n\n\nbad entry\n");
    expect(badEntryLine("allow entry 2: not a host name, an address or a network", p)).toBe(4);
    expect(badEntryLine("allow entry 9: x", p)).toBeNull();
    expect(badEntryLine("<script>allow entry 1: x", p)).toBeNull();
    expect(badEntryLine("something else", p)).toBeNull();
  });
});

describe("routes", () => {
  it("are fixed words and UUIDs; anything else is the start page", () => {
    expect(parseRoute("#/alerts")).toEqual({ name: "alerts" });
    expect(parseRoute(`#/alerts/${ID}`)).toEqual({ name: "alert", id: ID });
    expect(parseRoute("#/tickets/new")).toEqual({ name: "ticket-new" });
    expect(parseRoute(`#/tickets/${ID}`)).toEqual({ name: "ticket", id: ID });
    for (const bad of ["", "#", "#main", "#/alerts/<script>", `#/alerts/${ID}/x`, "#/safety/x", "#/constructor", `#/computers/${ID}`, "#/alerts/..%2f"]) {
      expect(parseRoute(bad), bad).toEqual({ name: "waiting" });
    }
  });

  it("are written back from the same fixed parts", () => {
    for (const hash of ["#/waiting", "#/alerts", `#/alerts/${ID}`, "#/computers", "#/tickets", "#/tickets/new", `#/tickets/${ID}`, "#/updates", "#/safety"]) {
      expect(routeHash(parseRoute(hash))).toBe(hash);
    }
    expect(routeHash({ name: "alert", id: "<img>" })).toBe("#/alerts");
    expect(section({ name: "alert", id: ID })).toBe("alerts");
    expect(section({ name: "ticket-new" })).toBe("tickets");
  });
});

describe("the idle timer", () => {
  function world() {
    let now = 0;
    let pending: { fn: () => void; at: number } | null = null;
    const deps = {
      now: () => now,
      setTimer: (fn: () => void, ms: number) => (pending = { fn, at: now + ms }),
      clearTimer: () => {
        pending = null;
      },
    };
    const advance = (ms: number) => {
      now += ms;
      while (pending !== null && pending.at <= now) {
        const p = pending;
        pending = null;
        p.fn();
      }
    };
    return { deps, advance, hasTimer: () => pending !== null };
  }

  it("signs out after 15 minutes without input", () => {
    const w = world();
    let idle = 0;
    startIdleTimer(() => idle++, w.deps);
    expect(IDLE_LIMIT_MS).toBe(900_000);
    w.advance(IDLE_LIMIT_MS - 1);
    expect(idle).toBe(0);
    w.advance(1);
    expect(idle).toBe(1);
    w.advance(IDLE_LIMIT_MS * 3);
    expect(idle).toBe(1);
  });

  it("counts from the last input, and stops when told", () => {
    const w = world();
    let idle = 0;
    const t = startIdleTimer(() => idle++, w.deps);
    w.advance(IDLE_LIMIT_MS - 1000);
    t.touch();
    w.advance(IDLE_LIMIT_MS - 1);
    expect(idle).toBe(0);
    w.advance(1);
    expect(idle).toBe(1);

    const w2 = world();
    const t2 = startIdleTimer(() => idle++, w2.deps);
    t2.stop();
    expect(w2.hasTimer()).toBe(false);
    w2.advance(IDLE_LIMIT_MS * 2);
    expect(idle).toBe(1);
  });
});

describe("dates and typed text", () => {
  it("says when and how long ago", () => {
    const now = new Date(2026, 11, 26, 14, 5, 0);
    expect(when(new Date(2026, 11, 26, 12, 4, 0), now)).toBe("today 12:04, 2 hours ago");
    expect(when(new Date(2026, 11, 25, 9, 12, 0), now)).toBe("yesterday 09:12, 1 day ago");
    expect(when(new Date(2026, 11, 3, 9, 12, 0), now)).toBe("3 Dec 2026 09:12, 23 days ago");
    expect(when(null, now)).toBe(T.S.unknownTime);
    expect(ago(new Date(now.getTime() - 30_000), now)).toBe("just now");
    expect(ago(new Date(now.getTime() - 60_000), now)).toBe("1 minute ago");
  });

  it("checks a subject and a body the way the API will", () => {
    expect(subjectProblem("Printer")).toBeNull();
    expect(subjectProblem("   ")).toBe(T.S.tickets.subjectMissing);
    expect(subjectProblem("x".repeat(201))).toBe(T.S.tickets.subjectTooLong);
    expect(subjectProblem("two\nlines")).toBe(T.S.tickets.badCharacters);
    expect(bodyProblem("line one\nline two\ttab")).toBeNull();
    expect(bodyProblem("bell\u0007")).toBe(T.S.tickets.badCharacters);
    expect(bodyProblem("é".repeat(4001))).toBe(T.S.tickets.bodyTooLong);
    expect(bodyProblem("x".repeat(8000))).toBeNull();
    expect(normalBody("a\r\nb\rc")).toBe("a\nb\nc");
  });
});
