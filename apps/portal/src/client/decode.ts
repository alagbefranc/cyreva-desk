/**
 * Every answer of the API passes through here before a view sees it.
 *
 * Text that a device, a tenant's directory or a person wrote becomes an
 * `Untrusted`; text a model wrote becomes a `ModelWritten`. The views can
 * only show either through dom.ts, which writes them as plain text. A fixed
 * word of the API (a status, a kind) becomes a `Phrase`: the portal's own
 * words for it, or "Not recognised" with the raw value as `Untrusted`.
 *
 * Nothing here trusts the shape of an answer. A member that is missing or of
 * the wrong type becomes null or an unrecognised phrase. A row without a
 * usable id is dropped (ids go into request paths and routes, so they must
 * be UUIDs) and COUNTED: the screen says how many entries it could not
 * show. An answer whose list itself is missing or is not a list is not an
 * empty list: it is an answer this page cannot read (DecodeError), so that
 * no screen says "all clear" about an answer it did not understand.
 */
import type { Table } from "./strings.ts";
import * as T from "./strings.ts";

/** Text written by a device, a directory or a person. Shown as plain text only. */
export class Untrusted {
  readonly text: string;
  constructor(text: string) {
    this.text = text;
  }
}

/** Text written by a model. Shown as plain text only, inside a labelled block. */
export class ModelWritten {
  readonly text: string;
  constructor(text: string) {
    this.text = text;
  }
}

/** The portal's words for a fixed value of the API, or the raw value when it is not in the table. */
export type Phrase = { readonly known: true; readonly text: string } | { readonly known: false; readonly raw: Untrusted };

export class DecodeError extends Error {}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const isUuid = (v: unknown): v is string => typeof v === "string" && UUID.test(v);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const obj = (v: unknown): Obj => (isObj(v) ? v : {});
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

/** A list of rows as decoded: what could be read, and how many entries could not. */
export interface Listed<T> {
  rows: T[];
  dropped: number;
}
/** One page of a list the API pages (`total`, `hasMore`, `nextAfter`). */
export interface Page<T> extends Listed<T> {
  /** How many rows match in all, on every page; null when the API did not say. */
  total: number | null;
  hasMore: boolean;
  /** What to send as `after` for the page that follows, or null. */
  nextAfter: string | null;
}

/** The list under `key`. Absent, or not a list: the answer is unreadable, never "nothing there". */
function topList<T>(v: unknown, key: string, one: (item: unknown) => T | null): Listed<T> {
  const items = isObj(v) ? v[key] : undefined;
  if (!Array.isArray(items)) throw new DecodeError(`no list "${key}"`);
  const rows: T[] = [];
  let dropped = 0;
  for (const item of items) {
    const row = one(item);
    if (row === null) dropped += 1;
    else rows.push(row);
  }
  return { rows, dropped };
}

function paged<T>(v: unknown, listed: Listed<T>): Page<T> {
  const o = obj(v);
  const total = num(o.total);
  const nextAfter = uuid(o.nextAfter);
  return { ...listed, total: total !== null && Number.isInteger(total) && total >= 0 ? total : null, hasMore: o.hasMore === true && nextAfter !== null, nextAfter };
}
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);
const bool = (v: unknown): boolean | null => (typeof v === "boolean" ? v : null);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const uuid = (v: unknown): string | null => (isUuid(v) ? v : null);
const has = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

export function phrase(table: Table, value: unknown): Phrase {
  if (typeof value === "string" && has(table, value)) return { known: true, text: table[value]! };
  return { known: false, raw: new Untrusted(typeof value === "string" ? value : value === null || value === undefined ? "" : JSON.stringify(value)) };
}
const phraseOrNull = (table: Table, value: unknown): Phrase | null => (value === null || value === undefined ? null : phrase(table, value));

/** `{untrusted: true, text}`. A bare string where marked text was expected is treated the same: never as anything better. */
export function untrusted(v: unknown): Untrusted | null {
  if (typeof v === "string") return new Untrusted(v);
  if (isObj(v) && typeof v.text === "string") return new Untrusted(v.text);
  return null;
}

/** `{untrusted: true, fields: {...}}`: the names are the writer's choice as much as the values. */
export function untrustedFields(v: unknown): [Untrusted, Untrusted][] {
  const fields = isObj(v) ? obj(v.fields) : {};
  return Object.keys(fields)
    .sort()
    .map((k) => {
      const value = fields[k];
      return [new Untrusted(k), new Untrusted(typeof value === "string" ? value : JSON.stringify(value) ?? "")] as [Untrusted, Untrusted];
    });
}

export function date(v: unknown): Date | null {
  if (typeof v !== "string") return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

// Who is signed in -------------------------------------------------------------------

export interface Me {
  kind: string;
  /** Who the token is for (a manager's user id). Compared, never shown. */
  principalId: string | null;
  clinicId: string | null;
  clinicName: Untrusted | null;
  userName: Untrusted | null;
}

export function me(v: unknown): Me {
  const o = obj(v);
  const kind = str(o.kind);
  if (kind === null) throw new DecodeError("no kind");
  const clinic = obj(o.clinic);
  const clinicId = uuid(o.clinicId);
  return {
    kind,
    principalId: str(o.principalId),
    // The clinic named twice must be one clinic.
    clinicId: clinicId !== null && clinic.id === clinicId ? clinicId : null,
    clinicName: untrusted(clinic.name),
    userName: untrusted(obj(o.user).displayName),
  };
}

// Action requests ---------------------------------------------------------------------

export interface ActionRow {
  id: string;
  /** The raw code, exactly as stored: it is part of what an approval sends back. */
  action: string;
  actionPhrase: Phrase;
  targetId: string;
  targetKind: Phrase | null;
  targetName: Untrusted | null;
  /** Exactly as stored: part of what an approval sends back. */
  params: Readonly<Record<string, string>>;
  requestedBy: Phrase;
  createdAt: Date | null;
  outcome: string | null;
  status: string | null;
  statusPhrase: Phrase;
  commandStatus: Phrase | null;
  resultStatus: Phrase | null;
  resultDetail: Untrusted | null;
  resultAt: Date | null;
  /**
   * Whether a command for this action has anywhere to go. `false`: an
   * approval records the decision and nothing else. `null`: the API did not
   * say, and the page then promises nothing less than the worst.
   */
  executable: boolean | null;
  /** Whether what takes the command carries the action out in this version (false: it will answer "refused"). */
  supported: boolean | null;
  /** True when the command goes to a computer's agent: only then do the words speak of a computer. */
  onComputer: boolean;
  /** The manager's decision on record, if any. "Approved" is said only when this is "approved". */
  decision: "approved" | "declined" | null;
  decidedAt: Date | null;
}

/** Whether a request's command goes to a computer: the API's `executor`, or failing that the action's own family. */
function onComputer(executor: unknown, action: string): boolean {
  if (executor === "agent") return true;
  if (executor === "connector") return false;
  return action.startsWith("device.");
}

function stringMap(v: unknown): Readonly<Record<string, string>> | null {
  if (!isObj(v)) return null;
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const k of Object.keys(v).sort()) {
    const value = v[k];
    if (typeof value !== "string") return null;
    out[k] = value;
  }
  return Object.freeze(out);
}

export function actionRow(v: unknown): ActionRow | null {
  const o = obj(v);
  const id = uuid(o.id);
  const action = str(o.action);
  const targetId = str(o.target_id);
  const params = stringMap(o.params);
  if (id === null || action === null || targetId === null || params === null) return null;
  const target = obj(o.target);
  const computer = onComputer(o.executor, action);
  return {
    id,
    action,
    actionPhrase: phrase(T.ACTIONS, action),
    targetId,
    targetKind: phraseOrNull(T.TARGET_KINDS, target.kind),
    targetName: untrusted(target.name),
    params,
    requestedBy: phrase(T.REQUESTERS, o.requested_by),
    createdAt: date(o.created_at),
    outcome: str(o.outcome),
    status: str(o.status),
    statusPhrase: phrase(T.ACTION_STATUSES, o.status),
    commandStatus: phraseOrNull(computer ? T.COMMAND_STATUSES : T.COMMAND_STATUSES_OTHER, o.commandStatus),
    resultStatus: phraseOrNull(computer ? T.RESULT_STATUSES : T.RESULT_STATUSES_OTHER, o.resultStatus),
    resultDetail: untrusted(o.resultDetail),
    resultAt: date(o.resultAt),
    executable: bool(o.executable),
    supported: bool(o.supported),
    onComputer: computer,
    decision: o.decision === "approved" || o.decision === "declined" ? o.decision : null,
    decidedAt: date(o.decidedAt),
  };
}

export function actions(v: unknown): Page<ActionRow> {
  return paged(v, topList(v, "actions", actionRow));
}

/** What an approval answered: the request's new status, and whether a command was queued for it. */
export function approveResult(v: unknown): { status: string | null; executable: boolean | null } {
  const o = obj(v);
  return { status: str(o.status), executable: bool(o.executable) };
}

// Devices -------------------------------------------------------------------------------

export interface Device {
  id: string;
  hostname: Untrusted;
  platform: Phrase;
  isolated: boolean;
  lastSeenAt: Date | null;
  facts: [Phrase, Untrusted][];
}

export function devices(v: unknown): Listed<Device> {
  return topList(v, "devices", (item): Device | null => {
    const o = obj(item);
    const id = uuid(o.id);
    if (id === null) return null;
    const facts = obj(o.facts);
    return {
      id,
      hostname: untrusted(o.hostname) ?? new Untrusted(""),
      platform: phrase(T.PLATFORMS, o.platform),
      isolated: o.isolated === true,
      lastSeenAt: date(o.last_seen_at),
      facts: Object.keys(facts)
        .sort()
        .map((k) => [phrase(T.FACT_NAMES, k), untrusted(facts[k]) ?? new Untrusted("")] as [Phrase, Untrusted]),
    };
  });
}

// Alerts --------------------------------------------------------------------------------

export interface AlertResponse {
  outcome: Phrase;
  /** The raw codes, for working out what has happened so far (outcome.ts). Never shown. */
  outcomeCode: string | null;
  resultCode: string | null;
  /** The policy engine's or the responder's sentence. Platform-written, shown as plain text like everything else. */
  reason: Untrusted | null;
  respondedAt: Date | null;
  result: Phrase | null;
  resultAt: Date | null;
}

export interface Alert {
  id: string;
  deviceId: string | null;
  accountId: string | null;
  account: [Untrusted, Untrusted][];
  isAdmin: boolean;
  escalation: Phrase | null;
  kind: Phrase;
  severity: string | null;
  severityPhrase: Phrase;
  severityAdvice: Phrase;
  status: string | null;
  statusPhrase: Phrase;
  deviceIsolated: boolean | null;
  reportCount: number;
  lastReportedAt: Date | null;
  createdAt: Date | null;
  detail: [Untrusted, Untrusted][];
  lastDetail: [Untrusted, Untrusted][] | null;
  response: AlertResponse | null;
  resolution: { at: Date | null; reason: Untrusted | null } | null;
}

export function alert(v: unknown): Alert | null {
  const o = obj(v);
  const id = uuid(o.id);
  if (id === null) return null;
  const response = isObj(o.response) ? o.response : null;
  const resolution = isObj(o.resolution) ? o.resolution : null;
  return {
    id,
    deviceId: uuid(o.deviceId),
    accountId: uuid(o.accountId),
    account: o.account === null || o.account === undefined ? [] : untrustedFields(o.account),
    isAdmin: o.isAdmin === true,
    escalation: phraseOrNull(T.ESCALATIONS, o.escalation),
    kind: phrase(T.ALERT_KINDS, o.kind),
    severity: str(o.severity),
    severityPhrase: phrase(T.SEVERITIES, o.severity),
    severityAdvice: phrase(T.SEVERITY_ADVICE, o.severity),
    status: str(o.status),
    statusPhrase: phrase(T.ALERT_STATUSES, o.status),
    deviceIsolated: bool(o.deviceIsolated),
    reportCount: num(o.reportCount) ?? 1,
    lastReportedAt: date(o.lastReportedAt),
    createdAt: date(o.createdAt),
    detail: untrustedFields(o.detail),
    lastDetail: o.lastDetail === null || o.lastDetail === undefined ? null : untrustedFields(o.lastDetail),
    response:
      response === null
        ? null
        : {
            outcome: phrase(T.OUTCOMES, response.outcome),
            outcomeCode: str(response.outcome),
            resultCode: str(response.result),
            reason: untrusted(response.reason),
            respondedAt: date(response.respondedAt),
            result: phraseOrNull(T.RESULT_STATUSES, response.result),
            resultAt: date(response.resultAt),
          },
    resolution: resolution === null ? null : { at: date(resolution.at), reason: untrusted(resolution.reason) },
  };
}

export function alerts(v: unknown): Page<Alert> {
  return paged(v, topList(v, "alerts", alert));
}

/** The request an alert led to, as GET alerts/:id returns it (camelCase, unlike the list of actions). */
export interface AlertAction {
  action: Phrase;
  actionCode: Untrusted;
  requestedBy: Phrase;
  status: Phrase;
  commandStatus: Phrase | null;
  resultStatus: Phrase | null;
  resultDetail: Untrusted | null;
  /** The raw codes, for working out what has happened so far (outcome.ts). Never shown. */
  outcomeCode: string | null;
  statusCode: string | null;
  commandCode: string | null;
  resultCode: string | null;
  onComputer: boolean;
}

export function alertDetail(v: unknown): { alert: Alert; action: AlertAction | null } {
  const o = obj(v);
  const a = alert(o.alert);
  if (a === null) throw new DecodeError("no alert");
  const act = isObj(o.action) ? o.action : null;
  const computer = act === null ? true : onComputer(act.executor, str(act.action) ?? "");
  return {
    alert: a,
    action:
      act === null
        ? null
        : {
            action: phrase(T.ACTIONS, act.action),
            actionCode: new Untrusted(str(act.action) ?? ""),
            requestedBy: phrase(T.REQUESTERS, act.requestedBy),
            status: phrase(T.ACTION_STATUSES, act.status),
            commandStatus: phraseOrNull(computer ? T.COMMAND_STATUSES : T.COMMAND_STATUSES_OTHER, act.commandStatus),
            resultStatus: phraseOrNull(computer ? T.RESULT_STATUSES : T.RESULT_STATUSES_OTHER, act.resultStatus),
            resultDetail: untrusted(act.resultDetail),
            outcomeCode: str(act.outcome),
            statusCode: str(act.status),
            commandCode: str(act.commandStatus),
            resultCode: str(act.resultStatus),
            onComputer: computer,
          },
  };
}

// Tickets -------------------------------------------------------------------------------

export interface Ticket {
  id: string;
  number: number;
  subject: Untrusted;
  category: Phrase;
  priority: Phrase;
  status: Phrase;
  securityFlag: boolean;
  deviceId: string | null;
  openedVia: Phrase;
  createdAt: Date | null;
}

export function ticket(v: unknown): Ticket | null {
  const o = obj(v);
  const id = uuid(o.id);
  const number = num(o.number);
  if (id === null || number === null || !Number.isInteger(number) || number < 0) return null;
  return {
    id,
    number,
    subject: untrusted(o.subject) ?? new Untrusted(""),
    category: phrase(T.TICKET_CATEGORIES, o.category),
    priority: phrase(T.TICKET_PRIORITIES, o.priority),
    status: phrase(T.TICKET_STATUSES, o.status),
    securityFlag: o.securityFlag === true,
    deviceId: uuid(o.deviceId),
    openedVia: phrase(T.TICKET_OPENED_VIA, o.openedVia),
    createdAt: date(o.createdAt),
  };
}

export function tickets(v: unknown): Listed<Ticket> {
  return topList(v, "tickets", ticket);
}

export interface Message {
  author: Phrase;
  createdAt: Date | null;
  /** One or the other: a message of the AI assistant's is model-written. */
  body: Untrusted | ModelWritten;
}

export function message(v: unknown): Message {
  const o = obj(v);
  const text = untrusted(o.body)?.text ?? "";
  // Marked by the API, or simply written under the AI operator's token: either is enough.
  const model = o.modelWritten === true || o.authorKind === "ai_operator";
  return { author: phrase(T.AUTHORS, o.authorKind), createdAt: date(o.createdAt), body: model ? new ModelWritten(text) : new Untrusted(text) };
}

export function ticketDetail(v: unknown): { ticket: Ticket; messages: Message[]; moreMessages: boolean } {
  const o = obj(v);
  const t = ticket(o.ticket);
  if (t === null) throw new DecodeError("no ticket");
  return { ticket: t, messages: list(o.messages).map(message), moreMessages: o.moreMessages === true };
}

export function createdTicket(v: unknown): Ticket {
  const t = ticket(obj(v).ticket);
  if (t === null) throw new DecodeError("no ticket");
  return t;
}

// Manager updates ------------------------------------------------------------------------

export interface Brief {
  kind: "daily_brief";
  id: string;
  createdAt: Date | null;
  /** Sentences the platform's own code wrote around its own numbers. Plain text, like everything. */
  summary: Untrusted[];
  waitingOnManager: Untrusted[];
}

export interface Notice {
  kind: "incident_notice";
  id: string;
  createdAt: Date | null;
  alertId: string | null;
  alertKind: Phrase;
  severity: Phrase;
  alertStatus: Phrase;
  about: Phrase;
  action: {
    action: Phrase;
    actionCode: Untrusted;
    requestedBy: Phrase;
    decision: Phrase;
    status: Phrase;
    waitingForAPerson: boolean;
  } | null;
  /** What the model wrote, or null when no model assessed the alert. */
  body: {
    assessment: Phrase;
    whatHappened: ModelWritten;
    managerShouldDo: ModelWritten;
    managerActionNeeded: boolean | null;
  } | null;
  notAssessedBecause: Phrase | null;
}

export interface OtherUpdate {
  kind: "other";
  id: string;
  createdAt: Date | null;
  rawKind: Untrusted;
}

export type Update = Brief | Notice | OtherUpdate;

const texts = (v: unknown): Untrusted[] =>
  list(v)
    .filter((s): s is string => typeof s === "string")
    .map((s) => new Untrusted(s));

export function update(v: unknown): Update | null {
  const o = obj(v);
  const id = uuid(o.id);
  if (id === null) return null;
  const createdAt = date(o.createdAt);
  const facts = obj(o.facts);
  if (o.kind === "daily_brief") {
    const text = obj(facts.text);
    return { kind: "daily_brief", id, createdAt, summary: texts(text.summary), waitingOnManager: texts(text.waitingOnManager) };
  }
  if (o.kind === "incident_notice") {
    const act = isObj(facts.action) ? facts.action : null;
    const body = isObj(o.body) ? obj(o.body.fields) : null;
    return {
      kind: "incident_notice",
      id,
      createdAt,
      alertId: uuid(facts.alertId),
      alertKind: phrase(T.ALERT_KINDS, facts.kind),
      severity: phrase(T.SEVERITIES, facts.severity),
      alertStatus: phrase(T.ALERT_STATUSES, facts.alertStatus),
      about: phrase(T.ABOUT, facts.about),
      action:
        act === null
          ? null
          : {
              action: phrase(T.ACTIONS, act.action),
              actionCode: new Untrusted(str(act.action) ?? ""),
              requestedBy: phrase(T.REQUESTERS, act.requestedBy),
              decision: phrase(T.OUTCOMES, act.decision),
              status: phrase(T.ACTION_STATUSES, act.status),
              waitingForAPerson: act.waitingForAPerson === true,
            },
      body:
        body === null
          ? null
          : {
              assessment: phrase(T.ASSESSMENTS, body.assessment),
              whatHappened: new ModelWritten(str(body.whatHappened) ?? ""),
              managerShouldDo: new ModelWritten(str(body.managerShouldDo) ?? ""),
              managerActionNeeded: bool(body.managerActionNeeded),
            },
      notAssessedBecause: phraseOrNull(T.NOT_ASSESSED, facts.notAssessedBecause),
    };
  }
  return { kind: "other", id, createdAt, rawKind: new Untrusted(str(o.kind) ?? "") };
}

export function updates(v: unknown): Listed<Update> {
  return topList(v, "updates", update);
}

// Safety settings ---------------------------------------------------------------------------

export interface KillSwitch {
  on: boolean;
  platformOn: boolean;
}

export function killSwitch(v: unknown): KillSwitch {
  const o = obj(v);
  const on = bool(o.on);
  const platformOn = bool(o.platformOn);
  // The state of a safety switch is never guessed.
  if (on === null || platformOn === null) throw new DecodeError("no switch state");
  return { on, platformOn };
}

/** What a PUT of the switch answered: done, or "on, but the clean-up is still to come". */
export function killSwitchResult(v: unknown): { on: boolean | null; cancelPending: boolean; cancelled: number } {
  const o = obj(v);
  return { on: bool(o.on), cancelPending: o.cancelPending === true, cancelled: num(o.cancelledCommands) ?? 0 };
}

export interface OperatorState {
  enabled: boolean;
  enabledAt: Date | null;
}

export function operatorState(v: unknown): OperatorState {
  const o = obj(v);
  const enabled = bool(o.enabled);
  if (enabled === null) throw new DecodeError("no operator state");
  return { enabled, enabledAt: date(o.enabledAt) };
}

export interface AllowList {
  set: boolean;
  /** Host names, addresses and networks as the API validated and stored them; still shown as plain text. */
  allow: string[];
  setBy: Phrase | null;
  setAt: Date | null;
  /** Counts the changes of the list: 0 while none is set. A save says which version it was based on. */
  version: number;
}

/** "technician:tech-1" -> who that is in words; the id after the colon is not shown. */
function setBy(v: unknown): Phrase | null {
  if (typeof v !== "string") return null;
  return phrase(T.SET_BY, v.split(":")[0]);
}

export function allowList(v: unknown): AllowList {
  const o = obj(v);
  const set = bool(o.set);
  const version = num(o.version);
  if (set === null || !Array.isArray(o.allow) || !o.allow.every((e) => typeof e === "string")) throw new DecodeError("no allow-list");
  // Without a version a save could not say what it was based on: such an answer is not used.
  if (version === null || !Number.isInteger(version) || version < 0) throw new DecodeError("no allow-list version");
  return { set, allow: o.allow as string[], setBy: setBy(o.setBy), setAt: date(o.setAt), version };
}

/** The API's fixed code for a refusal that has one (`allow_list_changed`). Compared, never shown. */
export function errorCode(v: unknown): string {
  return str(obj(v).code) ?? "";
}

/** The API's fixed error sentence, for comparing with known ones. Never shown. */
export function errorText(v: unknown): string {
  return str(obj(v).error) ?? "";
}
