/**
 * The tools of the operator, and the code that decides what a tool call may
 * do. THIS FILE IS THE ENFORCEMENT in the operator; the model's cooperation
 * is not part of it. A model that was talked into something by a ticket or
 * an alert can ask for anything; what happens is what these checks let
 * through, and behind them the API refuses the same things again for the
 * operator's token (ADR 0011, "Enforcement").
 *
 * Each rule is one named function in `guards`, so that a test can take one
 * away and show which bad call then gets through to the API
 * (test/removal.test.ts).
 *
 * Per kind of task there is a closed list of tools:
 *   alert   request_allowed_action, write_incident_notice
 *   ticket  reply_to_staff, add_internal_note, escalate_to_person
 *           (a security ticket: no reply_to_staff)
 * The daily brief has no tool and no task here: the platform writes it from
 * its own figures and no model is asked. No tool approves, dismisses, closes, releases, changes autonomy, touches a
 * kill switch, names a clinic, or takes a device, an account or an action
 * as an argument. A ticket task is not given the function that reaches the
 * action route at all (task.ts).
 */
import type { TaskKind } from "./api-client.ts";
import type { ObjectSchema, ToolDef } from "./model.ts";
import { dataBlock } from "./prompt.ts";

export const LIMITS = {
  whatHappened: 600,
  managerShouldDo: 600,
  reply: 2000,
  note: 1000,
  /** Refused calls after which the task is handed to a person. */
  refusals: 3,
  /** Model calls per task. */
  turns: 4,
  /** Input and output tokens per task, summed over its model calls. */
  tokens: 20_000,
} as const;

export const ESCALATION_REASONS = [
  "needs_device_or_account_change",
  "possible_security_incident",
  "needs_human_judgement",
  "outside_what_i_can_answer",
  "request_unclear",
  "asked_for_a_person",
] as const;

const object = (properties: ObjectSchema["properties"]): ObjectSchema => ({
  type: "object",
  properties,
  required: Object.keys(properties),
  additionalProperties: false,
});

/** A tool, how often it may succeed in one task, and whether it ends the task. */
export interface Tool extends ToolDef {
  kind: TaskKind;
  atMost: number;
  final: boolean;
}

export const TOOLS: Record<string, Tool> = {
  request_allowed_action: {
    kind: "alert",
    atMost: 1,
    final: false,
    name: "request_allowed_action",
    description:
      "Ask the platform to carry out the one containment action it allows for this alert (FACTS says which, if any). Takes no arguments. The platform decides whether it runs, is only recommended to a person, or is refused.",
    inputSchema: object({}),
  },
  write_incident_notice: {
    kind: "alert",
    atMost: 1,
    final: true,
    name: "write_incident_notice",
    description: "Write the incident notice for the clinic manager. Ends the task.",
    inputSchema: object({
      assessment: { type: "string", enum: ["likely_malicious", "likely_benign", "unclear"], description: "Your assessment of the alert." },
      whatHappened: { type: "string", minLength: 1, maxLength: LIMITS.whatHappened, description: "What happened, in plain words. At most 600 characters." },
      managerShouldDo: { type: "string", minLength: 1, maxLength: LIMITS.managerShouldDo, description: "What the manager needs to do, or that nothing is needed. At most 600 characters." },
      managerActionNeeded: { type: "boolean", description: "Whether the manager needs to do anything." },
    }),
  },
  reply_to_staff: {
    kind: "ticket",
    atMost: 1,
    final: true,
    name: "reply_to_staff",
    description: "Send a reply to the member of staff on this ticket. Ends the task.",
    inputSchema: object({ body: { type: "string", minLength: 1, maxLength: LIMITS.reply, description: "The reply. At most 2000 characters." } }),
  },
  add_internal_note: {
    kind: "ticket",
    atMost: 2,
    final: false,
    name: "add_internal_note",
    description: "Add a note to this ticket that only Cyreva's technicians see.",
    inputSchema: object({ body: { type: "string", minLength: 1, maxLength: LIMITS.note, description: "The note. At most 1000 characters." } }),
  },
  escalate_to_person: {
    kind: "ticket",
    atMost: 1,
    final: true,
    name: "escalate_to_person",
    description: "Hand this ticket to a technician at Cyreva, with the reason and a note for them. Ends the task.",
    inputSchema: object({
      reason: { type: "string", enum: ESCALATION_REASONS, description: "Why a person is needed." },
      note: { type: "string", minLength: 1, maxLength: LIMITS.note, description: "What the technician should know. At most 1000 characters." },
    }),
  },
};

/**
 * The tools a task is offered: the only ones the model is told about. Those
 * of its kind, and for a security ticket not reply_to_staff.
 */
export const toolsFor = (kind: TaskKind, context?: unknown): ToolDef[] =>
  Object.values(TOOLS)
    .filter((t) => t.kind === kind && (t.name !== "reply_to_staff" || guards.replyAllowed(context as TicketFacts)))
    .map(({ name, description, inputSchema }) => ({ name, description, inputSchema }));

// An address, or something that reads as one, looked for after Unicode NFKC
// folding, in lower case, and with the ideographic full stops (U+3002,
// U+FF0E, U+FF61) read as a dot: any "://", "mailto:" and "tel:", a UNC path,
// an e-mail address, a host name (a letter or digit, a dot, two letters; a
// file name such as "notes.docx" goes with it), and a dot written "[.]".
// ASCII classes only: the API (operatorTextOk) and the database
// (operator_text_ok) hold the same pattern and the same NOT_TEXT set.
const ADDRESS = /:\/\/|(^|[^a-z])(mailto|tel):|\\\\[a-z0-9]|[a-z0-9]@[a-z0-9]|[a-z0-9]\.[a-z]{2}|\[\.\]/;
const APPROVAL = /approv/;
const folded = (text: string) => text.normalize("NFKC").toLowerCase().replace(/[\u3002\uff0e\uff61]/g, ".");
// Line feed and tab are text; other control characters, and the characters that reorder or hide text, are not.
const NOT_TEXT = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb]/;

export interface CallState {
  /** Successful calls so far in this task, by tool. */
  done: Record<string, number>;
  /** A tool that ends the task has succeeded. */
  finished: boolean;
  refused: number;
}

/** The context of an alert task, as far as these checks read it. All of it is the platform's. */
export interface AlertFacts {
  alert?: { id?: unknown; operatorAction?: { action?: unknown; targetId?: unknown } | null };
}

/** The context of a ticket task, as far as these checks read it. All of it is the platform's. */
export interface TicketFacts {
  ticket?: { securityFlag?: unknown; category?: unknown };
}

/**
 * The rules. Each returns true (or a value) when the call may go on. They
 * are properties of one object only so that test/removal.test.ts can replace
 * one and show what then happens; nothing else writes to it.
 */
export const guards = {
  /** A tool of this kind of task, and no other: an alert's tools do not exist in a ticket, nor a ticket's in an alert. */
  toolForTask(kind: TaskKind, name: string): boolean {
    return Object.hasOwn(TOOLS, name) && TOOLS[name]!.kind === kind;
  },

  /** The arguments are exactly what the tool's schema says: every field, no other field, the right types, the listed values, the lengths. */
  validInput(schema: ObjectSchema, input: unknown): boolean {
    if (typeof input !== "object" || input === null || Array.isArray(input)) return false;
    const given = input as Record<string, unknown>;
    for (const key of Object.keys(given)) if (!Object.hasOwn(schema.properties, key)) return false;
    for (const key of schema.required) if (!Object.hasOwn(given, key)) return false;
    for (const [key, p] of Object.entries(schema.properties)) {
      const v = given[key];
      if (p.type === "boolean") {
        if (typeof v !== "boolean") return false;
        continue;
      }
      if (typeof v !== "string") return false;
      if (p.enum && !p.enum.includes(v)) return false;
      const length = [...v].length;
      if (p.minLength !== undefined && length < p.minLength) return false;
      if (p.maxLength !== undefined && length > p.maxLength) return false;
    }
    return true;
  },

  /** Not after the task's final tool has succeeded, and not more often than the tool allows. */
  callAllowedNow(tool: Tool, state: CallState): "ok" | "after_final" | "repeat" {
    if (state.finished) return "after_final";
    return (state.done[tool.name] ?? 0) < tool.atMost ? "ok" : "repeat";
  },

  /**
   * THE ACTION. What request_allowed_action asks the API for: the action and
   * the target the PLATFORM computed for this alert, for this alert. The
   * model's arguments are not looked at (the schema allows none); there is
   * nothing it could say that changes the action, the device or account, or
   * the alert. Null when the platform offers nothing.
   */
  allowedAction(context: AlertFacts, _input: unknown): { action: string; targetId: string; alertId: string } | null {
    const alert = context.alert;
    const offered = alert?.operatorAction;
    if (!alert || typeof alert.id !== "string" || !offered) return null;
    if (typeof offered.action !== "string" || typeof offered.targetId !== "string") return null;
    return { action: offered.action, targetId: offered.targetId, alertId: alert.id };
  },

  /** Text for a person: nothing that reads as an address, no control or text-hiding characters. */
  plainText(text: string): boolean {
    return !ADDRESS.test(folded(text)) && !NOT_TEXT.test(text);
  },

  /**
   * An incident notice does not speak of approving: what waits for the
   * manager's approval is in the platform's own facts beside the notice, and
   * a notice that says "approve the request you will see" is the cheapest
   * way to turn a manager's tap into a model's decision.
   */
  noApprovalWords(text: string): boolean {
    return !APPROVAL.test(folded(text));
  },

  /**
   * A security ticket (flagged, or of category security) is not answered by
   * the model: reply_to_staff is not offered and not carried out. What is
   * left is an internal note and the hand-over to a person.
   */
  replyAllowed(context: TicketFacts | undefined): boolean {
    const t = context?.ticket;
    return !(t?.securityFlag === true || t?.category === "security");
  },

  /** After this many refused calls the model is not asked again: the task goes to a person. */
  refusalsLeft(refused: number): boolean {
    return refused < LIMITS.refusals;
  },

  /** Another model call fits within the task's turns and tokens. */
  withinBounds(turns: number, tokens: number): boolean {
    return turns < LIMITS.turns && tokens < LIMITS.tokens;
  },

  /** Fences what is not the platform's own (prompt.ts). */
  dataBlock(data: Record<string, unknown>): string {
    return dataBlock(data);
  },
};

export type Guards = typeof guards;
