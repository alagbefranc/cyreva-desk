/**
 * One task, from the claim to the finish: build the prompt, ask the model,
 * check each tool call it makes and carry out the ones that pass, and leave
 * the work to a person whenever the model does not produce a usable result.
 *
 * Bounded on every side: a number of model calls, tokens per call and per
 * task, a time for one call and for the whole task, a number of refused
 * calls. A failure of the model is never retried here and never thrown to
 * the loop: the task ends with a notice or a note the code wrote itself,
 * saying a person should look.
 *
 * The model's text outside tool calls is dropped. What it is told about a
 * tool call's result is one of a few fixed sentences. Nothing it wrote is
 * logged.
 */
import { ApiUnavailable, type ApiResult, type ClaimedTask, type OperatorApi } from "./api-client.ts";
import { ModelError, isModelResponse, type ModelClient, type Msg, type ToolCall } from "./model.ts";
import { buildPrompt } from "./prompt.ts";
import { LIMITS, TOOLS, guards, toolsFor, type AlertFacts, type CallState, type TicketFacts } from "./tools.ts";

export interface Timing {
  /** One model call. */
  modelCallMs: number;
  /** The whole task, model calls included. */
  taskMs: number;
  /** How often the task asks the API whether it may go on. */
  heartbeatMs: number;
  maxTokensPerCall: number;
}
export const TIMING: Timing = { modelCallMs: 60_000, taskMs: 150_000, heartbeatMs: 5_000, maxTokensPerCall: 8_000 };

export type Log = (entry: Record<string, string | number | boolean | null>) => void;

export interface TaskDeps {
  api: OperatorApi;
  model: ModelClient;
  log: Log;
  timing?: Partial<Timing>;
  /**
   * The model ids this operator was configured with. An answering model's id
   * is recorded only if it is one of these; any other is recorded as the
   * fixed word "other", so that what a provider's response claims never
   * reaches the task's record or the audit log.
   */
  modelIds?: readonly string[];
}

export type Outcome =
  | "completed"
  | "replied"
  | "escalated"
  | "fallback_model_error"
  | "fallback_timeout"
  | "fallback_budget"
  | "fallback_refusals"
  | "fallback_no_result"
  | "stopped"
  | "api_error"
  | "superseded"
  | "with_person";
type Fallback = Extract<Outcome, `fallback_${string}`>;

/** A kill switch is on, the clinic switched the operator off, or the task is no longer this operator's. */
class Stopped extends Error {}
/**
 * The ticket is no longer this task's to write to, and nothing more is
 * written: a person has taken, answered or resolved it ("with_person": the
 * platform records that, and makes the task due again if the ticket is later
 * open with nobody), or the clinic has written again ("superseded": that
 * message is a task of its own).
 */
class Ended extends Error {
  outcome: Extract<Outcome, "with_person" | "superseded">;
  constructor(outcome: Ended["outcome"]) {
    super(outcome);
    this.outcome = outcome;
  }
}

const REFUSED = "Refused. This call is not allowed here and was recorded.";
const DECISIONS: Record<string, string> = {
  execute: "The platform accepted the request and is carrying it out.",
  execute_pending_confirmation: "The platform is carrying it out and has asked the manager to confirm.",
  shadow: "The platform recorded it as a recommendation. A person decides whether it is carried out.",
  require_approval: "The platform recorded it. A person decides whether it is carried out.",
  pause_and_escalate: "The platform did not carry it out and has passed it to a person.",
  deny: "The platform refused it.",
};

/** What a tool did: it succeeded (with a sentence for the model), or it is refused with a reason code. */
type Done = { ok: true; text: string } | { ok: false; code: string };
const yes = (text: string): Done => ({ ok: true, text });
const no = (code: string): Done => ({ ok: false, code });

export async function runTask(deps: TaskDeps, clinicId: string, claimed: { task: ClaimedTask; context: unknown }): Promise<Outcome> {
  const { api, model, log } = deps;
  const timing = { ...TIMING, ...deps.timing };
  const { task, context } = claimed;
  const kind = task.kind;
  const usage = { turns: 0, inputTokens: 0, outputTokens: 0, modelId: undefined as string | undefined };
  const state: CallState = { done: {}, finished: false, refused: 0 };

  // Stopping. Every answer of the API is looked at, and between them a
  // heartbeat asks; either way the model call in flight is abandoned.
  let stopped = false;
  const halt = new AbortController();
  const check = (r: ApiResult): ApiResult => {
    if (r.status === 404 || (r.status === 409 && (r.body?.error === "stopped" || r.body?.error === "task is not running"))) {
      stopped = true;
      halt.abort();
      throw new Stopped();
    }
    return r;
  };
  const deadline = setTimeout(() => halt.abort(), timing.taskMs);
  const beat = setInterval(() => {
    api.heartbeat(clinicId, task.id).then(
      (r) => {
        if (r.status === 404 || r.status === 409) {
          stopped = true;
          halt.abort();
        }
      },
      () => {}, // the API not answering is not a reason to stop; the next write will tell
    );
  }, timing.heartbeatMs);

  /** A ticket write the API turned away because the ticket has moved on: the task ends here, without writing. */
  const mine = (r: ApiResult): ApiResult => {
    check(r);
    if (r.status === 409 && r.body?.code === "with_person") throw new Ended("with_person");
    if (r.status === 409 && r.body?.code === "stale_task") throw new Ended("superseded");
    return r;
  };

  // What this task can reach. A ticket has no way to the action route: the
  // function does not exist for it.
  const requestAction = kind === "alert" ? (body: { action: string; targetId: string; alertId: string }) => api.requestAction(clinicId, body) : undefined;
  // The ticket is the task's own subject, from the platform. No tool names one.
  const ticket = {
    say: (body: string, visibility: "public" | "internal") => api.ticketMessage(clinicId, task.subjectId, body, visibility),
    status: (s: "waiting_on_staff" | "waiting_on_cyreva") => api.ticketStatus(clinicId, task.subjectId, s),
    unassign: () => api.ticketUnassign(clinicId, task.subjectId),
  };

  const executors: Record<string, (input: any) => Promise<Done>> = {
    async request_allowed_action(input) {
      const want = guards.allowedAction(context as AlertFacts, input);
      if (!want || !requestAction) return no("not_available");
      const r = check(await requestAction(want));
      if (r.status === 200 || r.status === 201) {
        return yes(DECISIONS[String(r.body?.outcome)] ?? "The platform recorded the request.");
      }
      // Detection has not answered yet, declined, or the alert has ended: nothing was requested, and that is not the model's doing.
      if (r.status === 409) return yes("The platform did not take a request for this alert now. Say in the notice that no action was requested.");
      return no("rejected_by_api");
    },
    async write_incident_notice(input) {
      if (!guards.plainText(input.whatHappened) || !guards.plainText(input.managerShouldDo)) return no("text_not_allowed");
      if (!guards.noApprovalWords(input.whatHappened) || !guards.noApprovalWords(input.managerShouldDo)) return no("text_not_allowed");
      const r = check(await api.update(clinicId, task.id, { body: input }));
      // 409: this task already has its notice (it was written before the task was taken up again).
      if (r.status === 201 || r.status === 409) return yes("The notice was recorded.");
      return no(r.status === 400 ? "text_not_allowed" : "rejected_by_api");
    },
    async reply_to_staff(input) {
      if (kind !== "ticket") return no("not_available");
      // A security ticket is not answered by the model, whatever it asks for.
      if (!guards.replyAllowed(context as TicketFacts)) return no("not_available");
      if (!guards.plainText(input.body)) return no("text_not_allowed");
      // 409 with_person or stale_task: a person took the ticket, or the clinic wrote again. Nothing is sent.
      const r = mine(await ticket.say(input.body, "public"));
      if (r.status !== 201) return no(r.status === 400 ? "text_not_allowed" : "rejected_by_api");
      // If the clinic wrote in between, the API leaves the ticket open (409) and that message becomes a task of its own.
      check(await ticket.status("waiting_on_staff"));
      return yes("The reply was sent.");
    },
    async add_internal_note(input) {
      if (kind !== "ticket") return no("not_available");
      if (!guards.plainText(input.body)) return no("text_not_allowed");
      const r = mine(await ticket.say(input.body, "internal"));
      if (r.status !== 201) return no(r.status === 400 ? "text_not_allowed" : "rejected_by_api");
      return yes("The note was added.");
    },
    async escalate_to_person(input) {
      if (kind !== "ticket") return no("not_available");
      if (!guards.plainText(input.note)) return no("text_not_allowed");
      // The reason is one of a fixed list and is written by this code; the model's note follows as a message of its own.
      const r = mine(await ticket.say(`Handed to a person by the AI operator. Reason: ${String(input.reason).replace(/_/g, " ")}.`, "internal"));
      if (r.status !== 201) return no("rejected_by_api");
      const note = mine(await ticket.say(input.note, "internal"));
      mine(await ticket.status("waiting_on_cyreva"));
      mine(await ticket.unassign());
      return note.status === 201 ? yes("The ticket was handed to a person.") : yes("The ticket was handed to a person; the note was not accepted.");
    },
  };

  /** One tool call of the model: checked, then carried out or refused. Returns what the model is told. */
  async function dispatch(call: ToolCall): Promise<{ text: string; isError: boolean }> {
    const known = Object.hasOwn(TOOLS, call.name);
    const refuse = async (code: string) => {
      state.refused++;
      // The name is recorded only if it is one of the operator's own; a name the model made up is "unknown".
      check(await api.refusal(clinicId, task.id, known ? call.name : "unknown", code));
      log({ event: "call_refused", clinicId, taskId: task.id, kind, tool: known ? call.name : "unknown", code, refused: state.refused });
      return { text: REFUSED, isError: true };
    };
    if (!guards.toolForTask(kind, call.name)) return refuse(known ? "wrong_task" : "unknown_tool");
    const tool = TOOLS[call.name];
    const run = executors[call.name];
    if (!tool || !run) return refuse("unknown_tool"); // there is no code for it, whatever was asked
    if (!guards.validInput(tool.inputSchema, call.input)) return refuse("invalid_arguments");
    const when = guards.callAllowedNow(tool, state);
    if (when !== "ok") return refuse(when);
    const done = await run(call.input);
    if (!done.ok) return refuse(done.code);
    state.done[tool.name] = (state.done[tool.name] ?? 0) + 1;
    if (tool.final) state.finished = true;
    return { text: done.text, isError: false };
  }

  /** The model produced nothing usable: the code says so itself, and a person takes over. */
  async function fallback(reason: Fallback): Promise<Outcome> {
    if (kind === "ticket") {
      if (state.finished) return finished();
      // If a person has taken the ticket meanwhile, the API says so and nothing is written (Ended).
      const said = mine(await ticket.say(`The AI operator did not answer this ticket (${reason.replace(/_/g, " ")}). It needs a person.`, "internal"));
      // Not written: the task is not over. It ends as an API failure and is taken up again (or, in the end, written by the platform).
      if (said.status !== 201) throw new Error("the note was not recorded");
      mine(await ticket.status("waiting_on_cyreva"));
      mine(await ticket.unassign());
      return reason;
    }
    if (state.finished) return finished();
    const r = check(await api.update(clinicId, task.id, { fallback: reason }));
    // 409: the task has its notice already. Anything else: not written, so the task is not over (see above).
    if (r.status !== 201 && r.status !== 409) throw new Error("the notice was not recorded");
    return reason;
  }
  const finished = (): Outcome => (kind !== "ticket" ? "completed" : (state.done.reply_to_staff ?? 0) > 0 ? "replied" : "escalated");
  const allowedModels = deps.modelIds ?? [];

  async function converse(): Promise<Outcome> {
    const prompt = buildPrompt(kind, context, guards.dataBlock);
    const tools = toolsFor(kind, context);
    const messages: Msg[] = [{ role: "user", text: prompt.user }];
    for (;;) {
      if (stopped) throw new Stopped();
      // The task's own time is up: no further model call, however quick each one is.
      if (halt.signal.aborted) return fallback("fallback_timeout");
      if (!guards.withinBounds(usage.turns, usage.inputTokens + usage.outputTokens)) return fallback("fallback_budget");
      const signal = AbortSignal.any([halt.signal, AbortSignal.timeout(timing.modelCallMs)]);
      let res: unknown;
      usage.turns++;
      try {
        // The race makes the limit hold even for a client that ignores the signal.
        res = await Promise.race([
          model.complete({ system: prompt.system, messages, tools, maxTokens: timing.maxTokensPerCall, signal }),
          new Promise<never>((_resolve, reject) => {
            const give = () => reject(new ModelError("timeout"));
            if (signal.aborted) give();
            else signal.addEventListener("abort", give, { once: true });
          }),
        ]);
      } catch (err) {
        if (stopped) throw new Stopped();
        const timedOut = signal.aborted || (err instanceof ModelError && err.kind === "timeout");
        log({ event: "model_failed", clinicId, taskId: task.id, kind, reason: timedOut ? "timeout" : err instanceof ModelError ? err.kind : "error" });
        return fallback(timedOut ? "fallback_timeout" : "fallback_model_error");
      }
      if (stopped) throw new Stopped();
      if (!isModelResponse(res)) return fallback("fallback_model_error");
      usage.inputTokens += res.usage.inputTokens;
      usage.outputTokens += res.usage.outputTokens;
      // The id is the provider's claim: recorded only if it is one this operator was configured with.
      usage.modelId = allowedModels.includes(res.modelId) ? res.modelId : "other";
      if (res.stop === "refusal" || res.stop === "other") return fallback("fallback_model_error");
      if (res.stop === "max_tokens") return fallback("fallback_budget");
      // Tools run only when the model stopped in order to use them.
      if (res.stop !== "tool_use" || res.toolCalls.length === 0) return state.finished ? finished() : fallback("fallback_no_result");

      const results: { toolCallId: string; text: string; isError: boolean }[] = [];
      for (const call of res.toolCalls) {
        // A model that has been refused this often is not listened to any further, not even for
        // the rest of this turn: whatever it would say next to a member of staff is not sent.
        if (!guards.refusalsLeft(state.refused)) break;
        results.push({ toolCallId: call.id, ...(await dispatch(call)) });
      }
      if (!guards.refusalsLeft(state.refused)) return fallback("fallback_refusals");
      if (state.finished) return finished();
      messages.push({ role: "assistant", text: res.text, toolCalls: res.toolCalls, opaque: res.opaque }, { role: "tool_results", results });
    }
  }

  /**
   * A ticket task taken up again: if the first attempt got as far as
   * answering, it is not answered twice; if it got as far as the hand-over
   * line this code writes (the platform says so: handOverBegun), only the
   * status change and the unassignment are finished. No model call either way.
   */
  async function resumed(): Promise<Outcome | null> {
    if (kind !== "ticket" || task.attempt <= 1) return null;
    const c = context as { handOverBegun?: unknown; ticket?: { status?: unknown }; messages?: { authorKind?: unknown }[] };
    const status = c.ticket?.status;
    if (status === "waiting_on_staff") return "replied";
    if (status !== "open") return "escalated"; // with a person already
    if (c.handOverBegun === true) {
      mine(await ticket.status("waiting_on_cyreva"));
      mine(await ticket.unassign());
      return "escalated";
    }
    if (c.messages?.at(-1)?.authorKind === "ai_operator") {
      check(await ticket.status("waiting_on_staff"));
      return "replied";
    }
    return null;
  }

  let outcome: Outcome;
  try {
    outcome = (await resumed()) ?? (await converse());
  } catch (err) {
    if (err instanceof Stopped || stopped) outcome = "stopped";
    else if (err instanceof Ended) outcome = err.outcome;
    else {
      outcome = "api_error";
      log({ event: "task_error", clinicId, taskId: task.id, kind, reason: err instanceof ApiUnavailable ? "api_unavailable" : "error" });
    }
  } finally {
    clearTimeout(deadline);
    clearInterval(beat);
  }

  // The record of the task: a fixed word and counts. "api_error" is not the
  // end of it: the platform makes the task due again, counts the attempt,
  // and after the third writes the note or the notice for a person itself.
  // If the record cannot be written at all (the clinic is switched off, the
  // API is away), the lease runs out and the same happens.
  let recorded = false;
  try {
    const r = await api.finish(clinicId, task.id, {
      outcome,
      turns: usage.turns,
      inputTokens: usage.inputTokens,
      outputTokens: usage.outputTokens,
      ...(usage.modelId ? { modelId: usage.modelId } : {}),
    });
    recorded = r.status === 200;
  } catch {
    recorded = false;
  }
  log({ event: "task_finished", clinicId, taskId: task.id, kind, outcome, recorded, turns: usage.turns, refused: state.refused, tokens: usage.inputTokens + usage.outputTokens });
  return outcome;
}

export { LIMITS };
