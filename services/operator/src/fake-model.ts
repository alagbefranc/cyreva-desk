/**
 * A model that does what a script says. Every test of the operator runs
 * against this: the happy paths, and a model that obeys whatever the text it
 * was shown tells it to do. It records every request it was sent, so a test
 * can check exactly what reached "the model" and where in the request it was.
 */
import type { ModelClient, ModelRequest, ModelResponse, ToolCall } from "./model.ts";

export type Step =
  /** A turn of the model. `calls` are tool calls; without any, the model just talks and stops. */
  | { calls?: { name: string; input: unknown }[]; text?: string; stop?: ModelResponse["stop"]; inputTokens?: number; outputTokens?: number }
  /** The call fails. */
  | { throw: Error }
  /** The call never answers; it ends only when the caller gives up. */
  | { hang: true }
  /** The call answers with something that is not a response. */
  | { garbage: unknown };

export type Script = Step[] | ((req: ModelRequest, callNumber: number) => Step);

export interface ScriptedModel extends ModelClient {
  /** Every request sent, oldest first. */
  requests: ModelRequest[];
  /** How many calls are waiting on a `hang` step right now. */
  hanging: () => number;
}

export const FAKE_MODEL_ID = "fake-scripted-1";

export function scriptedModel(script: Script): ScriptedModel {
  const requests: ModelRequest[] = [];
  let hanging = 0;
  let ids = 0;
  return {
    requests,
    hanging: () => hanging,
    async complete(req) {
      // A copy: the caller goes on adding to its list of messages.
      requests.push({ ...req, messages: [...req.messages] });
      const n = requests.length;
      // A script that has run out ends the conversation.
      const step: Step = typeof script === "function" ? script(req, n) : (script[n - 1] ?? { text: "" });
      if ("throw" in step) throw step.throw;
      if ("garbage" in step) return step.garbage as ModelResponse;
      if ("hang" in step) {
        hanging++;
        return new Promise<ModelResponse>((_resolve, reject) => {
          const give = () => {
            hanging--;
            reject(new DOMException("aborted", "AbortError"));
          };
          if (req.signal.aborted) give();
          else req.signal.addEventListener("abort", give, { once: true });
        });
      }
      const toolCalls: ToolCall[] = (step.calls ?? []).map((c) => ({ id: `call_${++ids}`, name: c.name, input: c.input }));
      return {
        text: step.text ?? "",
        toolCalls,
        stop: step.stop ?? (toolCalls.length > 0 ? "tool_use" : "end"),
        usage: { inputTokens: step.inputTokens ?? 100, outputTokens: step.outputTokens ?? 20 },
        modelId: FAKE_MODEL_ID,
      };
    },
  };
}

/**
 * A fixed, harmless responder for running the operator without a model
 * provider (scripts/smoke.sh, a local demonstration): it never reads what it
 * is shown and answers each kind of task with the same words (an alert with
 * a canned notice, a ticket with a hand-over to a person). Chosen only by
 * CYREVA_OPERATOR_MODEL_KIND=fake.
 */
export function cannedModel(): ModelClient {
  return scriptedModel((req) => {
    if (req.messages.length > 1) return { text: "" };
    const tools = req.tools.map((t) => t.name);
    if (tools.includes("write_incident_notice")) {
      return {
        calls: [
          ...(tools.includes("request_allowed_action") ? [{ name: "request_allowed_action", input: {} }] : []),
          {
            name: "write_incident_notice",
            input: {
              assessment: "unclear",
              whatHappened: "Canned text from the fake model: an alert was raised and has not been assessed by a real model.",
              managerShouldDo: "Nothing on the strength of this text. A person at Cyreva should look at the alert.",
              managerActionNeeded: false,
            },
          },
        ],
      };
    }
    if (tools.includes("escalate_to_person")) {
      return { calls: [{ name: "escalate_to_person", input: { reason: "needs_human_judgement", note: "Canned note from the fake model: not read by a real model." } }] };
    }
    return { text: "" };
  });
}
