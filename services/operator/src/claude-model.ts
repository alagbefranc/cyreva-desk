/**
 * The ModelClient for the Claude Messages API, with tool use.
 *
 * NOT EXERCISED. No request has ever been sent with this adapter: there is
 * no API key where this was written and tested. What is tested is the
 * mapping in both directions, against an injected `create` (see
 * test/claude-model.test.ts). Whether the API accepts the request as built
 * here, and how the model then behaves, is unverified (ADR 0011).
 *
 * The request, and why:
 *  - `client.beta.messages.create`, not streaming: answers here are short
 *    (max_tokens is a few thousand) and the call has its own timeout.
 *  - No `thinking` parameter: on the default model thinking is always on and
 *    any explicit setting but "adaptive" is refused. Depth is set by
 *    `output_config.effort`.
 *  - `tool_choice: auto`: the default model refuses a forced tool. That the
 *    model ends with one of the task's tools is asked for in the system
 *    text and checked by the task's code, which falls back if it does not.
 *  - Tools are `strict`, so the API holds the model's arguments to the
 *    schema. Strict schemas take no length limits, so those are removed
 *    from what is sent and stay in the operator's own check, which runs
 *    on every call whatever the API promised.
 *  - `fallbacks: "default"` with its beta: a request the default model's
 *    safety classifiers decline is retried by the API on another model. A
 *    response that still ends in `refusal` is a failed call here.
 *  - The assistant's turns are replayed exactly as they came
 *    (`response.content`, kept in `opaque`), and the history only grows:
 *    the API requires both for thinking blocks.
 *  - Retries with backoff are the SDK's (`maxRetries`, for connection
 *    errors, 408, 409, 429 and 5xx), as is the timeout. There is no second
 *    retry loop around it.
 *
 * The API key is read by the SDK from ANTHROPIC_API_KEY. This file never
 * reads, logs or passes it on. An error's message is never logged or
 * rethrown: it may repeat what was sent.
 */
import Anthropic from "@anthropic-ai/sdk";
import { ModelError, type ModelClient, type ModelRequest, type ModelResponse, type Msg, type ObjectSchema, type ToolCall } from "./model.ts";

export const FALLBACK_BETA = "server-side-fallback-2026-07-01";
export const EFFORTS = ["low", "medium", "high", "xhigh", "max"] as const;
export type Effort = (typeof EFFORTS)[number];

export interface ClaudeOptions {
  /** The model id, as the API names it. */
  model: string;
  effort: Effort;
  /** For one call, in milliseconds. */
  timeoutMs: number;
  maxRetries: number;
  /** For tests: stands in for `client.beta.messages.create`. */
  create?: CreateFn;
}

/** The request body sent, and the part of the response that is read. */
export type CreateFn = (
  body: Record<string, unknown>,
  options: { signal: AbortSignal; timeout: number; maxRetries: number },
) => Promise<unknown>;

interface RawResponse {
  content: unknown[];
  stop_reason: string | null;
  model: string;
  usage: { input_tokens: number; output_tokens: number; cache_creation_input_tokens?: number | null; cache_read_input_tokens?: number | null };
}

/** The schema as a strict tool takes it: the same, without the length limits strict mode does not support. */
export function strictSchema(schema: ObjectSchema): Record<string, unknown> {
  const properties: Record<string, unknown> = {};
  for (const [name, p] of Object.entries(schema.properties)) {
    if (p.type === "string") {
      properties[name] = { type: "string", ...(p.description ? { description: p.description } : {}), ...(p.enum ? { enum: [...p.enum] } : {}) };
    } else {
      properties[name] = { type: "boolean", ...(p.description ? { description: p.description } : {}) };
    }
  }
  return { type: "object", properties, required: [...schema.required], additionalProperties: false };
}

function toMessages(messages: Msg[]): unknown[] {
  return messages.map((m) => {
    if (m.role === "user") return { role: "user", content: m.text };
    if (m.role === "assistant") {
      // Exactly what the API returned for this turn, thinking blocks included.
      if (Array.isArray(m.opaque)) return { role: "assistant", content: m.opaque };
      return {
        role: "assistant",
        content: [
          ...(m.text ? [{ type: "text", text: m.text }] : []),
          ...m.toolCalls.map((c) => ({ type: "tool_use", id: c.id, name: c.name, input: c.input })),
        ],
      };
    }
    return {
      role: "user",
      content: m.results.map((r) => ({ type: "tool_result", tool_use_id: r.toolCallId, content: r.text, ...(r.isError ? { is_error: true } : {}) })),
    };
  });
}

export function buildRequest(opts: Pick<ClaudeOptions, "model" | "effort">, req: ModelRequest): Record<string, unknown> {
  return {
    model: opts.model,
    max_tokens: req.maxTokens,
    system: req.system,
    messages: toMessages(req.messages),
    tools: req.tools.map((t) => ({ name: t.name, description: t.description, input_schema: strictSchema(t.inputSchema), strict: true })),
    tool_choice: { type: "auto" },
    output_config: { effort: opts.effort },
    betas: [FALLBACK_BETA],
    fallbacks: "default",
  };
}

const MODEL_ID = /^[a-z0-9.-]{1,64}$/;

export function readResponse(raw: unknown, requestedModel: string): ModelResponse {
  const r = raw as RawResponse;
  if (typeof r !== "object" || r === null || !Array.isArray(r.content) || typeof r.usage !== "object" || r.usage === null) {
    throw new ModelError("invalid_response");
  }
  let text = "";
  const toolCalls: ToolCall[] = [];
  for (const b of r.content as Record<string, unknown>[]) {
    if (typeof b !== "object" || b === null) throw new ModelError("invalid_response");
    if (b.type === "text" && typeof b.text === "string") text += b.text;
    else if (b.type === "tool_use" && typeof b.id === "string" && typeof b.name === "string") toolCalls.push({ id: b.id, name: b.name, input: b.input });
    // Thinking and anything else: kept in `opaque` for the replay, not read.
  }
  const stop: ModelResponse["stop"] =
    r.stop_reason === "end_turn"
      ? "end"
      : r.stop_reason === "tool_use"
        ? "tool_use"
        : r.stop_reason === "max_tokens"
          ? "max_tokens"
          : r.stop_reason === "refusal"
            ? "refusal"
            : "other"; // schema_enforcement_failed, pause_turn, model_context_window_exceeded, ...
  const u = r.usage;
  return {
    text,
    // Tool calls are acted on only when the model stopped in order to use them. A response that
    // failed schema enforcement, was cut off or was declined has none that may run.
    toolCalls: stop === "tool_use" ? toolCalls : [],
    stop,
    usage: {
      inputTokens: (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0),
      outputTokens: u.output_tokens ?? 0,
    },
    // The model that answered; under a fallback not the one asked for.
    modelId: typeof r.model === "string" && MODEL_ID.test(r.model) ? r.model : requestedModel,
    opaque: r.content,
  };
}

export function claudeModel(opts: ClaudeOptions): ModelClient {
  let create = opts.create;
  return {
    async complete(req) {
      if (!create) {
        // Made on first use, so that a process that never calls the model needs no key.
        const client = new Anthropic({ timeout: opts.timeoutMs, maxRetries: opts.maxRetries });
        create = (body, options) => client.beta.messages.create(body as unknown as Parameters<typeof client.beta.messages.create>[0], options);
      }
      let raw: unknown;
      try {
        raw = await create(buildRequest(opts, req), { signal: req.signal, timeout: opts.timeoutMs, maxRetries: opts.maxRetries });
      } catch (err) {
        if (err instanceof ModelError) throw err;
        const name = (err as { name?: string } | null)?.name ?? "";
        const timedOut = req.signal.aborted || err instanceof Anthropic.APIConnectionTimeoutError || err instanceof Anthropic.APIUserAbortError || name === "AbortError";
        throw new ModelError(timedOut ? "timeout" : "unavailable");
      }
      return readResponse(raw, opts.model);
    },
  };
}
