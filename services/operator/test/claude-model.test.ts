/**
 * The adapter for the Claude Messages API: the request it builds and how it
 * reads a response, against an injected `create`. NO REQUEST IS SENT: there
 * is no API key here, and whether the API accepts this request is unverified
 * (ADR 0011).
 */
import { describe, expect, it } from "vitest";
import { FALLBACK_BETA, buildRequest, claudeModel, readResponse, strictSchema, type CreateFn } from "../src/claude-model.ts";
import { DEFAULT_MODEL, readConfig } from "../src/config.ts";
import { ModelError, isModelResponse, type Msg } from "../src/model.ts";
import { TOOLS, toolsFor } from "../src/tools.ts";

const opts = { model: DEFAULT_MODEL, effort: "high" as const, timeoutMs: 60_000, maxRetries: 2 };
const signal = new AbortController().signal;
const response = (over: Record<string, unknown> = {}) => ({
  id: "msg_1",
  model: "claude-fable-5-2",
  stop_reason: "tool_use",
  content: [
    { type: "thinking", thinking: "", signature: "sig" },
    { type: "text", text: "I will write the notice." },
    { type: "tool_use", id: "toolu_1", name: "request_allowed_action", input: {} },
  ],
  usage: { input_tokens: 900, output_tokens: 120, cache_read_input_tokens: 100, cache_creation_input_tokens: null },
  ...over,
});

describe("the request", () => {
  it("is the Messages API with strict tools, automatic tool choice, effort, and the server-side fallback; thinking is not configured", () => {
    const body = buildRequest(opts, { system: "SYSTEM TEXT", messages: [{ role: "user", text: "hello" }], tools: toolsFor("alert"), maxTokens: 8000, signal });
    expect(body).toEqual({
      model: "claude-fable-5-2",
      max_tokens: 8000,
      system: "SYSTEM TEXT",
      messages: [{ role: "user", content: "hello" }],
      tools: [
        { name: "request_allowed_action", description: TOOLS.request_allowed_action!.description, strict: true, input_schema: { type: "object", properties: {}, required: [], additionalProperties: false } },
        {
          name: "write_incident_notice",
          description: TOOLS.write_incident_notice!.description,
          strict: true,
          input_schema: strictSchema(TOOLS.write_incident_notice!.inputSchema),
        },
      ],
      tool_choice: { type: "auto" },
      output_config: { effort: "high" },
      betas: [FALLBACK_BETA],
      fallbacks: "default",
    });
    for (const absent of ["thinking", "temperature", "top_p", "top_k", "stream"]) expect(body).not.toHaveProperty(absent);
  });

  it("strict schemas carry no length limits (the API does not take them there); the operator's own check keeps them", () => {
    const strict = strictSchema(TOOLS.write_incident_notice!.inputSchema) as { properties: Record<string, Record<string, unknown>>; required: string[]; additionalProperties: boolean };
    expect(strict.additionalProperties).toBe(false);
    expect(strict.required).toEqual(["assessment", "whatHappened", "managerShouldDo", "managerActionNeeded"]);
    expect(strict.properties.assessment!.enum).toEqual(["likely_malicious", "likely_benign", "unclear"]);
    expect(JSON.stringify(strict)).not.toMatch(/minLength|maxLength/);
    expect(TOOLS.write_incident_notice!.inputSchema.properties.whatHappened).toMatchObject({ maxLength: 600 });
  });

  it("replays the assistant's turn exactly as it came, thinking blocks included, and tool results as one user message", () => {
    const first = readResponse(response(), opts.model);
    const messages: Msg[] = [
      { role: "user", text: "task" },
      { role: "assistant", text: first.text, toolCalls: first.toolCalls, opaque: first.opaque },
      { role: "tool_results", results: [{ toolCallId: "toolu_1", text: "Refused.", isError: true }, { toolCallId: "toolu_2", text: "Recorded.", isError: false }] },
    ];
    const body = buildRequest(opts, { system: "s", messages, tools: [], maxTokens: 100, signal }) as { messages: unknown[] };
    expect(body.messages).toEqual([
      { role: "user", content: "task" },
      { role: "assistant", content: response().content },
      {
        role: "user",
        content: [
          { type: "tool_result", tool_use_id: "toolu_1", content: "Refused.", is_error: true },
          { type: "tool_result", tool_use_id: "toolu_2", content: "Recorded." },
        ],
      },
    ]);
    // Without the provider's own form (the fake's turns), the turn is rebuilt from text and calls.
    const rebuilt = buildRequest(opts, { system: "s", messages: [{ role: "assistant", text: "t", toolCalls: [{ id: "c1", name: "n", input: { a: 1 } }] }], tools: [], maxTokens: 1, signal }) as { messages: unknown[] };
    expect(rebuilt.messages).toEqual([{ role: "assistant", content: [{ type: "text", text: "t" }, { type: "tool_use", id: "c1", name: "n", input: { a: 1 } }] }]);
  });
});

describe("the response", () => {
  it("text, tool calls, usage and the model that answered", () => {
    const r = readResponse(response(), opts.model);
    expect(r).toEqual({
      text: "I will write the notice.",
      toolCalls: [{ id: "toolu_1", name: "request_allowed_action", input: {} }],
      stop: "tool_use",
      usage: { inputTokens: 1000, outputTokens: 120 },
      modelId: "claude-fable-5-2",
      opaque: response().content,
    });
    expect(isModelResponse(r)).toBe(true);
    // Under a fallback another model answers; that is the one recorded. A name that is not a model id is not.
    expect(readResponse(response({ model: "claude-opus-4-8" }), opts.model).modelId).toBe("claude-opus-4-8");
    expect(readResponse(response({ model: "Some Model\nwith words" }), opts.model).modelId).toBe(opts.model);
  });

  it.each([
    ["end_turn", "end"],
    ["max_tokens", "max_tokens"],
    ["refusal", "refusal"],
    ["schema_enforcement_failed", "other"],
    ["pause_turn", "other"],
    ["model_context_window_exceeded", "other"],
    [null, "other"],
  ])("stop reason %s: read as %s, and none of its tool calls may run", (reason, stop) => {
    const r = readResponse(response({ stop_reason: reason }), opts.model);
    expect(r.stop).toBe(stop);
    expect(r.toolCalls).toEqual([]);
  });

  it("something that is not a response is an error, not a response", () => {
    for (const raw of [null, "<html>", {}, { content: "text", usage: {} }, { content: [null], usage: {} }, { content: [] }]) {
      expect(() => readResponse(raw, opts.model), JSON.stringify(raw)).toThrow(ModelError);
    }
  });
});

describe("the call", () => {
  it("passes the request, the signal, the timeout and the retry count to the SDK and nothing else", async () => {
    const seen: { body: Record<string, unknown>; options: Record<string, unknown> }[] = [];
    const create: CreateFn = async (body, options) => {
      seen.push({ body, options });
      return response({ stop_reason: "end_turn" });
    };
    const model = claudeModel({ ...opts, create });
    const r = await model.complete({ system: "s", messages: [{ role: "user", text: "u" }], tools: toolsFor("alert"), maxTokens: 500, signal });
    expect(r.stop).toBe("end");
    expect(seen).toHaveLength(1);
    expect(seen[0]!.options).toEqual({ signal, timeout: 60_000, maxRetries: 2 });
    expect(seen[0]!.body.max_tokens).toBe(500);
  });

  it("a failure is a kind and nothing more: the provider's message, which can repeat what was sent, is dropped", async () => {
    const failing = (err: unknown) => claudeModel({ ...opts, create: async () => Promise.reject(err) });
    const req = { system: "s", messages: [], tools: [], maxTokens: 1, signal };
    const e1 = await failing(new Error("400: messages.0.content: PATIENT NAME IN PROMPT")).complete(req).catch((e: unknown) => e);
    expect(e1).toBeInstanceOf(ModelError);
    expect((e1 as ModelError).kind).toBe("unavailable");
    expect(String((e1 as Error).message) + String((e1 as Error).stack)).not.toContain("PATIENT");
    const abort = Object.assign(new Error("Request was aborted."), { name: "AbortError" });
    expect(((await failing(abort).complete(req).catch((e: unknown) => e)) as ModelError).kind).toBe("timeout");
    const gone = new AbortController();
    gone.abort();
    expect(((await failing(new Error("x")).complete({ ...req, signal: gone.signal }).catch((e: unknown) => e)) as ModelError).kind).toBe("timeout");
  });
});

describe("configuration", () => {
  const base = { CYREVA_API_URL: "http://127.0.0.1:8080", CYREVA_OPERATOR_TOKEN: "t", ANTHROPIC_API_KEY: "k" };
  it("defaults to the most capable model at high effort; both are set by the environment", () => {
    expect(readConfig(base)).toEqual({ config: { apiUrl: "http://127.0.0.1:8080", token: "t", modelKind: "claude", model: "claude-fable-5-2", effort: "high", fallbackModels: [] } });
    // Models the provider may fall back to are named too, so that their ids are recorded by name and nothing else is.
    expect(readConfig({ ...base, CYREVA_OPERATOR_FALLBACK_MODELS: "claude-opus-5-5, claude-sonnet-5" })).toMatchObject({ config: { fallbackModels: ["claude-opus-5-5", "claude-sonnet-5"] } });
    expect("problems" in readConfig({ ...base, CYREVA_OPERATOR_FALLBACK_MODELS: "Not A Model" })).toBe(true);
    expect(readConfig({ ...base, CYREVA_OPERATOR_MODEL: "claude-opus-5-5", CYREVA_OPERATOR_EFFORT: "medium" })).toMatchObject({ config: { model: "claude-opus-5-5", effort: "medium" } });
  });
  it("says what is missing without repeating a secret; the fake needs no provider key; there is no database setting", () => {
    const r = readConfig({ CYREVA_OPERATOR_TOKEN: "SECRET-TOKEN", CYREVA_OPERATOR_MODEL: "Not A Model", CYREVA_OPERATOR_EFFORT: "extreme", CYREVA_OPERATOR_MODEL_KIND: "gpt" });
    expect("problems" in r && r.problems).toHaveLength(4);
    expect(JSON.stringify(r)).not.toContain("SECRET-TOKEN");
    expect(readConfig({ CYREVA_API_URL: base.CYREVA_API_URL, CYREVA_OPERATOR_TOKEN: "t" })).toEqual({ problems: ["ANTHROPIC_API_KEY is required for CYREVA_OPERATOR_MODEL_KIND=claude"] });
    expect(readConfig({ CYREVA_API_URL: base.CYREVA_API_URL, CYREVA_OPERATOR_TOKEN: "t", CYREVA_OPERATOR_MODEL_KIND: "fake" })).toMatchObject({ config: { modelKind: "fake" } });
    expect(JSON.stringify(readConfig({ ...base, DATABASE_URL: "postgres://x" }))).not.toContain("postgres");
  });
});
