/**
 * The model, behind one interface. The operator's logic knows nothing about
 * a provider: it hands over a system text, the conversation so far and the
 * tools of the task, and gets back text and the tool calls the model asks
 * for. Two implementations: a scripted fake (fake-model.ts), which every
 * test runs against, and an adapter for the Claude Messages API
 * (claude-model.ts), which no test has ever sent a request with.
 *
 * Nothing a model returns is trusted. Its text is discarded; its tool calls
 * are requests that the task's code checks one by one (tools.ts).
 */

/** JSON Schema, as far as the operator uses it. */
export interface ObjectSchema {
  type: "object";
  properties: Record<string, PropertySchema>;
  required: string[];
  additionalProperties: false;
}
export type PropertySchema =
  | { type: "string"; description?: string; enum?: readonly string[]; minLength?: number; maxLength?: number }
  | { type: "boolean"; description?: string };

export interface ToolDef {
  name: string;
  description: string;
  inputSchema: ObjectSchema;
}

export interface ToolCall {
  id: string;
  name: string;
  input: unknown;
}

export type Msg =
  | { role: "user"; text: string }
  /** What the model said. `opaque` is the provider's own form of the turn, replayed unchanged. */
  | { role: "assistant"; text: string; toolCalls: ToolCall[]; opaque?: unknown }
  | { role: "tool_results"; results: { toolCallId: string; text: string; isError: boolean }[] };

export interface ModelRequest {
  system: string;
  messages: Msg[];
  tools: ToolDef[];
  maxTokens: number;
  signal: AbortSignal;
}

export interface ModelResponse {
  text: string;
  toolCalls: ToolCall[];
  stop: "end" | "tool_use" | "max_tokens" | "refusal" | "other";
  usage: { inputTokens: number; outputTokens: number };
  modelId: string;
  opaque?: unknown;
}

export interface ModelClient {
  complete(req: ModelRequest): Promise<ModelResponse>;
}

/**
 * A failure of the model or of the way to it. `kind` is all the operator
 * records: a provider's error message can repeat what was sent to it.
 */
export class ModelError extends Error {
  kind: "timeout" | "unavailable" | "invalid_response";
  constructor(kind: ModelError["kind"]) {
    super(`model ${kind}`);
    this.name = "ModelError";
    this.kind = kind;
  }
}

const STOPS = ["end", "tool_use", "max_tokens", "refusal", "other"];
const count = (n: unknown): n is number => typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= 100_000_000;

/**
 * Whether what came back has the shape of a ModelResponse at all. Anything
 * else (a string, an error page parsed as JSON, tool calls without ids) is a
 * failed call: the task is left to a person.
 */
export function isModelResponse(r: unknown): r is ModelResponse {
  if (typeof r !== "object" || r === null) return false;
  const x = r as Record<string, unknown>;
  if (typeof x.text !== "string" || typeof x.modelId !== "string" || !STOPS.includes(x.stop as string)) return false;
  if (!Array.isArray(x.toolCalls) || x.toolCalls.length > 32) return false;
  for (const c of x.toolCalls as unknown[]) {
    if (typeof c !== "object" || c === null) return false;
    const call = c as Record<string, unknown>;
    if (typeof call.id !== "string" || call.id.length === 0 || call.id.length > 200 || typeof call.name !== "string") return false;
  }
  const u = x.usage as Record<string, unknown> | undefined;
  return typeof u === "object" && u !== null && count(u.inputTokens) && count(u.outputTokens);
}
