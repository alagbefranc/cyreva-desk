/**
 * The operator's configuration, from the environment. Two secrets exist:
 * the operator's API token (CYREVA_OPERATOR_TOKEN) and the model provider's
 * key (ANTHROPIC_API_KEY, which only the provider's SDK reads). Neither is
 * ever logged, echoed in an error, or written anywhere.
 */
import { EFFORTS, type Effort } from "./claude-model.ts";

/** The most capable Claude model at the time of writing. See ADR 0011 for what that choice requires of data retention. */
export const DEFAULT_MODEL = "claude-fable-5-2";

export interface Config {
  apiUrl: string;
  token: string;
  modelKind: "claude" | "fake";
  model: string;
  /** Other model ids that may answer (the provider's fallback) and may be recorded by name. Anything else is recorded as "other". */
  fallbackModels: string[];
  effort: Effort;
}

export function readConfig(env: Record<string, string | undefined>): { config: Config } | { problems: string[] } {
  const problems: string[] = [];
  const apiUrl = env.CYREVA_API_URL ?? "";
  if (!/^https?:\/\/[^\s]+$/.test(apiUrl)) problems.push("CYREVA_API_URL must be the address of the Cyreva API (http or https)");
  const token = env.CYREVA_OPERATOR_TOKEN ?? "";
  if (token === "") problems.push("CYREVA_OPERATOR_TOKEN is required (a token of kind ai_operator)");
  const modelKind = env.CYREVA_OPERATOR_MODEL_KIND ?? "claude";
  if (modelKind !== "claude" && modelKind !== "fake") problems.push('CYREVA_OPERATOR_MODEL_KIND must be "claude" or "fake"');
  const model = env.CYREVA_OPERATOR_MODEL ?? DEFAULT_MODEL;
  if (!/^[a-z0-9.-]{1,64}$/.test(model)) problems.push("CYREVA_OPERATOR_MODEL must be a model id");
  const fallbackModels = (env.CYREVA_OPERATOR_FALLBACK_MODELS ?? "").split(",").map((m) => m.trim()).filter((m) => m !== "");
  if (fallbackModels.length > 8 || fallbackModels.some((m) => !/^[a-z0-9.-]{1,64}$/.test(m))) {
    problems.push("CYREVA_OPERATOR_FALLBACK_MODELS must be at most eight model ids, separated by commas");
  }
  const effort = env.CYREVA_OPERATOR_EFFORT ?? "high";
  if (!(EFFORTS as readonly string[]).includes(effort)) problems.push(`CYREVA_OPERATOR_EFFORT must be one of ${EFFORTS.join(", ")}`);
  // Said without reading its value into anything: only whether it is there.
  if (modelKind === "claude" && !env.ANTHROPIC_API_KEY) problems.push("ANTHROPIC_API_KEY is required for CYREVA_OPERATOR_MODEL_KIND=claude");
  if (problems.length > 0) return { problems };
  return { config: { apiUrl, token, modelKind: modelKind as Config["modelKind"], model, fallbackModels, effort: effort as Effort } };
}
