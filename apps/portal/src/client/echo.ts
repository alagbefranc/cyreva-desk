/**
 * What a manager approves or refuses.
 *
 * The API dispatches a stored request only if the approval sends back exactly
 * the action, the target and the parameters of that request. The portal
 * builds ONE frozen object from the row it shows. The card renders it, the
 * confirmation dialog renders it again, and the request body is
 * `JSON.stringify` of that same object: what is shown is what is sent.
 */
import type { ActionRow } from "./decode.ts";

export interface Echo {
  readonly action: string;
  readonly targetId: string;
  readonly params: Readonly<Record<string, string>>;
}

/** Member order is fixed (action, targetId, params) and parameter names are sorted, so the JSON of one request is always the same text. */
export function buildEcho(row: Pick<ActionRow, "action" | "targetId" | "params">): Echo {
  const params: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const name of Object.keys(row.params).sort()) params[name] = row.params[name]!;
  return Object.freeze({ action: row.action, targetId: row.targetId, params: Object.freeze(params) });
}

export function echoJson(echo: Echo): string {
  return JSON.stringify(echo);
}

/** The parameters in the order they are shown and sent. */
export function echoParams(echo: Echo): [string, string][] {
  return Object.keys(echo.params).map((name) => [name, echo.params[name]!]);
}

export function sameEcho(a: Echo, b: Echo): boolean {
  return echoJson(a) === echoJson(b);
}
