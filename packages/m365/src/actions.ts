/**
 * The account actions of the action catalogue that this version can carry
 * out in Microsoft 365. Everything else is refused, including
 * account.reset_password.
 */
import { GraphError, type CallOptions, type GraphClient } from "./graph.ts";

export const SUPPORTED_ACCOUNT_ACTIONS = ["account.revoke_sessions", "account.lock", "account.unlock"] as const;
export type SupportedAccountAction = (typeof SUPPORTED_ACCOUNT_ACTIONS)[number];

export function isSupportedAccountAction(action: string): action is SupportedAccountAction {
  return (SUPPORTED_ACCOUNT_ACTIONS as readonly string[]).includes(action);
}

export const NOT_SUPPORTED_DETAIL = "not supported by this connector version";

export interface ActionOutcome {
  status: "succeeded" | "failed" | "refused";
  /** A short sentence written here. Never text from a response. */
  detail: string;
  /**
   * Set on a failed account.lock whose first call succeeded: the account is
   * disabled in the tenant although the action as a whole failed.
   */
  accountDisabled?: true;
}

/** What went wrong, from the status and Graph's short error code only. */
export function describeGraphError(err: unknown): string {
  if (err instanceof GraphError) {
    if (err.kind === "http") return `HTTP ${err.status}${err.code ? ` ${err.code}` : ""}`;
    if (err.kind === "timeout") return "timed out; whether it took effect is unknown";
    if (err.kind === "network") return "connection failed; whether it took effect is unknown";
    if (err.kind === "deadline") return "ran out of time before the request was sent; this call changed nothing";
    return "unexpected response";
  }
  return "internal error";
}

type Writer = Pick<GraphClient, "revokeSignInSessions" | "setAccountEnabled">;

/**
 * Carries out one account action against the directory account accountId
 * (the Entra object ID) in tenantId. It does not decide whether the action
 * should run: the connector applies its safety rules before calling this.
 * opts.deadline bounds the whole action, both calls of a lock together.
 */
export async function executeAccountAction(
  graph: Writer,
  tenantId: string,
  action: string,
  accountId: string,
  opts: CallOptions = {},
): Promise<ActionOutcome> {
  if (!isSupportedAccountAction(action)) return { status: "refused", detail: NOT_SUPPORTED_DETAIL };
  if (action === "account.revoke_sessions") {
    try {
      await graph.revokeSignInSessions(tenantId, accountId, opts);
    } catch (err) {
      return { status: "failed", detail: `could not revoke sessions (${describeGraphError(err)})` };
    }
    return { status: "succeeded", detail: "sign-in sessions revoked" };
  }
  if (action === "account.unlock") {
    try {
      await graph.setAccountEnabled(tenantId, accountId, true, opts);
    } catch (err) {
      return { status: "failed", detail: `could not enable the account (${describeGraphError(err)})` };
    }
    return { status: "succeeded", detail: "account enabled" };
  }
  // account.lock: block sign-in first, then end the sessions that already exist.
  try {
    await graph.setAccountEnabled(tenantId, accountId, false, opts);
  } catch (err) {
    return { status: "failed", detail: `could not disable the account (${describeGraphError(err)})` };
  }
  try {
    await graph.revokeSignInSessions(tenantId, accountId, opts);
  } catch (err) {
    return {
      status: "failed",
      detail: `account disabled, but its sessions could not be revoked (${describeGraphError(err)})`,
      accountDisabled: true,
    };
  }
  return { status: "succeeded", detail: "account disabled and sign-in sessions revoked" };
}
