/**
 * What has actually happened, worked out from what the API recorded.
 *
 * A policy outcome ("execute") is a decision, and a request's status
 * ("dispatched") is where the request is. Neither says that anything was
 * done on a computer: an isolation that was decided and sent can still be
 * waiting for the computer, can have failed there, or can have been a
 * practice run. The one sentence a manager reads first is made here, from
 * the result where there is one and from the request's state where there
 * is none, and it never says more than was reported.
 */
import { RESULT_SO_FAR } from "./strings.ts";

export interface RequestState {
  /** The policy engine's outcome for the request. */
  outcomeCode: string | null;
  statusCode: string | null;
  commandCode: string | null;
  resultCode: string | null;
  onComputer: boolean;
}

type Key = keyof typeof RESULT_SO_FAR;

function requestKey(r: RequestState): Key {
  const c = r.onComputer;
  switch (r.resultCode) {
    case "succeeded":
      return c ? "done" : "doneOther";
    case "failed":
      return c ? "failed" : "failedOther";
    case "refused":
      return c ? "refused" : "refusedOther";
    case "simulated":
      return "practice";
    case "cancelled":
      return "withdrawn";
    case null:
      break;
    default:
      return "unknown";
  }
  switch (r.statusCode) {
    case "pending_approval":
      return "waitingManager";
    case "declined":
      return "declined";
    case "approved_not_run":
      return "cannotYet";
    case "not_run":
      // Practice mode records a request and runs nothing.
      return r.outcomeCode === "shadow" ? "practiceOnly" : "notRun";
    case "cancelled":
      return "withdrawn";
    case "dispatched":
      if (r.commandCode === "queued") return c ? "waitingComputer" : "waitingOther";
      if (r.commandCode === "cancelled") return "withdrawn";
      // Sent or answered, and no result on record: nobody knows yet.
      return c ? "handedOver" : "handedOverOther";
    // The request says it ended, and no result is on record to say how: no more is claimed than that.
    case "completed":
      return c ? "done" : "doneOther";
    case "failed":
      return c ? "failed" : "failedOther";
    default:
      return "unknown";
  }
}

/** For an alert that led to a request. */
export function resultSoFar(r: RequestState): string {
  return RESULT_SO_FAR[requestKey(r)];
}

/** For an alert that led to no request: what the responder's decision alone means. Null when nothing was decided. */
export function resultWithoutRequest(outcomeCode: string | null, resultCode: string | null): string | null {
  if (resultCode !== null) return resultSoFar({ outcomeCode, statusCode: null, commandCode: null, resultCode, onComputer: true });
  switch (outcomeCode) {
    case null:
      return null;
    case "shadow":
      return RESULT_SO_FAR.practiceOnly;
    case "pause_and_escalate":
      return RESULT_SO_FAR.heldBack;
    case "deny":
    case "not_requested":
      return RESULT_SO_FAR.notAllowed;
    case "joined":
      return RESULT_SO_FAR.joined;
    case "require_approval":
      return RESULT_SO_FAR.waitingManager;
    default:
      // "execute" with no request on record, or a value this page does not know: nothing is claimed.
      return RESULT_SO_FAR.unknown;
  }
}

/**
 * Whether a manager's approval is on record for a request, for the one
 * answer that does not carry `decision` (GET alerts/:id). Only an approval
 * moves a request that needed one out of "waiting" into one of these.
 */
export function wasApproved(r: Pick<RequestState, "outcomeCode" | "statusCode">): boolean {
  return r.outcomeCode === "require_approval" && ["dispatched", "completed", "failed", "approved_not_run"].includes(r.statusCode ?? "");
}
