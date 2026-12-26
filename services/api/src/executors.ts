/**
 * What can actually be carried out today.
 *
 * The action catalogue (the policy engine) lists every action that can be
 * REQUESTED and decides who must agree first. Whether anything exists that
 * takes an agreed action and carries it out is a separate fact, and this
 * file is where it is written down. There are two executors:
 *
 *   - The device agent. Every device action goes to it: a command is queued,
 *     the gateway hands it over, and the agent answers with one result. The
 *     API cannot know what the agent on a given computer is able to do, so
 *     the agent has the last word: this version carries out four actions
 *     (AGENT_ACTIONS, the same list as agent/actions.go) and answers
 *     "refused" to every other one, device.wipe and device.patch included.
 *   - The Microsoft 365 connector, which is this platform's own code of the
 *     same release. It carries out three account actions
 *     (SUPPORTED_ACCOUNT_ACTIONS in @cyreva/m365) and no other, so no other
 *     account action is sent to it.
 *
 * Nothing takes anything else: no other account action (account.delete,
 * account.offboard_permanent, account.reset_password, ...), no clinic-level
 * action (data.delete, breach.notify_regulator, ...), no message action.
 *
 * One rule follows, applied in the one place a command is queued: a command
 * is queued only for an action that has an executor. For any other the
 * decision is recorded and audited and nothing is queued, so that no row
 * says "dispatched" about a command nobody will ever collect (ADR 0012,
 * "After the review").
 *
 * When an executor is added, add it here; executors.test.ts holds the
 * agent's list to the agent's own source.
 */
import { isSupportedAccountAction } from "@cyreva/m365";
import { ACTION_CATALOG, isActionType } from "@cyreva/policy-engine";

export type Executor = "agent" | "connector";

/** The actions this version of the device agent carries out. The same list as agent/actions.go. */
export const AGENT_ACTIONS = ["device.restart", "device.lock", "device.isolate", "device.release"] as const;

/** What a command for this action is handed to, or null when nothing takes it. */
export function executorOf(action: string): Executor | null {
  if (!isActionType(action)) return null;
  if (ACTION_CATALOG[action].target === "device") return "agent";
  if (isSupportedAccountAction(action)) return "connector";
  return null;
}

/** True when a command for this action has somewhere to go. Only then is one queued. */
export function isExecutable(action: string): boolean {
  return executorOf(action) !== null;
}

/**
 * True when the executor carries the action out in this version, rather
 * than answering "refused". False for device.wipe and device.patch, which
 * are sent to the agent and refused by it, and for everything that has no
 * executor.
 */
export function isSupported(action: string): boolean {
  return (AGENT_ACTIONS as readonly string[]).includes(action) || isSupportedAccountAction(action);
}
