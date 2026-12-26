/**
 * Policy engine: the deterministic gate between the AI operator and anything
 * that can change a clinic's devices or accounts.
 *
 * The AI operator never calls device or account controls directly. It submits
 * a typed ActionRequest; this module decides what happens to it. Nothing in
 * here reads free text, so no wording in a ticket or email can widen what is
 * allowed. The function is pure: same inputs, same decision.
 */

export type Tier = 1 | 2 | 3;
export type TargetKind = "device" | "account" | "clinic" | "message";

interface ActionSpec {
  readonly tier: Tier;
  readonly target: TargetKind;
}

/**
 * Every action the platform can take. An action that is not listed here
 * cannot be requested. Tier 1 acts then reports, tier 2 acts then needs
 * confirmation, tier 3 asks first.
 */
export const ACTION_CATALOG = {
  "device.isolate": { tier: 1, target: "device" },
  "device.release": { tier: 1, target: "device" },
  "device.restart": { tier: 1, target: "device" },
  "device.patch": { tier: 1, target: "device" },
  "device.lock": { tier: 1, target: "device" },
  "account.revoke_sessions": { tier: 1, target: "account" },
  "account.lock": { tier: 1, target: "account" },
  "account.unlock": { tier: 1, target: "account" },
  "account.reset_password": { tier: 1, target: "account" },
  "message.block_sender": { tier: 1, target: "message" },
  "message.quarantine": { tier: 1, target: "message" },
  "account.disable_extended": { tier: 2, target: "account" },
  "clinic.change_policy": { tier: 2, target: "clinic" },
  "device.wipe": { tier: 3, target: "device" },
  "account.delete": { tier: 3, target: "account" },
  "account.offboard_permanent": { tier: 3, target: "account" },
  "data.delete": { tier: 3, target: "clinic" },
  "breach.notify_regulator": { tier: 3, target: "clinic" },
  "breach.notify_individuals": { tier: 3, target: "clinic" },
} as const satisfies Record<string, ActionSpec>;

export type ActionType = keyof typeof ACTION_CATALOG;

export function isActionType(value: string): value is ActionType {
  return Object.prototype.hasOwnProperty.call(ACTION_CATALOG, value);
}

/**
 * Who asks. "detection" is the platform itself acting on an alert by a fixed
 * rule (for example a touched decoy file leading to isolation). It is not a
 * person and not the AI operator, and it has no API token.
 */
export type Requester = "ai_operator" | "technician" | "manager" | "detection";

/**
 * True for a requester that acts with no person deciding at that moment: the
 * AI operator and detection. Everything that holds the AI operator back
 * holds these back: the kill switch ("no automatic actions"), the clinic's
 * autonomy grants (shadow mode without one) and the blast-radius limits,
 * which they share.
 */
export function isAutomatic(requester: Requester): boolean {
  return requester === "ai_operator" || requester === "detection";
}

/**
 * The only action a detection rule about a DEVICE may ask for, whatever the
 * alert. A rule that reacts to something a device reported must not be able
 * to wipe, delete or touch accounts.
 */
export const DETECTION_ACTIONS: ReadonlySet<ActionType> = new Set<ActionType>(["device.isolate"]);

/**
 * The requester id of the account takeover rules ("detection:account"), and
 * the only action they may ask for: ending an account's sign-in sessions.
 * Never a lock, a password reset or anything on a device. The database holds
 * the same pairing (action_requests_detection_scope, migration 0010).
 */
export const ACCOUNT_DETECTION_ID = "account";
export const ACCOUNT_DETECTION_ACTIONS: ReadonlySet<ActionType> = new Set<ActionType>(["account.revoke_sessions"]);

/** Whether the detection rule family `requesterId` may ask for `action`. One closed list per family. */
export function detectionMay(requesterId: string, action: ActionType): boolean {
  return (requesterId === ACCOUNT_DETECTION_ID ? ACCOUNT_DETECTION_ACTIONS : DETECTION_ACTIONS).has(action);
}

/** A manager's recorded approval of one specific tier 3 action. */
export interface Approval {
  readonly approverId: string;
  readonly approverRole: "manager" | "staff" | "technician" | "ai_operator";
  readonly clinicId: string;
  readonly action: string;
  readonly targetId: string;
  readonly approvedAt: Date;
}

export interface ActionRequest {
  readonly clinicId: string;
  /** Plain string on purpose: requests arrive from outside the type system. */
  readonly action: string;
  readonly targetId: string;
  readonly requestedBy: Requester;
  readonly requesterId: string;
  readonly approval?: Approval;
}

/** An action already executed for an automatic requester (the AI operator or detection), used for rate limiting. */
export interface PastAction {
  readonly action: ActionType;
  readonly targetId: string;
  readonly at: Date;
}

export interface Limits {
  /** Distinct targets of one kind the automatic requesters together may act on per clinic per window. */
  readonly maxTargetsPerWindow: Readonly<Record<TargetKind, number>>;
  readonly windowMs: number;
  /** Isolating this many devices in one window needs manager confirmation. */
  readonly multiIsolationThreshold: number;
  readonly approvalMaxAgeMs: number;
  readonly confirmationWindowMs: number;
}

export const DEFAULT_LIMITS: Limits = {
  maxTargetsPerWindow: { device: 5, account: 5, clinic: 1, message: 50 },
  windowMs: 60 * 60 * 1000,
  multiIsolationThreshold: 3,
  approvalMaxAgeMs: 15 * 60 * 1000,
  confirmationWindowMs: 24 * 60 * 60 * 1000,
};

export interface PolicyContext {
  readonly now: Date;
  readonly killSwitch: { readonly global: boolean; readonly clinic: boolean };
  /**
   * Action types the AI may execute on its own for this clinic. Anything
   * absent is in shadow mode: the AI decides, a person acts.
   */
  readonly automaticActions: ReadonlySet<ActionType>;
  /**
   * Actions executed for this clinic on the request of an automatic
   * requester (the AI operator and detection together), at least covering
   * the window. The name predates detection.
   */
  readonly recentAiActions: readonly PastAction[];
  readonly limits?: Limits;
}

export type Decision =
  | { readonly outcome: "execute"; readonly tier: Tier; readonly reason: string }
  | {
      readonly outcome: "execute_pending_confirmation";
      readonly tier: Tier;
      readonly reason: string;
      /** The action lapses back unless a manager confirms by this time. */
      readonly confirmBy: Date;
    }
  | { readonly outcome: "require_approval"; readonly tier: 3; readonly reason: string }
  | { readonly outcome: "shadow"; readonly tier: Tier; readonly reason: string }
  | { readonly outcome: "pause_and_escalate"; readonly tier: Tier; readonly reason: string }
  | { readonly outcome: "deny"; readonly reason: string };

function approvalProblem(req: ActionRequest, ctx: PolicyContext, limits: Limits): string | null {
  const a = req.approval;
  if (!a) return "no approval recorded";
  if (a.approverRole !== "manager") return "approver is not a clinic manager";
  if (a.approverId === req.requesterId) return "requester cannot approve their own request";
  if (a.clinicId !== req.clinicId || a.action !== req.action || a.targetId !== req.targetId) {
    return "approval does not match this clinic, action and target";
  }
  const age = ctx.now.getTime() - a.approvedAt.getTime();
  if (age < 0) return "approval is dated in the future";
  if (age > limits.approvalMaxAgeMs) return "approval has expired";
  return null;
}

export function evaluate(req: ActionRequest, ctx: PolicyContext): Decision {
  const limits = ctx.limits ?? DEFAULT_LIMITS;

  if (!isActionType(req.action)) {
    return { outcome: "deny", reason: `unknown action "${req.action}"` };
  }
  const action = req.action;
  const spec: ActionSpec = ACTION_CATALOG[action];
  const tier = spec.tier;
  const automatic = isAutomatic(req.requestedBy);

  // Kill switch: no automatic actions. The AI operator falls back to
  // notify-only and detection requests nothing that runs. People can still act.
  if (automatic && (ctx.killSwitch.global || ctx.killSwitch.clinic)) {
    return {
      outcome: "deny",
      reason:
        req.requestedBy === "ai_operator"
          ? "kill switch is on: AI operator is in notify-only mode"
          : "kill switch is on: no automatic actions",
    };
  }

  // Detection has a closed list of its own, checked before anything else
  // could let a request through.
  if (req.requestedBy === "detection" && !detectionMay(req.requesterId, action)) {
    return { outcome: "deny", reason: `detection may not request "${action}"` };
  }

  // Tier 3 always needs a fresh, matching approval from a clinic manager,
  // whoever asks. Autonomy settings can never lower this.
  if (tier === 3) {
    const problem = approvalProblem(req, ctx, limits);
    if (problem) return { outcome: "require_approval", tier: 3, reason: problem };
    return { outcome: "execute", tier, reason: "approved by clinic manager" };
  }

  if (!automatic) {
    return { outcome: "execute", tier, reason: `requested by ${req.requestedBy}` };
  }

  if (!ctx.automaticActions.has(action)) {
    return { outcome: "shadow", tier, reason: "action type has not been granted autonomy" };
  }

  // Blast-radius limit on distinct targets touched automatically (by the AI
  // operator or detection) recently.
  const windowStart = ctx.now.getTime() - limits.windowMs;
  const recent = ctx.recentAiActions.filter((p) => p.at.getTime() >= windowStart);
  const touched = new Set(
    recent.filter((p) => ACTION_CATALOG[p.action].target === spec.target).map((p) => p.targetId),
  );
  if (!touched.has(req.targetId) && touched.size >= limits.maxTargetsPerWindow[spec.target]) {
    return {
      outcome: "pause_and_escalate",
      tier,
      reason: `limit of ${limits.maxTargetsPerWindow[spec.target]} ${spec.target} targets per window reached`,
    };
  }

  const confirmBy = new Date(ctx.now.getTime() + limits.confirmationWindowMs);

  if (action === "device.isolate") {
    const isolated = new Set(
      recent.filter((p) => p.action === "device.isolate").map((p) => p.targetId),
    );
    isolated.add(req.targetId);
    if (isolated.size >= limits.multiIsolationThreshold) {
      return {
        outcome: "execute_pending_confirmation",
        tier: 2,
        reason: `${isolated.size} devices isolated in one window`,
        confirmBy,
      };
    }
  }

  if (tier === 2) {
    return {
      outcome: "execute_pending_confirmation",
      tier,
      reason: "tier 2 action: lapses unless the manager confirms",
      confirmBy,
    };
  }

  return { outcome: "execute", tier, reason: "tier 1 action with autonomy granted" };
}
