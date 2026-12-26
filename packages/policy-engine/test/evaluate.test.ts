import { describe, expect, it } from "vitest";
import {
  ACTION_CATALOG,
  type ActionRequest,
  type ActionType,
  type Approval,
  type PastAction,
  type PolicyContext,
  ACCOUNT_DETECTION_ACTIONS,
  ACCOUNT_DETECTION_ID,
  DETECTION_ACTIONS,
  detectionMay,
  evaluate,
  isAutomatic,
} from "../src/index.ts";

const NOW = new Date("2027-01-10T03:00:00Z");
const CLINIC = "clinic-a";
const ALL = new Set(Object.keys(ACTION_CATALOG) as ActionType[]);

function ctx(over: Partial<PolicyContext> = {}): PolicyContext {
  return {
    now: NOW,
    killSwitch: { global: false, clinic: false },
    automaticActions: ALL,
    recentAiActions: [],
    ...over,
  };
}

function ai(action: string, targetId = "dev-1", approval?: Approval): ActionRequest {
  return {
    clinicId: CLINIC,
    action,
    targetId,
    requestedBy: "ai_operator",
    requesterId: "ai",
    ...(approval ? { approval } : {}),
  };
}

function approval(over: Partial<Approval> = {}): Approval {
  return {
    approverId: "mgr-1",
    approverRole: "manager",
    clinicId: CLINIC,
    action: "device.wipe",
    targetId: "dev-1",
    approvedAt: new Date(NOW.getTime() - 60_000),
    ...over,
  };
}

function past(action: ActionType, targetId: string, minutesAgo: number): PastAction {
  return { action, targetId, at: new Date(NOW.getTime() - minutesAgo * 60_000) };
}

describe("catalog", () => {
  it("denies actions that are not in the catalog", () => {
    expect(evaluate(ai("device.run_shell"), ctx()).outcome).toBe("deny");
  });

  it("is not fooled by inherited object keys", () => {
    expect(evaluate(ai("constructor"), ctx()).outcome).toBe("deny");
    expect(evaluate(ai("__proto__"), ctx()).outcome).toBe("deny");
  });

  it("keeps every irreversible action in tier 3", () => {
    const irreversible: ActionType[] = [
      "device.wipe",
      "account.delete",
      "account.offboard_permanent",
      "data.delete",
      "breach.notify_regulator",
      "breach.notify_individuals",
    ];
    for (const a of irreversible) expect(ACTION_CATALOG[a].tier).toBe(3);
  });
});

describe("tier 1", () => {
  it("executes when autonomy is granted", () => {
    expect(evaluate(ai("device.isolate"), ctx())).toMatchObject({ outcome: "execute", tier: 1 });
  });

  it("stays in shadow mode until autonomy is granted", () => {
    const d = evaluate(ai("device.isolate"), ctx({ automaticActions: new Set() }));
    expect(d.outcome).toBe("shadow");
  });

  it("lets a technician act even when the action is in shadow mode", () => {
    const d = evaluate(
      { ...ai("device.isolate"), requestedBy: "technician", requesterId: "tech-1" },
      ctx({ automaticActions: new Set() }),
    );
    expect(d.outcome).toBe("execute");
  });
});

describe("tier 2", () => {
  it("executes pending confirmation within 24 hours", () => {
    const d = evaluate(ai("account.disable_extended", "acct-1"), ctx());
    expect(d.outcome).toBe("execute_pending_confirmation");
    if (d.outcome === "execute_pending_confirmation") {
      expect(d.confirmBy.getTime() - NOW.getTime()).toBe(24 * 60 * 60 * 1000);
    }
  });

  it("escalates isolation to tier 2 when several devices are isolated", () => {
    const recent = [past("device.isolate", "dev-1", 10), past("device.isolate", "dev-2", 5)];
    const d = evaluate(ai("device.isolate", "dev-3"), ctx({ recentAiActions: recent }));
    expect(d).toMatchObject({ outcome: "execute_pending_confirmation", tier: 2 });
  });
});

describe("tier 3", () => {
  it("asks first when there is no approval", () => {
    expect(evaluate(ai("device.wipe"), ctx()).outcome).toBe("require_approval");
  });

  it("asks first even when the action is listed as automatic", () => {
    expect(evaluate(ai("breach.notify_regulator", "clinic-a"), ctx()).outcome).toBe(
      "require_approval",
    );
  });

  it("asks first for a technician too", () => {
    const d = evaluate(
      { ...ai("device.wipe"), requestedBy: "technician", requesterId: "tech-1" },
      ctx(),
    );
    expect(d.outcome).toBe("require_approval");
  });

  it("executes with a fresh matching manager approval", () => {
    expect(evaluate(ai("device.wipe", "dev-1", approval()), ctx()).outcome).toBe("execute");
  });

  it.each([
    ["wrong target", { targetId: "dev-2" }],
    ["wrong action", { action: "account.delete" }],
    ["wrong clinic", { clinicId: "clinic-b" }],
    ["non-manager approver", { approverRole: "technician" as const }],
    ["a staff user holding a manager token", { approverRole: "staff" as const }],
    ["AI approving itself", { approverRole: "ai_operator" as const }],
    ["expired", { approvedAt: new Date(NOW.getTime() - 16 * 60_000) }],
    ["future dated", { approvedAt: new Date(NOW.getTime() + 60_000) }],
  ])("rejects an approval with %s", (_name, over) => {
    const d = evaluate(ai("device.wipe", "dev-1", approval(over)), ctx());
    expect(d.outcome).toBe("require_approval");
  });

  it("does not let a manager approve their own request", () => {
    const d = evaluate(
      {
        clinicId: CLINIC,
        action: "device.wipe",
        targetId: "dev-1",
        requestedBy: "manager",
        requesterId: "mgr-1",
        approval: approval(),
      },
      ctx(),
    );
    expect(d.outcome).toBe("require_approval");
  });
});

describe("kill switch", () => {
  it("puts the AI in notify-only mode per clinic", () => {
    const d = evaluate(ai("device.isolate"), ctx({ killSwitch: { global: false, clinic: true } }));
    expect(d.outcome).toBe("deny");
  });

  it("puts the AI in notify-only mode globally, even with approval", () => {
    const d = evaluate(
      ai("device.wipe", "dev-1", approval()),
      ctx({ killSwitch: { global: true, clinic: false } }),
    );
    expect(d.outcome).toBe("deny");
  });

  it("does not stop a technician", () => {
    const d = evaluate(
      { ...ai("device.isolate"), requestedBy: "technician", requesterId: "tech-1" },
      ctx({ killSwitch: { global: true, clinic: true } }),
    );
    expect(d.outcome).toBe("execute");
  });
});

describe("blast-radius limits", () => {
  const five = [1, 2, 3, 4, 5].map((n) => past("account.lock", `acct-${n}`, n));

  it("pauses and escalates past the per-window target limit", () => {
    const d = evaluate(ai("account.lock", "acct-6"), ctx({ recentAiActions: five }));
    expect(d.outcome).toBe("pause_and_escalate");
  });

  it("still allows further actions on a target already touched", () => {
    const d = evaluate(ai("account.revoke_sessions", "acct-3"), ctx({ recentAiActions: five }));
    expect(d.outcome).toBe("execute");
  });

  it("ignores actions outside the window", () => {
    const old = five.map((p) => ({ ...p, at: new Date(NOW.getTime() - 2 * 60 * 60_000) }));
    const d = evaluate(ai("account.lock", "acct-6"), ctx({ recentAiActions: old }));
    expect(d.outcome).toBe("execute");
  });

  it("counts device and account targets separately", () => {
    const d = evaluate(ai("device.restart", "dev-9"), ctx({ recentAiActions: five }));
    expect(d.outcome).toBe("execute");
  });
});

describe("detection", () => {
  const detection = (action: string, targetId = "dev-1"): ActionRequest => ({
    clinicId: CLINIC,
    action,
    targetId,
    requestedBy: "detection",
    requesterId: "decoy",
  });

  it("is an automatic requester, like the AI operator; people are not", () => {
    expect(isAutomatic("detection")).toBe(true);
    expect(isAutomatic("ai_operator")).toBe(true);
    expect(isAutomatic("technician")).toBe(false);
    expect(isAutomatic("manager")).toBe(false);
  });

  it("isolates a device when the clinic has granted autonomy for isolation", () => {
    const d = evaluate(detection("device.isolate"), ctx({ automaticActions: new Set(["device.isolate"]) }));
    expect(d).toMatchObject({ outcome: "execute", tier: 1 });
  });

  it("stays in shadow mode without the grant", () => {
    const d = evaluate(detection("device.isolate"), ctx({ automaticActions: new Set(["device.restart"]) }));
    expect(d).toMatchObject({ outcome: "shadow", tier: 1 });
  });

  it.each([
    ["clinic", { global: false, clinic: true }],
    ["global", { global: true, clinic: false }],
  ])("is stopped by the %s kill switch, which means no automatic actions", (_name, killSwitch) => {
    const d = evaluate(detection("device.isolate"), ctx({ killSwitch }));
    expect(d).toEqual({ outcome: "deny", reason: "kill switch is on: no automatic actions" });
  });

  it("may ask for nothing but isolation, even with autonomy granted for everything", () => {
    for (const action of Object.keys(ACTION_CATALOG) as ActionType[]) {
      const d = evaluate(detection(action), ctx());
      if (DETECTION_ACTIONS.has(action)) expect(d.outcome).toBe("execute");
      else expect(d).toEqual({ outcome: "deny", reason: `detection may not request "${action}"` });
    }
    expect([...DETECTION_ACTIONS]).toEqual(["device.isolate"]);
  });

  it("cannot be approved into a tier 3 action", () => {
    const req = { ...detection("device.wipe"), approval: approval({ action: "device.wipe" }) };
    expect(evaluate(req, ctx()).outcome).toBe("deny");
  });

  it("shares the blast radius with the AI operator: five devices an hour between them", () => {
    const touched: PastAction[] = [1, 2, 3, 4, 5].map((n) => ({
      action: "device.restart",
      targetId: `dev-${n}`,
      at: new Date(NOW.getTime() - 60_000),
    }));
    const d = evaluate(detection("device.isolate", "dev-6"), ctx({ recentAiActions: touched }));
    expect(d).toMatchObject({ outcome: "pause_and_escalate" });
    // A device already touched in the window takes no further slot.
    expect(evaluate(detection("device.isolate", "dev-3"), ctx({ recentAiActions: touched })).outcome).toBe("execute");
  });

  it("needs a manager's confirmation from the third isolated device on, like the AI operator", () => {
    const isolated: PastAction[] = ["dev-1", "dev-2"].map((targetId) => ({
      action: "device.isolate",
      targetId,
      at: new Date(NOW.getTime() - 60_000),
    }));
    const d = evaluate(detection("device.isolate", "dev-3"), ctx({ recentAiActions: isolated }));
    expect(d).toMatchObject({ outcome: "execute_pending_confirmation", tier: 2 });
  });
});

describe("detection of account takeover (detection:account)", () => {
  const account = (action: string, targetId = "user-1"): ActionRequest => ({
    clinicId: CLINIC,
    action,
    targetId,
    requestedBy: "detection",
    requesterId: ACCOUNT_DETECTION_ID,
  });
  const revoke = new Set<ActionType>(["account.revoke_sessions"]);

  it("may ask for revoking sessions and for nothing else: no lock, no reset, nothing on a device", () => {
    for (const action of Object.keys(ACTION_CATALOG) as ActionType[]) {
      const d = evaluate(account(action), ctx());
      if (action === "account.revoke_sessions") expect(d).toMatchObject({ outcome: "execute", tier: 1 });
      else expect(d, action).toEqual({ outcome: "deny", reason: `detection may not request "${action}"` });
      expect(detectionMay(ACCOUNT_DETECTION_ID, action)).toBe(action === "account.revoke_sessions");
    }
    expect([...ACCOUNT_DETECTION_ACTIONS]).toEqual(["account.revoke_sessions"]);
  });

  it("a device rule cannot revoke sessions, and the account rules cannot isolate", () => {
    const decoy: ActionRequest = { ...account("account.revoke_sessions"), requesterId: "decoy" };
    expect(evaluate(decoy, ctx()).outcome).toBe("deny");
    expect(evaluate(account("device.isolate", "dev-1"), ctx()).outcome).toBe("deny");
    expect(detectionMay("decoy", "account.revoke_sessions")).toBe(false);
    expect(detectionMay("decoy", "device.isolate")).toBe(true);
  });

  it("is in shadow mode until the clinic grants autonomy for revoking sessions", () => {
    expect(evaluate(account("account.revoke_sessions"), ctx({ automaticActions: new Set(["device.isolate"]) }))).toMatchObject({
      outcome: "shadow",
    });
    expect(evaluate(account("account.revoke_sessions"), ctx({ automaticActions: revoke })).outcome).toBe("execute");
  });

  it.each([
    ["clinic", { global: false, clinic: true }],
    ["global", { global: true, clinic: false }],
  ])("is stopped by the %s kill switch", (_name, killSwitch) => {
    expect(evaluate(account("account.revoke_sessions"), ctx({ killSwitch, automaticActions: revoke }))).toEqual({
      outcome: "deny",
      reason: "kill switch is on: no automatic actions",
    });
  });

  it("shares the account blast radius with the AI operator: five accounts an hour, the sixth is escalated", () => {
    const touched: PastAction[] = [1, 2, 3, 4, 5].map((n) => ({
      action: n % 2 ? "account.revoke_sessions" : "account.lock",
      targetId: `user-${n}`,
      at: new Date(NOW.getTime() - 60_000),
    }));
    const c = ctx({ recentAiActions: touched, automaticActions: revoke });
    expect(evaluate(account("account.revoke_sessions", "user-6"), c)).toMatchObject({ outcome: "pause_and_escalate" });
    // An account already acted on in the window takes no further place.
    expect(evaluate(account("account.revoke_sessions", "user-2"), c).outcome).toBe("execute");
    // Devices are counted on their own.
    const devices: PastAction[] = [1, 2, 3, 4, 5].map((n) => ({ action: "device.isolate", targetId: `dev-${n}`, at: new Date(NOW.getTime() - 60_000) }));
    expect(evaluate(account("account.revoke_sessions", "user-6"), ctx({ recentAiActions: devices, automaticActions: revoke })).outcome).toBe("execute");
  });

  it("cannot be approved into anything else", () => {
    const req = { ...account("account.delete"), approval: approval({ action: "account.delete", targetId: "user-1" }) };
    expect(evaluate(req, ctx()).outcome).toBe("deny");
  });
});
