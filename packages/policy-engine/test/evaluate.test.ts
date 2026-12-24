import { describe, expect, it } from "vitest";
import {
  ACTION_CATALOG,
  type ActionRequest,
  type ActionType,
  type Approval,
  type PastAction,
  type PolicyContext,
  evaluate,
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
