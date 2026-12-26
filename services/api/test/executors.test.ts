import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { SUPPORTED_ACCOUNT_ACTIONS } from "@cyreva/m365";
import { ACTION_CATALOG } from "@cyreva/policy-engine";
import { describe, expect, it } from "vitest";
import { AGENT_ACTIONS, executorOf, isExecutable, isSupported } from "../src/executors.ts";

const AGENT_SOURCE = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "agent", "actions.go");
const catalogue = Object.entries(ACTION_CATALOG) as [string, { tier: number; target: string }][];

describe("what can be carried out", () => {
  it("lists for the device agent exactly the actions the agent's own source lists", () => {
    const source = readFileSync(AGENT_SOURCE, "utf8");
    const block = /\/\/ The closed list of actions this agent version can carry out\.[^]*?const \(([^]*?)\)/.exec(source);
    expect(block, "the agent's closed list of actions was not found in agent/actions.go").not.toBeNull();
    const inAgent = [...block![1]!.matchAll(/"(device\.[a-z_]+)"/g)].map((m) => m[1]!);
    expect(inAgent.length).toBeGreaterThan(0);
    expect([...AGENT_ACTIONS].sort()).toEqual(inAgent.sort());
  });

  it("hands every device action to the agent, the connector's three account actions to the connector, and nothing else to anything", () => {
    for (const [action, spec] of catalogue) {
      const want = spec.target === "device" ? "agent" : (SUPPORTED_ACCOUNT_ACTIONS as readonly string[]).includes(action) ? "connector" : null;
      expect(executorOf(action), action).toBe(want);
      expect(isExecutable(action), action).toBe(want !== null);
    }
    const toConnector = catalogue.map(([action]) => action).filter((action) => executorOf(action) === "connector");
    expect(toConnector.sort()).toEqual([...SUPPORTED_ACCOUNT_ACTIONS].sort());
    // No clinic-level action, no message action, and nothing unknown.
    for (const [action, spec] of catalogue) {
      if (spec.target === "clinic" || spec.target === "message") expect(isExecutable(action), action).toBe(false);
    }
    for (const action of ["", "device.explode", "device.", "constructor", "toString", "__proto__"]) {
      expect(executorOf(action), action).toBeNull();
      expect(isExecutable(action), action).toBe(false);
      expect(isSupported(action), action).toBe(false);
    }
  });

  it("calls supported only what an executor carries out in this version: never a wipe or a patch", () => {
    const supported = catalogue.map(([action]) => action).filter(isSupported).sort();
    expect(supported).toEqual([...AGENT_ACTIONS, ...SUPPORTED_ACCOUNT_ACTIONS].sort());
    for (const action of supported) expect(isExecutable(action), action).toBe(true);
    expect([isExecutable("device.wipe"), isSupported("device.wipe")]).toEqual([true, false]);
    expect([isExecutable("device.patch"), isSupported("device.patch")]).toEqual([true, false]);
  });

  it("gives no tier 3 action but the wipe anywhere to go", () => {
    const tier3 = catalogue.filter(([, spec]) => spec.tier === 3).map(([action]) => action);
    expect(tier3.filter(isExecutable)).toEqual(["device.wipe"]);
    expect(tier3.filter(isSupported)).toEqual([]);
  });
});
