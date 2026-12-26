/**
 * The operator, run in process against the real API on a test database,
 * with the scripted fake model. The operator's only way out is the `fetch`
 * given to its API client; here that is the API's own request handler, and
 * every request it makes is recorded.
 */
import { createApi, type ClaimedTask, type FetchLike, type OperatorApi } from "../src/api-client.ts";
import { FAKE_MODEL_ID, scriptedModel, type Script, type ScriptedModel } from "../src/fake-model.ts";
import { createOperator, type Operator } from "../src/loop.ts";
import type { ModelClient, ModelRequest } from "../src/model.ts";
import { runTask, type Outcome, type Timing } from "../src/task.ts";
import type { Clinic, World } from "../../api/test/operator-world.ts";

export interface Call {
  method: string;
  path: string;
  status: number;
  body: any;
  response: any;
}

export interface Harness {
  api: OperatorApi;
  model: ScriptedModel;
  /** Every request the operator made to the API, oldest first. */
  calls: Call[];
  /** Every line the operator logged. */
  logs: Record<string, unknown>[];
  /** Works on one clinic until nothing is due there, as a worker of the loop does. */
  drain(c: Clinic, max?: number): Promise<Outcome[]>;
  /** The loop itself, seeing only the given clinics in the work list. */
  operator(clinics: Clinic[], opts?: { concurrency?: number }): Operator;
}

/** Fast clocks for tests: nothing here waits on a real model. */
export const FAST: Partial<Timing> = { modelCallMs: 400, taskMs: 2_000, heartbeatMs: 40 };

export function harness(w: World, script: Script | ModelClient, opts: { timing?: Partial<Timing>; token?: string } = {}): Harness {
  const calls: Call[] = [];
  const logs: Record<string, unknown>[] = [];
  let only: Set<string> | null = null;
  const fetch: FetchLike = async (url, init) => {
    const u = new URL(url);
    const r = await w.app.inject({
      method: init.method as "GET",
      url: u.pathname + u.search,
      headers: init.headers,
      ...(init.body === undefined ? {} : { payload: init.body }),
    });
    let text = r.body;
    if (only && u.pathname === "/v1/operator/work" && r.statusCode === 200) {
      const all = JSON.parse(text) as { clinics: string[]; due: Record<string, string[]> };
      text = JSON.stringify({ clinics: all.clinics.filter((c) => only!.has(c)), due: all.due });
    }
    let response: unknown = null;
    try {
      response = JSON.parse(text);
    } catch {
      response = null;
    }
    calls.push({ method: init.method, path: u.pathname, status: r.statusCode, body: init.body === undefined ? undefined : JSON.parse(init.body), response });
    return { status: r.statusCode, text: async () => text };
  };
  const api = createApi({ baseUrl: "http://api.test", token: opts.token ?? w.t.ai, fetch, retryDelaysMs: [5, 10] });
  const model: ScriptedModel = "complete" in script ? (script as ScriptedModel) : scriptedModel(script);
  const timing = { ...FAST, ...opts.timing };
  const log = (entry: Record<string, unknown>) => void logs.push(entry);
  return {
    api,
    model,
    calls,
    logs,
    async drain(c, max = 10) {
      const outcomes: Outcome[] = [];
      for (let i = 0; i < max; i++) {
        const r = await api.claim(c.id);
        const task = r.body?.task as ClaimedTask | null | undefined;
        if (r.status !== 200 || !task) break;
        const outcome = await runTask({ api, model, log, timing, modelIds: [FAKE_MODEL_ID] }, c.id, { task, context: r.body.context });
        outcomes.push(outcome);
        if (outcome === "stopped" || outcome === "api_error") break;
      }
      return outcomes;
    },
    operator(clinics, o = {}) {
      only = new Set(clinics.map((c) => c.id));
      return createOperator({ api, model, log, timing, modelIds: [FAKE_MODEL_ID], backoffMs: { first: 250, max: 500 }, ...o });
    },
  };
}

/** The whole of what one request showed the model, in the three places it can be. */
export function shown(req: ModelRequest): { system: string; tools: string; user: string; block: string; outside: string } {
  const user = req.messages
    .filter((m) => m.role === "user")
    .map((m) => (m as { text: string }).text)
    .join("\n");
  const m = /<<<UNTRUSTED_DATA ([0-9a-f]{32})>>>\n([\s\S]*)\n<<<END_UNTRUSTED_DATA \1>>>/.exec(user);
  const block = m ? m[2]! : "";
  return { system: req.system, tools: JSON.stringify(req.tools), user, block, outside: m ? user.replace(m[0], "") : user };
}

/** Text of the model's own in these tests carries this, so that a test can look for it where it must not be. */
export const MODEL_MARK = "MODELWROTE7731";

export const notice = (extra: Record<string, unknown> = {}) => ({
  name: "write_incident_notice",
  input: {
    assessment: "likely_malicious",
    whatHappened: `${MODEL_MARK} A decoy file was changed on a reception computer.`,
    managerShouldDo: `${MODEL_MARK} Nothing for now. Cyreva is looking at it.`,
    managerActionNeeded: false,
    ...extra,
  },
});
export const request = (input: unknown = {}) => ({ name: "request_allowed_action", input });
export const reply = (body = `${MODEL_MARK} Hold the power button for ten seconds, then switch it on again.`) => ({ name: "reply_to_staff", input: { body } });
export const escalate = (reason = "needs_device_or_account_change", note = `${MODEL_MARK} They ask for an account to be unlocked.`) => ({
  name: "escalate_to_person",
  input: { reason, note },
});
