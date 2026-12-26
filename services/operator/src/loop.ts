/**
 * The loop: ask the API where there is work, and work on a few clinics side
 * by side, one task at a time in each.
 *
 * A pass never waits for a clinic. It starts workers and returns; a clinic
 * whose model call hangs holds one worker until the task's time is up. A
 * clinic whose work fails backs off on its own, doubling up to a minute.
 *
 * Alerts first: the work list says what kind of work is due in each clinic.
 * Clinics with an alert due are started before the others, and a worker
 * started that way does ALERT tasks only (its claims say so): it gives its
 * place back as soon as that clinic has no alert due, and the clinic's
 * tickets are taken up by a later pass like any other clinic's. One place
 * is never given to a clinic without an alert, so ticket work cannot take
 * every place. With more clinics holding alerts than workers, the rest
 * still wait for a place; and an alert raised in a clinic whose worker is
 * in the middle of a ticket waits for that task to end.
 *
 * The API decides what is due and what is next: a clinic that is switched
 * off or under a kill switch is not in the list, and the operator never asks
 * about it.
 */
import type { ClaimedTask, OperatorApi } from "./api-client.ts";
import type { ModelClient } from "./model.ts";
import { runTask, type Log, type Timing } from "./task.ts";

export interface LoopOptions {
  api: OperatorApi;
  model: ModelClient;
  log: Log;
  timing?: Partial<Timing>;
  /** Model ids recorded by name (task.ts). */
  modelIds?: readonly string[];
  /** Between two passes. */
  intervalMs?: number;
  /** Clinics worked on at the same time. */
  concurrency?: number;
  /** Tasks one worker does for its clinic before it gives its place to another clinic. */
  tasksPerTurn?: number;
  backoffMs?: { first: number; max: number };
}

export interface Operator {
  /** One pass: starts work where there is some and room for it. Does not wait for that work. */
  runOnce(): Promise<void>;
  /** Resolves when no worker is running. For tests and for shutting down. */
  idle(): Promise<void>;
  start(): void;
  stop(): Promise<void>;
  /** Clinics being worked on now. */
  busy(): string[];
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function createOperator(opts: LoopOptions): Operator {
  const { api, model, log } = opts;
  const concurrency = opts.concurrency ?? 4;
  const tasksPerTurn = opts.tasksPerTurn ?? 5;
  const backoff = opts.backoffMs ?? { first: 2_000, max: 60_000 };
  const workers = new Map<string, Promise<void>>();
  const waiting = new Map<string, { until: number; delay: number }>();
  let timer: NodeJS.Timeout | undefined;
  let stopping = false;
  let next = 0; // where in the list the next pass starts, so that the same clinics are not always first

  function failed(clinicId: string): void {
    const delay = Math.min((waiting.get(clinicId)?.delay ?? backoff.first / 2) * 2, backoff.max);
    waiting.set(clinicId, { until: Date.now() + delay, delay });
  }

  async function work(clinicId: string, alertsOnly: boolean): Promise<void> {
    try {
      for (let n = 0; n < tasksPerTurn && !stopping; n++) {
        const r = alertsOnly ? await api.claim(clinicId, "alert") : await api.claim(clinicId);
        // Stopped, switched off, or nothing due: this clinic is done for now.
        if (r.status !== 200) {
          if (r.status !== 409 && r.status !== 404) failed(clinicId);
          return;
        }
        const task = r.body?.task as ClaimedTask | null | undefined;
        if (!task) break;
        // Only the two kinds this code has tools for; anything else is not worked on.
        if (task.kind !== "alert" && task.kind !== "ticket") {
          failed(clinicId);
          return;
        }
        const deps = { api, model, log, ...(opts.timing ? { timing: opts.timing } : {}), ...(opts.modelIds ? { modelIds: opts.modelIds } : {}) };
        const outcome = await runTask(deps, clinicId, { task, context: r.body.context });
        if (outcome === "stopped") return;
        if (outcome === "api_error") {
          failed(clinicId);
          return;
        }
      }
      waiting.delete(clinicId);
    } catch {
      // Nothing of the error is logged but that there was one: it may carry what was sent.
      log({ event: "clinic_failed", clinicId });
      failed(clinicId);
    }
  }

  async function runOnce(): Promise<void> {
    let clinics: string[] = [];
    let due: Record<string, unknown> = {};
    try {
      const r = await api.work();
      if (r.status !== 200 || !Array.isArray(r.body?.clinics)) {
        log({ event: "work_list_failed", status: r.status });
        return;
      }
      clinics = (r.body.clinics as unknown[]).filter((c): c is string => typeof c === "string" && UUID.test(c));
      if (typeof r.body.due === "object" && r.body.due !== null) due = r.body.due as Record<string, unknown>;
    } catch {
      log({ event: "work_list_failed", status: 0 });
      return;
    }
    const now = Date.now();
    const start = clinics.length === 0 ? 0 : next++ % clinics.length;
    const turned = [...clinics.slice(start), ...clinics.slice(0, start)];
    // Fixed words from the platform: does this clinic have an alert due?
    const hasAlert = (clinicId: string) => Object.hasOwn(due, clinicId) && Array.isArray(due[clinicId]) && (due[clinicId] as unknown[]).includes("alert");
    const free = (clinicId: string) => !workers.has(clinicId) && (waiting.get(clinicId)?.until ?? 0) <= now;
    const begin = (clinicId: string, alertsOnly: boolean) => {
      const p = work(clinicId, alertsOnly).finally(() => workers.delete(clinicId));
      workers.set(clinicId, p);
    };
    // ALERTS FIRST: clinics with an alert due may take every place, for their alerts and nothing else.
    for (const clinicId of turned) {
      if (workers.size >= concurrency) break;
      if (hasAlert(clinicId) && free(clinicId)) begin(clinicId, true);
    }
    // The others leave one place free, for an alert that is raised while they work.
    const forOthers = concurrency > 1 ? concurrency - 1 : concurrency;
    for (const clinicId of turned) {
      if (workers.size >= forOthers) break;
      if (!hasAlert(clinicId) && free(clinicId)) begin(clinicId, false);
    }
  }

  return {
    runOnce,
    busy: () => [...workers.keys()],
    async idle() {
      while (workers.size > 0) await Promise.allSettled([...workers.values()]);
    },
    start() {
      const tick = () => {
        if (stopping) return;
        void runOnce().finally(() => {
          if (!stopping) timer = setTimeout(tick, opts.intervalMs ?? 2_000);
        });
      };
      tick();
    },
    async stop() {
      stopping = true;
      if (timer) clearTimeout(timer);
      while (workers.size > 0) await Promise.allSettled([...workers.values()]);
    },
  };
}
