/**
 * Everything the operator can do, it does through this file: a fixed list of
 * calls to the Cyreva API, with the operator's token. There is no database
 * connection, no Microsoft Graph client and no way to the gateway anywhere
 * in this service, and no call here that takes a path or a method from its
 * caller.
 *
 * The token is sent in the Authorization header and nowhere else: it is not
 * logged and not part of any error.
 */

export interface ApiResult {
  status: number;
  body: any;
}

export type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }) => Promise<{
  status: number;
  text: () => Promise<string>;
}>;

export interface ApiOptions {
  baseUrl: string;
  token: string;
  fetch?: FetchLike;
  timeoutMs?: number;
  /** Waits between attempts when the API says it is busy (429, 503) or, for a read, cannot be reached. */
  retryDelaysMs?: number[];
}

/** The API could not be reached or kept answering that it is busy. */
export class ApiUnavailable extends Error {
  constructor() {
    super("the Cyreva API is not available");
    this.name = "ApiUnavailable";
  }
}

/** The daily brief is not among them: the platform writes it itself and never hands it to the operator. */
export type TaskKind = "alert" | "ticket";
export interface ClaimedTask {
  id: string;
  kind: TaskKind;
  subjectId: string;
  attempt: number;
}

export interface OperatorApi {
  work(): Promise<ApiResult>;
  /** The clinic's next task; with `only`, its next alert task or nothing. */
  claim(clinicId: string, only?: "alert"): Promise<ApiResult>;
  heartbeat(clinicId: string, taskId: string): Promise<ApiResult>;
  refusal(clinicId: string, taskId: string, tool: string, code: string): Promise<ApiResult>;
  update(clinicId: string, taskId: string, body: { body: Record<string, unknown> } | { fallback: string }): Promise<ApiResult>;
  finish(clinicId: string, taskId: string, body: { outcome: string; turns: number; inputTokens: number; outputTokens: number; modelId?: string }): Promise<ApiResult>;
  /** The one action route. What is sent is decided by tools.ts, never by a caller's free choice. */
  requestAction(clinicId: string, body: { action: string; targetId: string; alertId: string }): Promise<ApiResult>;
  ticketMessage(clinicId: string, ticketId: string, body: string, visibility: "public" | "internal"): Promise<ApiResult>;
  ticketStatus(clinicId: string, ticketId: string, status: "waiting_on_staff" | "waiting_on_cyreva"): Promise<ApiResult>;
  ticketUnassign(clinicId: string, ticketId: string): Promise<ApiResult>;
}

const sleep = (ms: number) => new Promise((res) => setTimeout(res, ms));
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** Ids go into paths; anything that is not an id never does. */
function id(value: string): string {
  if (!ID.test(value)) throw new Error("not an id");
  return value;
}

export function createApi(opts: ApiOptions): OperatorApi {
  const doFetch: FetchLike = opts.fetch ?? ((url, init) => fetch(url, init));
  const base = opts.baseUrl.replace(/\/+$/, "");
  const delays = opts.retryDelaysMs ?? [200, 1000];

  async function send(method: string, path: string, body?: unknown): Promise<ApiResult> {
    for (let attempt = 0; ; attempt++) {
      let status = 0;
      let parsed: unknown = null;
      try {
        const res = await doFetch(`${base}${path}`, {
          method,
          headers: { authorization: `Bearer ${opts.token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
          ...(body === undefined ? {} : { body: JSON.stringify(body) }),
          signal: AbortSignal.timeout(opts.timeoutMs ?? 10_000),
        });
        status = res.status;
        const text = await res.text();
        try {
          parsed = text === "" ? null : JSON.parse(text);
        } catch {
          parsed = null;
        }
      } catch {
        status = 0; // not reached, or no answer in time
      }
      // A write that got no answer (not reached, or no answer in time) is
      // never sent again: it may have happened. A second reply to staff, a
      // second claim or a refusal counted twice is worse than a task that
      // is taken up again later.
      if (status === 0 && method !== "GET") throw new ApiUnavailable();
      // Busy (the API did nothing and says to come back), or a read that was not answered: try again a little later.
      const retry = status === 429 || status === 503 || status === 0;
      if (!retry) return { status, body: parsed };
      if (attempt >= delays.length) throw new ApiUnavailable();
      await sleep(delays[attempt]!);
    }
  }

  const task = (clinicId: string, taskId: string) => `/v1/clinics/${id(clinicId)}/operator/tasks/${id(taskId)}`;
  return {
    work: () => send("GET", "/v1/operator/work"),
    claim: (clinicId, only) => send("POST", `/v1/clinics/${id(clinicId)}/operator/tasks/claim`, only === "alert" ? { only: "alert" } : undefined),
    heartbeat: (clinicId, taskId) => send("POST", `${task(clinicId, taskId)}/heartbeat`),
    refusal: (clinicId, taskId, tool, code) => send("POST", `${task(clinicId, taskId)}/refusal`, { tool, code }),
    update: (clinicId, taskId, body) => send("POST", `${task(clinicId, taskId)}/update`, body),
    finish: (clinicId, taskId, body) => send("POST", `${task(clinicId, taskId)}/finish`, body),
    requestAction: (clinicId, body) => send("POST", `/v1/clinics/${id(clinicId)}/actions`, body),
    ticketMessage: (clinicId, ticketId, body, visibility) =>
      send("POST", `/v1/clinics/${id(clinicId)}/tickets/${id(ticketId)}/messages`, { body, visibility }),
    ticketStatus: (clinicId, ticketId, status) => send("PATCH", `/v1/clinics/${id(clinicId)}/tickets/${id(ticketId)}`, { status }),
    ticketUnassign: (clinicId, ticketId) => send("PUT", `/v1/clinics/${id(clinicId)}/tickets/${id(ticketId)}/assignee`, { assignedTo: null }),
  };
}
