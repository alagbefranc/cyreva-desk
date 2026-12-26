/**
 * Account takeover detection: what the connector reads from each connected
 * clinic's Microsoft 365 tenant, on schedules the database keeps, and hands
 * to the database to judge (connector_account_signals, migration 0010).
 *
 * Read only. Nothing here calls an endpoint that changes anything, so it
 * runs the same in observe mode and in enforce mode. No message, attachment
 * or file is ever requested: sign-in records, inbox RULES (name, conditions,
 * actions), consent grants and the tenant's domain list.
 *
 * What is read is untrusted: a rule name, an application name and a city are
 * written by the tenant, or by whoever took an account over. Nothing here
 * branches on such text, and none of it is logged. A log line holds the
 * clinic's id, counts, and a status or error code.
 *
 * Four readings per tenant, each on its own: sign-ins by the cursor, the
 * sign-ins Microsoft rates risky now, inbox rules, consents. Each has its
 * own schedule in the database, its own share of the poll's time here, and
 * its own outcome: one of them failing, being refused or running out of
 * time does not stop the others. The one thing that does is a tenant that
 * asks to be left alone (Retry-After) on a request about the whole tenant:
 * the readings not yet made are skipped and none is made again before that
 * time. Within the reading of inbox rules the same holds per mailbox: one
 * that hangs, fails or is throttled goes to the back of the queue and the
 * next is read. A Retry-After on one mailbox's request is that mailbox's
 * own: it is not asked again before that time (an hour at most), and no
 * other mailbox and no other reading waits for it.
 *
 * Bounds, per clinic and poll (DETECT_LIMITS). Clinics are read side by
 * side, a few at a time, so one that hangs costs the others one place for
 * one deadline and nothing more.
 */
import {
  GraphError,
  classifyConsent,
  classifyInboxRule,
  cleanText,
  consentNeedsLookup,
  describeGraphError,
  rulesNotReadToEnd,
  type GraphClient,
  type InboxRuleSignal,
  type ServicePrincipal,
  type SignIn,
} from "@cyreva/m365";
import type { AccountPoll, SignInRow, SignalBatch, SignalStore } from "./store.ts";
import { safeDetail, type Log } from "./worker.ts";

export type DetectGraph = Pick<
  GraphClient,
  | "listPrivilegedRoleMembers"
  | "listVerifiedDomains"
  | "listSignIns"
  | "listInboxRules"
  | "listPermissionGrants"
  | "getServicePrincipal"
>;

export interface DetectLimits {
  /** Tenants claimed in one pass. */
  clinicsPerPass: number;
  /** Tenants read at the same time. */
  concurrency: number;
  /** Everything one tenant's poll may take, in milliseconds. The shares below add up to it. */
  deadlineMs: number;
  /** Each reading's own share of that time, counted from the moment it starts. */
  adminsMs: number;
  signInsMs: number;
  riskMs: number;
  rulesMs: number;
  /** One mailbox's share of rulesMs: a mailbox that hangs or is slow costs the others this much and no more. */
  ruleMailboxMs: number;
  grantsMs: number;
  signInPages: number;
  /** Sign-ins handed to the database from one poll (it accepts 500). */
  signIns: number;
  riskPages: number;
  /** Risky sign-ins handed over from one poll (the database accepts 200). */
  riskSignIns: number;
  /** Mailboxes whose rules are read in one poll. */
  ruleAccounts: number;
  /** Pages of one mailbox's rules. A list longer than that is reported as not read to its end. */
  rulePages: number;
  /** Reportable rules handed over for one mailbox in one poll; more makes the mailbox "not read to its end". */
  rulesPerAccount: number;
  /** Reportable rules handed over from one poll (the database accepts 200). */
  rules: number;
  /** Mailboxes refused in a row, with none read, before the poll stops asking and calls rules unavailable. */
  refusedMailboxes: number;
  grantPages: number;
  /** Applications looked up in one poll. Verdicts are remembered, so later polls get further. */
  servicePrincipalLookups: number;
  /** Reportable consents handed over from one poll (the database accepts 200). */
  grants: number;
}

export const DETECT_LIMITS: DetectLimits = {
  clinicsPerPass: 8,
  concurrency: 4,
  deadlineMs: 30_000,
  adminsMs: 5_000,
  signInsMs: 6_000,
  riskMs: 3_000,
  rulesMs: 9_000,
  ruleMailboxMs: 3_000,
  grantsMs: 7_000,
  signInPages: 5,
  signIns: 500,
  riskPages: 2,
  riskSignIns: 200,
  ruleAccounts: 25,
  rulePages: 10,
  rulesPerAccount: 50,
  rules: 200,
  refusedMailboxes: 3,
  grantPages: 10,
  servicePrincipalLookups: 20,
  grants: 200,
};

export interface DetectDeps {
  store: SignalStore;
  graph: DetectGraph;
  log: Log;
  /** Must be the clock the Graph client uses: the poll's deadlines are handed to it. */
  now?: () => number;
  limits?: Partial<DetectLimits>;
  /** Applications already looked up, per tenant. Kept by the caller between passes. */
  apps?: AppCache;
}

/** What is remembered about an application between polls: its service principal, or null when it is gone. */
export type AppCache = Map<string, { app: ServicePrincipal | null; at: number }>;

const APP_CACHE_MAX = 5000;
const APP_CACHE_MS = 24 * 60 * 60 * 1000;

export interface PollResult {
  clinicId: string;
  /** stored: the database took the reading. discarded: the link changed. failed: nothing was stored. */
  outcome: "stored" | "discarded" | "failed";
  /** A status or error code of the first reading that went wrong, never text from a response. Empty when nothing did. */
  code: string;
}

function codeOf(err: unknown): string {
  if (err instanceof GraphError) return err.kind === "http" ? `http_${err.status}` : err.kind;
  const code = (err as { code?: unknown }).code;
  return typeof code === "string" && /^[A-Za-z0-9_]{1,16}$/.test(code) ? code : "error";
}

function retryAfterSeconds(err: unknown): number {
  return err instanceof GraphError && err.retryAfterMs !== undefined ? Math.ceil(err.retryAfterMs / 1000) : 0;
}

const signInRow = (s: SignIn): SignInRow => ({
  id: s.id,
  account: s.userId,
  at: s.createdDateTime,
  country: s.country,
  // Tenant-written text, cleaned again here whatever the Graph client did.
  city: cleanText(s.city, 128),
  ip: s.ipAddress,
  app: cleanText(s.appDisplayName, 256),
  risk_level: s.riskLevel,
  risk_state: s.riskState,
});

/**
 * Reads one tenant and hands the reading over. Never throws.
 *
 * The administrators are read first, and a poll that cannot read them stores
 * nothing: the database must know who is an administrator before it turns a
 * signal into an alert that could lead to an action.
 *
 * Then the readings that are due, each under its own deadline. A reading
 * that fails is handed over as `error` with a reason and waits on its own
 * schedule; the others are made and stored as usual. A reading that ran out
 * of time after getting somewhere is not a failure: what it read is stored
 * and it carries on at its next turn.
 */
export async function pollClinic(deps: DetectDeps, poll: AccountPoll): Promise<PollResult> {
  const limits = { ...DETECT_LIMITS, ...deps.limits };
  const now = deps.now ?? Date.now;
  const { graph, store, log } = deps;
  const where = { clinic: poll.clinicId };
  const pollDeadline = now() + limits.deadlineMs;
  const until = (shareMs: number) => Math.min(pollDeadline, now() + shareMs);
  const tenant = poll.tenantId;
  const batch: SignalBatch = { admins: [] };
  const codes: string[] = [];
  /** Seconds the tenant asked to be left alone. Above zero, no further reading is made in this poll. */
  let retryAfter = 0;

  /** Notes what went wrong with one reading and returns the reason to store with it. */
  const note = (err: unknown): string => {
    codes.push(codeOf(err));
    retryAfter = Math.max(retryAfter, retryAfterSeconds(err));
    return safeDetail(`reading broke off (${err instanceof GraphError ? describeGraphError(err) : "internal error in the connector"})`);
  };

  const fail = async (err: unknown, what: string): Promise<PollResult> => {
    const code = codeOf(err);
    log("warn", what, { ...where, code });
    const reason = err instanceof GraphError ? describeGraphError(err) : "internal error in the connector";
    await store
      .accountPollFailed(poll, safeDetail(`${what} (${reason})`), retryAfterSeconds(err))
      .catch(() => log("error", "could not record the failed account signal poll", where));
    return { clinicId: poll.clinicId, outcome: "failed", code };
  };

  try {
    batch.admins = [...(await graph.listPrivilegedRoleMembers(tenant, { deadline: until(limits.adminsMs) }))];
  } catch (err) {
    return fail(err, "account signals not read: the administrators could not be read");
  }

  // 1. Sign-ins since the cursor. A list that stops part of the way is a
  // prefix (oldest first): the rows are stored, the cursor moves to the last
  // of them, and the reading carries on from there, so it is not a failure.
  const readSignIns = async (): Promise<NonNullable<SignalBatch["signins"]>> => {
    const from = poll.signinsFrom.toISOString();
    const r = await graph.listSignIns(tenant, poll.signinsFrom, { deadline: until(limits.signInsMs), maxPages: limits.signInPages });
    if (r === null) return { state: "unavailable", complete: false, from, rows: [] };
    const rows = r.rows.slice(0, limits.signIns).map(signInRow);
    const complete = r.complete && rows.length === r.rows.length;
    if (!r.error) return { state: "ok", complete, from, rows };
    const error = note(r.error);
    return rows.length > 0 ? { state: "ok", complete: false, from, rows } : { state: "error", error, complete: false, from, rows };
  };

  // 2. The sign-ins of the last two days that Microsoft rates risky NOW. A
  // verdict is often written after the sign-in was first read; the database
  // judges a sign-in again when its verdict got worse.
  const readRisk = async (): Promise<NonNullable<SignalBatch["risk"]>> => {
    const r = await graph.listSignIns(tenant, poll.riskFrom, { deadline: until(limits.riskMs), maxPages: limits.riskPages, riskyOnly: true });
    if (r === null) return { state: "unavailable", rows: [] };
    const rows = r.rows.slice(0, limits.riskSignIns).map(signInRow);
    if (!r.error) return { state: "ok", rows };
    const error = note(r.error);
    return rows.length > 0 ? { state: "ok", rows } : { state: "error", error, rows };
  };

  // 3. Inbox rules of the mailboxes that are due. Which address is "outside"
  // depends on the tenant's verified domains, so without them no rule is judged.
  const readRules = async (): Promise<NonNullable<SignalBatch["rules"]>> => {
    const rules: NonNullable<SignalBatch["rules"]> = { state: "ok", attempted: [], read: [], partial: [], rows: [] };
    const deadline = until(limits.rulesMs);
    let domains: string[] | null;
    try {
      domains = await graph.listVerifiedDomains(tenant, { deadline });
    } catch (err) {
      return { ...rules, state: "error", error: note(err) };
    }
    if (domains === null) return { ...rules, state: "unavailable" };

    const row = (account: string, signal: InboxRuleSignal) => ({
      account,
      fingerprint: signal.fingerprint,
      name: cleanText(signal.name, 256),
      actions: signal.actions.length > 0 ? signal.actions.join(",") : null,
      forward_domains: signal.forwardDomains.length > 0 ? signal.forwardDomains.join(",") : null,
      matched_words: signal.matchedWords.length > 0 ? signal.matchedWords.join(",") : null,
      oversize: signal.oversize.length > 0 ? signal.oversize.join(",") : null,
      all_mail: signal.allMail ? "true" : null,
    });
    // The one rule that acts alone (the policy table, migration 0010): it
    // deletes mail matching our phrases. Handed over before the others when
    // a mailbox has more reportable rules than are handed over.
    const actsAlone = (s: InboxRuleSignal) => s.matchedWords.length > 0 && s.actions.some((a) => a === "delete" || a === "permanent_delete");
    let refused = 0;
    let unreadable = 0;
    /** The reading's own time ran out before every mailbox was asked. */
    let outOfTime = false;
    /** Mailboxes that failed or were cut short: listed after the others, so they are last in the queue next time. */
    const behind: string[] = [];
    for (const account of poll.ruleAccounts.slice(0, limits.ruleAccounts)) {
      const started = now();
      if (started >= deadline) {
        outOfTime = true;
        break;
      }
      // One mailbox gets a share of the reading's time, so one that hangs does not take the others' turn.
      const fullShare = started + limits.ruleMailboxMs <= deadline;
      const r = await graph.listInboxRules(tenant, account, { deadline: Math.min(deadline, started + limits.ruleMailboxMs), maxPages: limits.rulePages });
      if (r === null) {
        // Refused (403): this mailbox's own answer. It goes to the back of
        // the queue and the next one is asked. Only when the first few are
        // all refused and none could be read does the poll stop asking.
        rules.attempted.push(account);
        refused++;
        if (refused >= limits.refusedMailboxes && rules.read.length + rules.partial.length + unreadable === 0) break;
        continue;
      }
      const e = r.error;
      if (e && (e.kind === "deadline" || e.kind === "timeout") && !fullShare) {
        // Cut by the end of the reading's time, not by its own share: it keeps its place and comes first next time.
        outOfTime = true;
        break;
      }
      // Anything else that went wrong (a hang or a slow list that used up its
      // share, 429 or 503 with or without a wait asked for, a network or
      // HTTP error) is this mailbox's own: what was read of it is judged, it
      // goes to the back of the queue, and the next mailbox is read.
      const all: InboxRuleSignal[] = [];
      for (const rule of r.rows) {
        const signal = classifyInboxRule(rule, domains);
        if (signal) all.push(signal);
      }
      const found = all.length > limits.rulesPerAccount ? [...all.filter(actsAlone), ...all.filter((s) => !actsAlone(s))] : all;
      // No room left in this poll's hand-over: this mailbox keeps its place and comes first next time.
      const room = limits.rules - rules.rows.length;
      if (rules.attempted.length + behind.length > 0 && Math.min(found.length, limits.rulesPerAccount) + 1 > room) break;
      // This mailbox goes to the back of the queue whether or not it could be read.
      (e ? behind : rules.attempted).push(account);
      // A wait Microsoft asked for on this mailbox's request (Retry-After) is
      // this mailbox's: it is not asked again before then. It is NOT the
      // tenant's wait, so it is not noted for the other readings.
      const wait = e ? retryAfterSeconds(e) : 0;
      if (wait > 0) (rules.throttled ??= []).push({ account, seconds: Math.min(86_400, wait) });
      if (e && r.rows.length === 0) {
        if (unreadable === 0) codes.push(codeOf(e));
        unreadable++;
        continue;
      }
      // Read to the end only if Graph gave the last page without an error and every rule found is handed over.
      const whole = !e && r.complete && found.length <= limits.rulesPerAccount;
      (whole ? rules.read : rules.partial).push(account);
      for (const signal of found.slice(0, limits.rulesPerAccount)) rules.rows.push(row(account, signal));
      if (!whole) rules.rows.push(row(account, rulesNotReadToEnd(account)));
    }
    rules.attempted.push(...behind);
    // A reading that read some mailboxes is not a failure, whatever happened
    // to the others: it does not back off.
    const progressed = rules.read.length + rules.partial.length > 0;
    if (outOfTime) codes.push("deadline");
    if (!progressed && (unreadable > 0 || outOfTime)) {
      return { ...rules, state: "error", error: safeDetail(outOfTime && unreadable === 0 ? "no mailbox could be read (ran out of time)" : "no mailbox could be read") };
    } else if (!progressed && refused > 0) {
      // Every mailbox that was asked refused: rules cannot be read in this tenant.
      rules.state = "unavailable";
    }
    return rules;
  };

  // 4. Consents: one user's grant of mail or file scopes to an application
  // without a verified publisher that is not the clinic's own.
  const readGrants = async (): Promise<NonNullable<SignalBatch["grants"]>> => {
    const deadline = until(limits.grantsMs);
    const page = await graph.listPermissionGrants(tenant, { deadline, maxPages: limits.grantPages });
    if (page === null) return { state: "unavailable", complete: false, rows: [] };
    const grants: NonNullable<SignalBatch["grants"]> = { state: "ok", complete: page.complete, rows: [] };
    if (page.error) {
      // What was read is still judged; the list is not complete, so no baseline ends on it.
      grants.state = "error";
      grants.error = note(page.error);
      grants.complete = false;
    }
    const apps = deps.apps ?? new Map();
    let lookups = 0;
    for (const grant of page.rows) {
      if (!consentNeedsLookup(grant)) continue;
      if (grants.rows.length >= limits.grants) {
        grants.complete = false;
        break;
      }
      const key = `${tenant}/${grant.clientId}`;
      let known = apps.get(key);
      if (known && now() - known.at > APP_CACHE_MS) known = undefined;
      if (!known) {
        if (lookups >= limits.servicePrincipalLookups) {
          // Over this poll's budget: judged at a later poll, and the consents are not all read yet.
          grants.complete = false;
          continue;
        }
        try {
          known = { app: await graph.getServicePrincipal(tenant, grant.clientId, { deadline }), at: now() };
        } catch (err) {
          grants.complete = false;
          if (err instanceof GraphError && err.kind === "http" && err.status === 403) {
            return { state: "unavailable", complete: false, rows: [] };
          }
          const error = note(err);
          // Out of time after looking some applications up: they are
          // remembered, so the next reading gets further. Not a failure.
          const outOfTime = err instanceof GraphError && err.kind === "deadline" && lookups > 0;
          if (!outOfTime) {
            grants.state = "error";
            grants.error = error;
          }
          break;
        }
        lookups++;
        if (apps.size >= APP_CACHE_MAX) apps.delete(apps.keys().next().value as string);
        apps.set(key, known);
      }
      const signal = known.app && classifyConsent(grant, known.app, tenant);
      if (!signal) continue;
      grants.rows.push({
        account: signal.principalId,
        fingerprint: signal.fingerprint,
        app_name: cleanText(signal.appName, 256),
        app_id: signal.appId,
        scopes: signal.scopes.join(" "),
        consent_type: "Principal",
      });
    }
    return grants;
  };

  // Each reading on its own: whatever one of them throws is that reading's
  // error and no more. (The Graph client reports failures as values; a throw
  // here is a bug, and it must not cost the other readings.)
  const attempt = async <T extends { state: string }>(due: boolean, read: () => Promise<T>, failed: (error: string) => T): Promise<T | undefined> => {
    if (!due || retryAfter > 0) return undefined;
    try {
      return await read();
    } catch (err) {
      return failed(note(err));
    }
  };
  const from = poll.signinsFrom.toISOString();
  const signins = await attempt(poll.due.signIns, readSignIns, (error) => ({ state: "error" as const, error, complete: false, from, rows: [] }));
  if (signins) batch.signins = signins;
  const risk = await attempt(poll.due.risk, readRisk, (error) => ({ state: "error" as const, error, rows: [] }));
  if (risk) batch.risk = risk;
  const rules = await attempt(poll.due.rules, readRules, (error) => ({ state: "error" as const, error, attempted: [], read: [], partial: [], rows: [] }));
  if (rules) batch.rules = rules;
  const grants = await attempt(poll.due.grants, readGrants, (error) => ({ state: "error" as const, error, complete: false, rows: [] }));
  if (grants) batch.grants = grants;
  if (retryAfter > 0) batch.retry_after_seconds = Math.min(86_400, retryAfter);

  try {
    const counts = await store.accountSignals(poll, batch);
    if (counts === null) {
      log("warn", "account signals discarded: the clinic's link changed while they were read", where);
      return { clinicId: poll.clinicId, outcome: "discarded", code: "" };
    }
    const code = codes[0] ?? "";
    // Counts and states only: no account, rule, application or place name.
    log(code === "" ? "info" : "warn", "account signals stored", {
      ...where,
      ...counts,
      signins_state: batch.signins?.state ?? "skipped",
      risk_state: batch.risk?.state ?? "skipped",
      rules_state: batch.rules?.state ?? "skipped",
      grants_state: batch.grants?.state ?? "skipped",
      ...(code ? { code } : {}),
    });
    return { clinicId: poll.clinicId, outcome: "stored", code };
  } catch (err) {
    return fail(err, "account signals could not be stored");
  }
}

/**
 * One pass: claims the tenants that are due and reads them, at most
 * `concurrency` at a time. Returns when all of them have finished, which is
 * at most one deadline (plus one request timeout) per `concurrency` tenants.
 */
export async function pollAccounts(deps: DetectDeps): Promise<PollResult[]> {
  const limits = { ...DETECT_LIMITS, ...deps.limits };
  const due = await deps.store.accountPollsDue(limits.clinicsPerPass, limits.ruleAccounts);
  const results: PollResult[] = [];
  let next = 0;
  const lane = async () => {
    while (next < due.length) {
      const poll = due[next++]!;
      results.push(await pollClinic(deps, poll));
    }
  };
  await Promise.all(Array.from({ length: Math.min(limits.concurrency, due.length) }, lane));
  return results;
}
