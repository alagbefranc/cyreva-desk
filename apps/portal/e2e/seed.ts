/**
 * The world the end-to-end tests and the screenshots run in. Four clinics
 * of one provider:
 *
 *   A  "Riverbend Family Clinic": realistic data. The flows and the
 *      screenshots use it.
 *   B  another tenant. Everything in it carries the marker OTHER_TENANT,
 *      which must never reach a page signed in to A.
 *   E  a clinic with nothing in it yet.
 *   X  hostile data: names, facts, ticket text, alert detail, parameters and
 *      result text made of markup and script. The XSS tests sign in to it.
 *
 * Wherever the product has a real path, the seed takes it: requests, tickets
 * and replies go through the API with a technician's, a manager's or the AI
 * operator's token; alerts are reported through the gateway's own function,
 * and the running API's responder answers them. What only a device could do
 * (report a command's result) and what the API would refuse (hostile text
 * under the AI operator's token) is written by the database's owner, and
 * says so below.
 */
import { randomUUID } from "node:crypto";
import { issueApiToken } from "@cyreva/db";
import type pg from "pg";

export const OTHER_TENANT = "ZZ-OTHER-TENANT";

/** Every hostile string sets or would set this if it ever ran. */
export const XSS = {
  img: "<img src=x onerror=window.__xss=1>",
  script: "<script>window.__xss=1</script>",
  link: "[click me](javascript:window.__xss=1) javascript:window.__xss=1 https://evil.example/login",
  svg: "<svg onload=window.__xss=1><a href=javascript:window.__xss=1>x</a></svg>",
};

export interface Seeded {
  a: { clinic: string; manager: string; secondManager: string; devices: Record<string, string>; criticalAlert: string; mediumAlert: string; ticket: string; pendingWipe: string };
  b: { clinic: string; manager: string; alert: string; ticket: string; device: string };
  x: { clinic: string; manager: string; alert: string; ticket: string; device: string };
  /** A clinic with nothing in it: the empty state of every screen. */
  e: { clinic: string; manager: string };
  tokens: { tech: string; ai: string };
}

type Db = pg.Client;

async function id(db: Db, sql: string, params: unknown[] = []): Promise<string> {
  return (await db.query<{ id: string }>(sql, params)).rows[0]!.id;
}

/** Waits for a condition in the database: no sleeping for a guessed time. */
export async function until(what: string, check: () => Promise<boolean>, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await check()) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for: ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

export function apiClient(apiUrl: string) {
  return async function api(token: string, method: "GET" | "POST" | "PUT", path: string, body?: unknown): Promise<{ status: number; json: any }> {
    const res = await fetch(`${apiUrl}${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await res.text();
    return { status: res.status, json: text === "" ? null : JSON.parse(text) };
  };
}
type Api = ReturnType<typeof apiClient>;

async function expectStatus<T extends { status: number; json: unknown }>(what: string, want: number, r: Promise<T>): Promise<T> {
  const got = await r;
  if (got.status !== want) throw new Error(`${what}: expected ${want}, got ${got.status} ${JSON.stringify(got.json)}`);
  return got;
}

async function device(db: Db, clinic: string, hostname: string, platform: string, seenAgo: string, facts: Record<string, string>): Promise<string> {
  const d = await id(
    db,
    `insert into devices (clinic_id, hostname, platform, public_key, enrolled_at, last_seen_at)
     values ($1, $2, $3, sha256(gen_random_uuid()::text::bytea), now() - interval '40 days', now() - $4::interval) returning id`,
    [clinic, hostname, platform, seenAgo],
  );
  for (const [key, value] of Object.entries(facts)) {
    await db.query("insert into device_facts (clinic_id, device_id, key, value, source) values ($1, $2, $3, to_jsonb($4::text), 'agent')", [clinic, d, key, value]);
  }
  return d;
}

/** What a clinic computer reports through the gateway when a decoy file is touched (gateway_report_alert, as the gateway's role). */
export async function decoyAlert(db: Db, deviceId: string, severity: string, detail: Record<string, string>): Promise<string> {
  await db.query("begin; set local role cyreva_gateway");
  try {
    const r = await db.query<{ alert_id: string }>("select alert_id from gateway_report_alert($1, $2, 'decoy.touched', $3, $4, $5::jsonb)", [
      deviceId,
      randomUUID(),
      severity,
      `k-${randomUUID()}`,
      JSON.stringify(detail),
    ]);
    await db.query("commit");
    return r.rows[0]!.alert_id;
  } catch (err) {
    await db.query("rollback");
    throw err;
  }
}

/**
 * A device's report about the command of one request, written by the
 * database's owner the way gateway_checkin records it (migration 0011): the
 * command is acknowledged and holds the result, the request follows, and a
 * finished isolation sets the device's flag. No agent runs in these tests.
 */
export async function deviceReports(db: Db, requestId: string, result: "succeeded" | "failed" | "refused" | "simulated", detail: string): Promise<void> {
  const cmd = (
    await db.query<{ id: string; action: string; target_id: string }>(
      `update commands set status = 'delivered', sent_at = coalesce(sent_at, now()), delivered_at = now(),
              result_status = $2, result_detail = $3, result_at = now()
       where action_request_id = $1 returning id, action, target_id`,
      [requestId, result, detail],
    )
  ).rows[0];
  if (!cmd) throw new Error("the request has no command");
  if (result !== "simulated") {
    await db.query("update action_requests set status = $2 where id = $1 and status = 'dispatched'", [requestId, result === "succeeded" ? "completed" : "failed"]);
  }
  if (result === "succeeded" && cmd.action === "device.isolate") await db.query("update devices set isolated = true where id::text = $1", [cmd.target_id]);
}

/**
 * One more clinic of the same provider, with a manager, for a test that
 * needs data the shared clinics must not have (hundreds of alerts, a
 * computer that never reported). The technician's and the AI operator's
 * tokens of the seed work for it too: they belong to the provider.
 */
export async function extraClinic(db: Db, name: string, managerName = "Morgan Reyes"): Promise<{ clinic: string; manager: string; secondManager: string }> {
  const provider = await id(db, "select id from providers order by created_at limit 1");
  const clinic = await id(db, "insert into clinics (provider_id, name, jurisdiction, operator_enabled) values ($1, $2, 'CA-MB', false) returning id", [provider, name]);
  const mark = randomUUID().slice(0, 8);
  const manager = async (display: string, n: number) =>
    issueApiToken(db, {
      kind: "manager",
      userId: await id(db, "insert into users (clinic_id, email, display_name, role) values ($1, $2, $3, 'manager') returning id", [clinic, `manager${n}.${mark}@extra.example`, display]),
      clinicId: clinic,
    });
  return { clinic, manager: await manager(managerName, 1), secondManager: await manager("Robin Achterberg", 2) };
}

/**
 * A computer as the database's owner writes one. `seenAgo` null: enrolled,
 * and never heard from. `raw` true writes the name past the trigger that
 * refuses a name of more than one line (migration 0013), the way a row from
 * before that migration holds one.
 */
export async function extraDevice(db: Db, clinic: string, hostname: string, seenAgo: string | null, options: { raw?: boolean; platform?: string } = {}): Promise<string> {
  await db.query("begin");
  try {
    if (options.raw === true) await db.query("set local session_replication_role = replica");
    const d = await id(
      db,
      `insert into devices (clinic_id, hostname, platform, public_key, enrolled_at, last_seen_at)
       values ($1, $2, $3, sha256(gen_random_uuid()::text::bytea), now() - interval '40 days', now() - $4::interval) returning id`,
      [clinic, hostname, options.platform ?? "windows", seenAgo],
    );
    await db.query("commit");
    return d;
  } catch (err) {
    await db.query("rollback");
    throw err;
  }
}

/** A request for an action that waits for a manager, filed by a technician through the API. */
export async function pendingRequest(api: Api, tech: string, clinic: string, action: string, targetId: string, params: Record<string, string> = {}): Promise<string> {
  const r = await expectStatus(`${action} request`, 201, api(tech, "POST", `/v1/clinics/${clinic}/actions`, { action, targetId, params }));
  if (r.json.status !== "pending_approval") throw new Error(`the ${action} request is not waiting for approval: ${JSON.stringify(r.json)}`);
  return r.json.id;
}

export async function pendingWipe(api: Api, tech: string, clinic: string, deviceId: string, params: Record<string, string>): Promise<string> {
  const r = await expectStatus("wipe request", 201, api(tech, "POST", `/v1/clinics/${clinic}/actions`, { action: "device.wipe", targetId: deviceId, params }));
  if (r.json.status !== "pending_approval") throw new Error(`the wipe is not waiting for approval: ${JSON.stringify(r.json)}`);
  return r.json.id;
}

/**
 * The AI operator's part, played by this script with the operator's real
 * token against the real API: claim what is due, write the notice or the
 * reply, finish. No model is involved; the text below stands in for one.
 */
async function operatorPass(api: Api, ai: string, clinic: string, say: { notice: (alertId: string) => object | null; reply: string }): Promise<void> {
  const base = `/v1/clinics/${clinic}`;
  for (let i = 0; i < 20; i++) {
    const claimed = (await expectStatus("claim", 200, api(ai, "POST", `${base}/operator/tasks/claim`))).json;
    if (claimed.task === null) return;
    const task = `${base}/operator/tasks/${claimed.task.id}`;
    const finish = (outcome: string) => expectStatus("finish", 200, api(ai, "POST", `${task}/finish`, { outcome, turns: 2, inputTokens: 1200, outputTokens: 180, modelId: "scripted-fake" }));
    if (claimed.task.kind === "alert") {
      const body = say.notice(claimed.task.subjectId);
      await expectStatus("notice", 201, api(ai, "POST", `${task}/update`, body === null ? { fallback: "fallback_timeout" } : { body }));
      await finish(body === null ? "fallback_timeout" : "completed");
    } else {
      await expectStatus("AI reply", 201, api(ai, "POST", `${base}/tickets/${claimed.task.subjectId}/messages`, { body: say.reply }));
      await finish("replied");
    }
  }
  throw new Error("the operator's work did not end");
}

export async function seed(db: Db, apiUrl: string): Promise<Seeded> {
  const api = apiClient(apiUrl);
  const provider = await id(db, "insert into providers (name) values ('Cyreva') returning id");
  // A daily brief is due at any hour of the day the tests run in.
  await db.query("update platform_settings set operator_brief_hour_utc = 0");
  const clinic = (name: string, operator: boolean) =>
    id(db, "insert into clinics (provider_id, name, jurisdiction, operator_enabled) values ($1, $2, 'CA-MB', $3) returning id", [provider, name, operator]);
  const user = (c: string, email: string, name: string, role: string) =>
    id(db, "insert into users (clinic_id, email, display_name, role) values ($1, $2, $3, $4) returning id", [c, email, name, role]);
  const tokens = {
    tech: await issueApiToken(db, { kind: "technician", principalId: "tech-1", providerId: provider }),
    ai: await issueApiToken(db, { kind: "ai_operator", principalId: "ai", providerId: provider }),
  };
  const managerOf = async (c: string, email: string, name: string) => issueApiToken(db, { kind: "manager", userId: await user(c, email, name, "manager"), clinicId: c });
  const allowList = (c: string, allow: string) =>
    db.query("insert into clinic_isolation_allowlists (clinic_id, allow, set_by) values ($1, $2, 'technician:tech-1')", [c, allow]);

  // Clinic A ------------------------------------------------------------------------------------
  const a = await clinic("Riverbend Family Clinic", true);
  const managerA = await managerOf(a, "dana.whitfield@riverbend.example", "Dana Whitfield");
  await user(a, "priya.nair@riverbend.example", "Priya Nair", "staff");
  const secondManagerA = await managerOf(a, "sam.okafor@riverbend.example", "Sam Okafor");
  await allowList(a, "10.20.0.5,ehr.riverbend.example,labs.sharedhealth.example");
  await db.query("insert into clinic_autonomy (clinic_id, action, granted_by) values ($1, 'device.isolate', 'technician:tech-1')", [a]);
  const win = { "os.platform": "windows", "os.arch": "amd64", "agent.version": "0.9.2", "disk.encryption": "on", "decoys.state": "watching" };
  const devicesA = {
    frontDesk: await device(db, a, "FRONT-DESK-01", "windows", "2 minutes", { ...win, "os.version": "Windows 11 Pro 23H2", "host.name": "FRONT-DESK-01", "host.cpu_count": "8" }),
    examRoom: await device(db, a, "EXAM-ROOM-2", "windows", "1 minute", { ...win, "os.version": "Windows 11 Pro 23H2", "host.name": "EXAM-ROOM-2", "host.cpu_count": "4" }),
    laptop: await device(db, a, "DR-PATEL-LAPTOP", "macos", "3 hours", { "os.platform": "darwin", "os.arch": "arm64", "os.version": "macOS 15.2", "agent.version": "0.9.2", "disk.encryption": "on", "host.name": "Anika's MacBook Pro" }),
    old: await device(db, a, "RECEPTION-OLD", "windows", "19 days", { ...win, "os.version": "Windows 10 Pro 22H2", "disk.encryption": "off", "host.name": "RECEPTION-OLD" }),
    billing: await device(db, a, "BILLING-PC", "windows", "6 minutes", { ...win, "os.version": "Windows 11 Pro 23H2", "host.name": "BILLING-PC" }),
  };

  // Clinic B: another tenant -----------------------------------------------------------------------
  const b = await clinic(`${OTHER_TENANT} Lakeside Dental`, false);
  const managerB = await managerOf(b, "manager@lakeside.example", `${OTHER_TENANT} Manager`);
  await allowList(b, "other-tenant.example");
  const deviceB = await device(db, b, `${OTHER_TENANT}-PC`, "windows", "5 minutes", { "host.name": `${OTHER_TENANT}-HOST` });
  const alertB = await decoyAlert(db, deviceB, "medium", { path: `C:\\Users\\Public\\${OTHER_TENANT}.xlsx`, operation: "read" });
  await pendingWipe(api, tokens.tech, b, deviceB, { note: OTHER_TENANT });
  const ticketB = (await expectStatus("ticket B", 201, api(managerB, "POST", `/v1/clinics/${b}/tickets`, { subject: `${OTHER_TENANT} ticket`, details: `${OTHER_TENANT} details` }))).json
    .ticket.id as string;

  // Clinic E: nothing yet --------------------------------------------------------------------------
  const e = await clinic("Northgate Physiotherapy", false);
  const managerE = await managerOf(e, "lee.tran@northgate.example", "Lee Tran");

  // Clinic A: what happened there ------------------------------------------------------------------
  // A decoy file was overwritten in an exam room: critical. The API's responder asks for an
  // isolation by its fixed rule, the clinic has granted that, and the computer reports it done.
  const criticalAlert = await decoyAlert(db, devicesA.examRoom, "critical", {
    path: "C:\\Users\\Public\\Documents\\Patient_Export_2026.xlsx",
    operation: "write",
    process: "wscript.exe",
    user: "RIVERBEND\\reception2",
  });
  await until("the responder answers the critical alert", async () =>
    (await db.query("select 1 from alerts where id = $1 and action_request_id is not null", [criticalAlert])).rowCount === 1,
  );
  const isolation = await id(db, "select action_request_id as id from alerts where id = $1", [criticalAlert]);
  await deviceReports(db, isolation, "succeeded", "isolated; 3 allowed destinations kept");
  // A decoy was only read at the front desk: medium, which the fixed rule leaves to a person.
  const mediumAlert = await decoyAlert(db, devicesA.frontDesk, "medium", {
    path: "C:\\Users\\Public\\Documents\\Passwords.xlsx",
    operation: "read",
    process: "explorer.exe",
    user: "RIVERBEND\\frontdesk",
  });

  // A help request from the manager; the AI assistant answers, then a technician.
  const ticket = (
    await expectStatus(
      "ticket A",
      201,
      api(managerA, "POST", `/v1/clinics/${a}/tickets`, {
        subject: "Front desk printer prints blank pages",
        details: "Since this morning the printer at the front desk feeds paper but nothing is printed on it.\nWe have already switched it off and on again.",
        category: "it_support",
        priority: "high",
        deviceId: devicesA.frontDesk,
      }),
    )
  ).json.ticket.id as string;
  await expectStatus(
    "ticket from a technician",
    201,
    api(tokens.tech, "POST", `/v1/clinics/${a}/tickets`, { subject: "Planned: Windows updates on Thursday evening", details: "We will install this month's updates on Thursday after 18:00. Please leave the computers switched on.", priority: "low" }),
  );

  // The old reception computer is to be erased: that waits for the manager.
  const pending = await pendingWipe(api, tokens.tech, a, devicesA.old, { reason: "lost_or_stolen", ticket: "1" });

  // The AI operator's turn: a notice for each alert, a reply to the ticket, and the daily brief.
  await operatorPass(api, tokens.ai, a, {
    notice: (alertId) =>
      alertId === criticalAlert
        ? {
            assessment: "likely_malicious",
            managerActionNeeded: true,
            whatHappened: "A script overwrote a decoy file on the exam room computer. Staff do not open that file in normal work, so this looks like an attack. The computer was cut off from the network within a minute.",
            managerShouldDo: "Keep the exam room computer switched on and do not use it. Ask whoever used it this morning what they opened. A Cyreva technician will call you today.",
          }
        : null,
    reply: "Thank you. A printer that feeds blank pages most often has an empty or dried-out cartridge. Please print the printer's own test page from its front panel and tell us whether it is blank too. A technician has been asked to look at this as well.",
  });
  await expectStatus("technician reply", 201, api(tokens.tech, "POST", `/v1/clinics/${a}/tickets/${ticket}/messages`, { body: "I have checked the print queue from here and it is clear. I will bring a replacement cartridge on Thursday at 10:00. Until then, please print to the back office printer." }));

  // An erase request that was approved, and that the computer refused (the agent does not erase yet).
  const refused = await pendingWipe(api, tokens.tech, a, devicesA.laptop, { reason: "returned_lease" });
  await expectStatus("approve", 200, api(managerA, "POST", `/v1/clinics/${a}/actions/${refused}/approve`, { action: "device.wipe", targetId: devicesA.laptop, params: { reason: "returned_lease" } }));
  await deviceReports(db, refused, "refused", "device.wipe is not carried out by this agent version");

  // Clinic X: hostile text everywhere ----------------------------------------------------------------
  const x = await clinic(`${XSS.script}${XSS.img} Clinic`, true);
  const managerX = await managerOf(x, "mallory@hostile.example", `${XSS.img} Mallory`);
  await allowList(x, "ehr.hostile.example");
  const deviceX = await device(db, x, `${XSS.img}${XSS.script}`, "windows", "1 minute", {
    "os.version": XSS.script,
    "host.name": XSS.link,
    "disk.encryption": XSS.svg,
  });
  const alertX = await decoyAlert(db, deviceX, "medium", { path: `C:\\${XSS.img}`, process: XSS.script, user: XSS.link, operation: "write" });
  // Parameters are free text: both the names and the values are hostile.
  await pendingWipe(api, tokens.tech, x, deviceX, { [XSS.img]: XSS.script, note: XSS.link });
  // A request whose device answered with hostile text (written by the owner, as deviceReports does).
  const ran = await pendingWipe(api, tokens.tech, x, deviceX, { why: XSS.svg });
  await expectStatus("approve X", 200, api(managerX, "POST", `/v1/clinics/${x}/actions/${ran}/approve`, { action: "device.wipe", targetId: deviceX, params: { why: XSS.svg } }));
  await deviceReports(db, ran, "refused", `${XSS.img} ${XSS.script}`);
  const ticketX = (
    await expectStatus("ticket X", 201, api(managerX, "POST", `/v1/clinics/${x}/tickets`, { subject: `${XSS.script} ${XSS.link}`, details: `${XSS.img}\n${XSS.script}\n${XSS.link}`, deviceId: deviceX }))
  ).json.ticket.id as string;
  // The AI operator's own path, with markup as its "model's" words: a notice about the alert and
  // a reply to the ticket, through the real API. (The API refuses addresses in such text, not markup.)
  await operatorPass(api, tokens.ai, x, {
    notice: () => ({ assessment: "unclear", managerActionNeeded: true, whatHappened: `${XSS.img} ${XSS.script}`, managerShouldDo: `${XSS.script} ${XSS.svg.replace("javascript:", "")}` }),
    reply: `${XSS.img} ${XSS.script}`,
  });
  // A message under the AI operator's name with text the API would refuse from the operator
  // (it holds addresses): written by the owner, to show the portal does not rely on that check.
  await db.query("insert into ticket_messages (clinic_id, ticket_id, author_kind, author_id, body) values ($1, $2, 'ai_operator', 'ai', $3)", [
    x,
    ticketX,
    `${XSS.img} ${XSS.script} ${XSS.link}`,
  ]);

  return {
    a: { clinic: a, manager: managerA, secondManager: secondManagerA, devices: devicesA, criticalAlert, mediumAlert, ticket, pendingWipe: pending },
    b: { clinic: b, manager: managerB, alert: alertB, ticket: ticketB, device: deviceB },
    e: { clinic: e, manager: managerE },
    x: { clinic: x, manager: managerX, alert: alertX, ticket: ticketX, device: deviceX },
    tokens,
  };
}
