import { randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { migrate, withScope } from "../src/index.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const dbName = `cyreva_results_${process.pid}_${Date.now()}`;
let admin: pg.Client;
let db: pg.Client;

const ids = { clinic: "", otherClinic: "", dev: "", dev2: "", foreignDev: "" };

async function one<T extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<T> {
  return (await db.query<T>(sql, params)).rows[0] as T;
}
const id = async (sql: string, params: unknown[] = []) => (await one<{ id: string }>(sql, params)).id;

type Result = { id?: unknown; status?: unknown; detail?: unknown };

/** One check-in as the gateway role, the only way the gateway can reach the database. */
async function checkin(device: string, results: unknown, acks: string[] = []): Promise<string[]> {
  await db.query("begin");
  try {
    await db.query("set local role cyreva_gateway");
    const r = await db.query<{ id: string }>(
      "select id from gateway_checkin($1, $2, '{}'::jsonb, $3::uuid[], $4::jsonb)",
      [device, randomUUID(), acks, results === undefined ? null : JSON.stringify(results)],
    );
    await db.query("commit");
    return r.rows.map((x) => x.id);
  } catch (err) {
    await db.query("rollback");
    throw err;
  }
}

async function queue(device: string, action = "device.restart", by = "technician", clinic = ids.clinic) {
  const req = await id(
    `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
     values ($1, $2, $3, $4, 't', 'execute', 'test', 'dispatched') returning id`,
    [clinic, action, device, by],
  );
  return id(
    `insert into commands (clinic_id, action_request_id, target_kind, target_id, action)
     values ($1, $2, 'device', $3, $4) returning id`,
    [clinic, req, device, action],
  );
}

/** Queues a command and checks the device in, so the command is 'sent'. */
async function sent(device: string, action = "device.restart", by = "technician", clinic = ids.clinic) {
  const cmd = await queue(device, action, by, clinic);
  expect(await checkin(device, [])).toEqual([cmd]);
  return cmd;
}

const command = (cmd: string) =>
  one<{
    status: string;
    result_status: string | null;
    result_detail: string | null;
    has_result_at: boolean;
    delivered: boolean;
    request: string;
  }>(
    `select c.status, c.result_status, c.result_detail, c.result_at is not null as has_result_at,
            c.delivered_at is not null as delivered, ar.status as request
     from commands c join action_requests ar on ar.id = c.action_request_id where c.id = $1`,
    [cmd],
  );

const audit = async (cmd: string) =>
  (
    await db.query<{ event: string; detail: Record<string, unknown> }>(
      "select event, detail from audit_log where detail->>'command_id' = $1 order by seq",
      [cmd],
    )
  ).rows;
const events = async (cmd: string) => (await audit(cmd)).map((r) => r.event);
const auditRows = async () => (await one<{ n: number }>("select count(*)::int as n from audit_log")).n;
const isolated = async (device: string) =>
  (await one<{ isolated: boolean }>("select isolated from devices where id = $1", [device])).isolated;
const UNTOUCHED = { result_status: null, result_detail: null, has_result_at: false };

beforeAll(async () => {
  admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  db = new pg.Client({ connectionString: url.toString() });
  await db.connect();
  await migrate(db);
  // Tests check in back to back.
  await db.query("update platform_settings set min_checkin_interval_seconds = 0");

  const prov = await id("insert into providers (name) values ('P') returning id");
  const clinic = (name: string) =>
    id("insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id", [prov, name]);
  ids.clinic = await clinic("A");
  ids.otherClinic = await clinic("B");
  const device = (c: string, host: string) =>
    id("insert into devices (clinic_id, hostname, platform) values ($1, $2, 'windows') returning id", [c, host]);
  ids.dev = await device(ids.clinic, "pc-1");
  ids.dev2 = await device(ids.clinic, "pc-2");
  ids.foreignDev = await device(ids.otherClinic, "pc-b");
});

afterAll(async () => {
  await db?.end();
  await admin?.query(`drop database if exists ${dbName}`);
  await admin?.end();
});

describe("a result for a handed-over command", () => {
  it("marks it delivered, stores the result, completes the request and is audited", async () => {
    const cmd = await sent(ids.dev);
    const req = (await one<{ r: string }>("select action_request_id as r from commands where id = $1", [cmd])).r;
    await checkin(ids.dev, [{ id: cmd, status: "succeeded", detail: "restarted in 40 s" }]);
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result_status: "succeeded",
      result_detail: "restarted in 40 s",
      has_result_at: true,
      delivered: true,
      request: "completed",
    });
    const rows = await audit(cmd);
    expect(rows.map((r) => r.event)).toEqual(["command.sent", "command.delivered", "command.result"]);
    expect(rows[2]!.detail).toEqual({
      command_id: cmd,
      action_request_id: req,
      action: "device.restart",
      device_id: ids.dev,
      status: "succeeded",
      detail: "restarted in 40 s",
    });
  });

  it.each([
    ["succeeded", "completed"],
    ["failed", "failed"],
    ["refused", "failed"],
    ["simulated", "dispatched"],
  ])("a %s result leaves the request %s", async (status, request) => {
    const cmd = await sent(ids.dev);
    await checkin(ids.dev, [{ id: cmd, status }]);
    // A missing detail is stored as an empty one.
    expect(await command(cmd)).toMatchObject({ status: "delivered", result_status: status, result_detail: "", request });
  });

  it("is stored for a command acknowledged earlier, without a second delivery entry", async () => {
    const cmd = await sent(ids.dev);
    await checkin(ids.dev, [], [cmd]);
    expect(await command(cmd)).toMatchObject({ status: "delivered", ...UNTOUCHED, request: "dispatched" });
    await checkin(ids.dev, [{ id: cmd, status: "failed", detail: "no" }]);
    expect(await command(cmd)).toMatchObject({ result_status: "failed", request: "failed" });
    expect(await events(cmd)).toEqual(["command.sent", "command.delivered", "command.result"]);
  });

  it("is accepted in the check-in that hands over the next command", async () => {
    const cmd = await sent(ids.dev);
    const next = await queue(ids.dev);
    expect(await checkin(ids.dev, [{ id: cmd, status: "succeeded" }])).toEqual([next]);
    expect((await command(cmd)).result_status).toBe("succeeded");
    await checkin(ids.dev, [{ id: next, status: "simulated" }]);
  });

  it("does not touch a request that is no longer 'dispatched'", async () => {
    const cmd = await sent(ids.dev);
    await db.query(
      "update action_requests set status = 'cancelled' where id = (select action_request_id from commands where id = $1)",
      [cmd],
    );
    await checkin(ids.dev, [{ id: cmd, status: "succeeded" }]);
    expect(await command(cmd)).toMatchObject({ status: "delivered", result_status: "succeeded", request: "cancelled" });
  });
});

describe("results that are ignored", () => {
  it("another device of the clinic, or of another clinic, cannot report for this device's command", async () => {
    const cmd = await sent(ids.dev, "device.isolate");
    const before = await auditRows();
    for (const thief of [ids.dev2, ids.foreignDev]) {
      await checkin(thief, [{ id: cmd, status: "succeeded", detail: "forged" }]);
      await checkin(thief, [{ id: cmd, status: "failed", detail: "forged" }], [cmd]);
    }
    expect(await command(cmd)).toEqual({ status: "sent", ...UNTOUCHED, delivered: false, request: "dispatched" });
    expect(await auditRows()).toBe(before);
    expect([await isolated(ids.dev), await isolated(ids.dev2), await isolated(ids.foreignDev)]).toEqual([false, false, false]);
    await checkin(ids.dev, [{ id: cmd, status: "simulated" }]);
  });

  it("a repeated result changes nothing and writes no audit entry", async () => {
    const cmd = await sent(ids.dev);
    await checkin(ids.dev, [{ id: cmd, status: "failed", detail: "first" }]);
    const state = await command(cmd);
    const at = (await one<{ t: Date }>("select result_at as t from commands where id = $1", [cmd])).t;
    const before = await auditRows();
    await checkin(ids.dev, [{ id: cmd, status: "succeeded", detail: "second" }]);
    await checkin(ids.dev, [{ id: cmd, status: "failed", detail: "first" }], [cmd]);
    expect(await command(cmd)).toEqual(state);
    expect((await one<{ t: Date }>("select result_at as t from commands where id = $1", [cmd])).t).toEqual(at);
    expect(await auditRows()).toBe(before);
  });

  it("of two results for one command in a single check-in, the first is kept", async () => {
    const cmd = await sent(ids.dev);
    await checkin(ids.dev, [
      { id: cmd, status: "refused", detail: "a" },
      { id: cmd, status: "succeeded", detail: "b" },
    ]);
    expect(await command(cmd)).toMatchObject({ result_status: "refused", result_detail: "a", request: "failed" });
    expect((await events(cmd)).filter((e) => e === "command.result")).toHaveLength(1);
  });

  it("a result for a queued command is ignored, and the command is still handed over", async () => {
    const cmd = await queue(ids.dev, "device.isolate");
    const before = await auditRows();
    expect(await checkin(ids.dev, [{ id: cmd, status: "succeeded" }])).toEqual([cmd]);
    expect(await command(cmd)).toEqual({ status: "sent", ...UNTOUCHED, delivered: false, request: "dispatched" });
    expect(await auditRows()).toBe(before + 1); // command.sent only
    expect(await isolated(ids.dev)).toBe(false);
    await checkin(ids.dev, [{ id: cmd, status: "simulated" }]);
  });

  it("a status outside the four, or an unusable entry, is ignored without failing the check-in", async () => {
    const cmd = await sent(ids.dev);
    const before = await auditRows();
    const junk: Result[] = [
      { id: cmd, status: "done" },
      { id: cmd, status: "SUCCEEDED" },
      { id: cmd, status: "" },
      { id: cmd },
      { id: cmd, status: 1 },
      { status: "succeeded" },
      { id: "not-a-uuid", status: "succeeded" },
      { id: 7, status: "succeeded" },
      { id: randomUUID(), status: "succeeded" },
    ];
    await checkin(ids.dev, [...junk, "text", 5, null, [cmd]]);
    for (const notAList of [undefined, null, {}, { id: cmd, status: "succeeded" }, "x", 3]) {
      await checkin(ids.dev, notAList);
    }
    expect(await command(cmd)).toEqual({ status: "sent", ...UNTOUCHED, delivered: false, request: "dispatched" });
    expect(await auditRows()).toBe(before);
    // A valid entry after unusable ones is still read.
    await checkin(ids.dev, [...junk, { id: cmd, status: "succeeded" }]);
    expect((await command(cmd)).result_status).toBe("succeeded");
  });

  it("only the first 64 entries are read", async () => {
    const a = await sent(ids.dev);
    const b = await sent(ids.dev);
    const filler = Array.from({ length: 63 }, () => ({ id: randomUUID(), status: "succeeded" }));
    await checkin(ids.dev, [...filler, { id: a, status: "succeeded" }, { id: b, status: "succeeded" }]);
    expect((await command(a)).result_status).toBe("succeeded");
    expect(await command(b)).toMatchObject({ status: "sent", ...UNTOUCHED });
    await checkin(ids.dev, [{ id: b, status: "simulated" }]);
  });
});

describe("detail length", () => {
  it.each([
    ["ASCII", "x".repeat(600), "x".repeat(512)],
    // Two-byte characters after one byte: the cut may not split a character.
    ["multi-byte", "a" + "é".repeat(400), "a" + "é".repeat(255)],
    ["four-byte", "😀".repeat(200), "😀".repeat(128)],
    ["exactly 512 bytes", "é".repeat(256), "é".repeat(256)],
  ])("%s detail is cut to at most 512 bytes", async (_name, given, stored) => {
    const cmd = await sent(ids.dev);
    await checkin(ids.dev, [{ id: cmd, status: "failed", detail: given }]);
    const row = await one<{ d: string; bytes: number }>(
      "select result_detail as d, octet_length(result_detail) as bytes from commands where id = $1",
      [cmd],
    );
    expect(row.d).toBe(stored);
    expect(row.bytes).toBeLessThanOrEqual(512);
    // The audit entry carries the same shortened text.
    expect((await audit(cmd)).at(-1)!.detail.detail).toBe(stored);
  });

  it("the table refuses a longer detail, a status outside the four, and a half-written result", async () => {
    const cmd = await sent(ids.dev);
    const set = (cols: string) => db.query(`update commands set ${cols} where id = $1`, [cmd]);
    await expect(set(`result_status = 'failed', result_at = now(), result_detail = repeat('x', 513)`)).rejects.toThrow(
      /commands_result_detail_check/,
    );
    await expect(set(`result_status = 'done', result_at = now(), result_detail = ''`)).rejects.toThrow(
      /commands_result_status_check/,
    );
    await expect(set(`result_status = 'failed'`)).rejects.toThrow(/commands_result_complete/);
    await expect(set(`result_at = now()`)).rejects.toThrow(/commands_result_complete/);
    const queued = await queue(ids.dev2);
    await expect(
      db.query("update commands set result_status = 'failed', result_at = now(), result_detail = '' where id = $1", [queued]),
    ).rejects.toThrow(/commands_result_not_queued/);
    await db.query("update commands set status = 'cancelled' where id = any($1::uuid[])", [[queued, cmd]]);
  });
});

describe("isolation flag", () => {
  it("is set by a succeeded isolate and cleared by a succeeded release, and by nothing else", async () => {
    const report = async (action: string, status: string) => {
      const cmd = await sent(ids.dev2, action);
      await checkin(ids.dev2, [{ id: cmd, status }]);
      return isolated(ids.dev2);
    };
    for (const status of ["failed", "refused", "simulated"]) {
      expect(await report("device.isolate", status), status).toBe(false);
    }
    expect(await report("device.restart", "succeeded")).toBe(false);
    expect(await report("device.isolate", "succeeded")).toBe(true);
    for (const status of ["failed", "refused", "simulated"]) {
      expect(await report("device.release", status), status).toBe(true);
    }
    expect(await report("device.restart", "succeeded")).toBe(true);
    expect(await isolated(ids.dev)).toBe(false); // only the reporting device
    expect(await report("device.release", "succeeded")).toBe(false);
  });
});

describe("a result for a cancelled command", () => {
  it("is stored and audited once; the command and its request stay cancelled", async () => {
    const cmd = await sent(ids.dev, "device.isolate", "ai_operator");
    await db.query("update commands set status = 'cancelled' where id = $1", [cmd]);
    await db.query(
      "update action_requests set status = 'cancelled' where id = (select action_request_id from commands where id = $1)",
      [cmd],
    );
    await checkin(ids.dev, [{ id: cmd, status: "succeeded", detail: "done before the stop" }]);
    expect(await command(cmd)).toEqual({
      status: "cancelled",
      result_status: "succeeded",
      result_detail: "done before the stop",
      has_result_at: true,
      delivered: false,
      request: "cancelled",
    });
    const rows = await audit(cmd);
    expect(rows.map((r) => r.event)).toEqual(["command.sent", "command.result_after_cancel"]);
    expect(rows[1]!.detail).toMatchObject({
      command_id: cmd,
      action: "device.isolate",
      device_id: ids.dev,
      status: "succeeded",
      // A command the AI operator requested: the size of the device's text, not the text (migration 0011).
      detail_bytes: "done before the stop".length,
      was_sent: true,
    });
    expect(rows[1]!.detail).not.toHaveProperty("detail");
    expect(rows[1]!.detail.action_request_id).toBeTruthy();
    // The device did isolate itself.
    expect(await isolated(ids.dev)).toBe(true);

    // A repeat, and a plain acknowledgement afterwards, add nothing.
    const before = await auditRows();
    await checkin(ids.dev, [{ id: cmd, status: "failed", detail: "again" }]);
    await checkin(ids.dev, [], [cmd]);
    expect(await auditRows()).toBe(before);
    expect((await command(cmd)).result_detail).toBe("done before the stop");
    await db.query("update devices set isolated = false where id = $1", [ids.dev]);
  });

  it("ignores a result for a command that was cancelled before it was handed over", async () => {
    const cmd = await queue(ids.dev, "device.isolate", "ai_operator");
    await db.query("update commands set status = 'cancelled' where id = $1", [cmd]);
    await checkin(ids.dev, [{ id: cmd, status: "succeeded" }]);
    expect(await audit(cmd)).toEqual([]);
    expect((await db.query("select result_status from commands where id = $1", [cmd])).rows[0].result_status).toBeNull();
    expect(await isolated(ids.dev)).toBe(false);
  });
});

describe("rules kept from the previous check-in function", () => {
  it("hands over at most 50 commands, oldest first, while also taking results", async () => {
    const dev = await id("insert into devices (clinic_id, hostname, platform) values ($1, 'pc-batch', 'windows') returning id", [
      ids.clinic,
    ]);
    const done = await sent(dev);
    const queued: string[] = [];
    for (let i = 0; i < 55; i++) {
      const cmd = await queue(dev);
      await db.query("update commands set created_at = now() - interval '1 hour' + $2 * interval '1 second' where id = $1", [
        cmd,
        i,
      ]);
      queued.push(cmd);
    }
    expect(await checkin(dev, [{ id: done, status: "succeeded" }])).toEqual(queued.slice(0, 50));
    expect((await command(done)).result_status).toBe("succeeded");
    await db.query("update commands set status = 'cancelled' where target_id = $1 and status in ('queued', 'sent')", [dev]);
  });

  it("cancels AI commands while the kill switch is on, but records a result reported in that check-in", async () => {
    const done = await sent(ids.dev2, "device.lock", "ai_operator");
    const held = await queue(ids.dev2, "device.restart", "ai_operator");
    const human = await queue(ids.dev2, "device.restart", "technician");
    await db.query("update clinics set ai_kill_switch = true where id = $1", [ids.clinic]);
    try {
      expect(await checkin(ids.dev2, [{ id: done, status: "succeeded" }])).toEqual([human]);
    } finally {
      await db.query("update clinics set ai_kill_switch = false where id = $1", [ids.clinic]);
    }
    expect(await command(done)).toMatchObject({ status: "delivered", result_status: "succeeded", request: "completed" });
    expect(await command(held)).toMatchObject({ status: "cancelled", request: "cancelled" });
    expect(await events(held)).toEqual(["command.cancelled_by_kill_switch"]);
    await checkin(ids.dev2, [{ id: human, status: "simulated" }]);
  });

  it("re-sends an unacknowledged command after the lease, and not one that has a result", async () => {
    const silent = await sent(ids.dev2);
    const reported = await sent(ids.dev2);
    await checkin(ids.dev2, [{ id: reported, status: "failed" }]);
    await db.query("update commands set sent_at = now() - interval '10 minutes' where id = any($1::uuid[])", [
      [silent, reported],
    ]);
    expect(await checkin(ids.dev2, [])).toEqual([silent]);
    await checkin(ids.dev2, [{ id: silent, status: "simulated" }]);
  });

  it("still refuses a repeated nonce, an unknown device and a check-in that comes too soon", async () => {
    const call = (device: string, nonce: string) =>
      db.query("select * from gateway_checkin($1, $2, '{}'::jsonb, '{}'::uuid[], '[]'::jsonb)", [device, nonce]);
    await call(ids.dev, "nonce-1");
    await expect(call(ids.dev, "nonce-1")).rejects.toMatchObject({ code: "CY001" });
    await expect(call(randomUUID(), "nonce-2")).rejects.toMatchObject({ code: "CY002" });
    await db.query("update platform_settings set min_checkin_interval_seconds = 60");
    try {
      const cmd = await queue(ids.dev);
      await db.query("update commands set status = 'sent', sent_at = now() where id = $1", [cmd]);
      await expect(checkin(ids.dev, [{ id: cmd, status: "succeeded" }])).rejects.toMatchObject({ code: "CY003" });
      expect(await command(cmd)).toMatchObject({ status: "sent", ...UNTOUCHED });
      await db.query("update commands set status = 'cancelled' where id = $1", [cmd]);
    } finally {
      await db.query("update platform_settings set min_checkin_interval_seconds = 0");
    }
  });
});

describe("privileges", () => {
  it("only the five-argument check-in exists, and only the gateway role may call it", async () => {
    const r = await db.query<{ args: string; gw: boolean; app: boolean; definer: boolean }>(
      `select pg_get_function_identity_arguments(p.oid) as args, p.prosecdef as definer,
              has_function_privilege('cyreva_gateway', p.oid, 'execute') as gw,
              has_function_privilege('cyreva_app', p.oid, 'execute') as app
       from pg_proc p where p.proname = 'gateway_checkin' and p.pronamespace = 'public'::regnamespace`,
    );
    expect(r.rows).toEqual([
      {
        args: "p_device uuid, p_nonce text, p_facts jsonb, p_acks uuid[], p_results jsonb",
        definer: true,
        gw: true,
        app: false,
      },
    ]);
  });

  it("the gateway role still has no table access", async () => {
    for (const sql of [
      "select result_status from commands",
      "update commands set result_status = 'succeeded'",
      "update devices set isolated = true",
      "update action_requests set status = 'completed'",
    ]) {
      await db.query("begin");
      await db.query("set local role cyreva_gateway");
      await expect(db.query(sql), sql).rejects.toThrow(/permission denied/);
      await db.query("rollback");
    }
  });

  it("the application role can queue a command and read a result, but cannot write one", async () => {
    const req = await id(
      `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
       values ($1, 'device.restart', $2, 'technician', 't', 'execute', 'test', 'dispatched') returning id`,
      [ids.clinic, ids.dev],
    );
    const insert = (cols: string, vals: string) =>
      withScope(db, { clinicId: ids.clinic }, (c) =>
        c.query(
          `insert into commands (clinic_id, action_request_id, target_kind, target_id, action, params${cols})
           values ($1, $2, 'device', $3, 'device.restart', '{}'${vals}) returning id`,
          [ids.clinic, req, ids.dev],
        ),
      );
    // Exactly what the API's queueCommand writes.
    const cmd = (await insert("", "")).rows[0].id as string;
    await expect(insert(", result_status, result_detail, result_at", ", 'succeeded', '', now()")).rejects.toThrow(
      /permission denied/,
    );
    for (const col of ["result_status = 'succeeded'", "result_detail = 'x'", "result_at = now()"]) {
      await expect(
        withScope(db, { clinicId: ids.clinic }, (c) => c.query(`update commands set ${col} where id = $1`, [cmd])),
      ).rejects.toThrow(/permission denied/);
    }
    expect(await checkin(ids.dev, [])).toContain(cmd);
    await checkin(ids.dev, [{ id: cmd, status: "succeeded", detail: "ok" }]);
    const seen = await withScope(db, { clinicId: ids.clinic }, (c) =>
      c.query("select result_status, result_detail from commands where id = $1", [cmd]),
    );
    expect(seen.rows).toEqual([{ result_status: "succeeded", result_detail: "ok" }]);
    // Another clinic's scope sees neither the command nor its result.
    const other = await withScope(db, { clinicId: ids.otherClinic }, (c) =>
      c.query("select 1 from commands where id = $1", [cmd]),
    );
    expect(other.rowCount).toBe(0);
  });

  it("the application role may set the two new request statuses and nothing unknown", async () => {
    const req = await id(
      `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
       values ($1, 'device.restart', $2, 'technician', 't', 'execute', 'test', 'dispatched') returning id`,
      [ids.clinic, ids.dev],
    );
    for (const status of ["completed", "failed"]) {
      await db.query("update action_requests set status = $2 where id = $1", [req, status]);
    }
    await expect(db.query("update action_requests set status = 'done' where id = $1", [req])).rejects.toThrow(
      /action_requests_status_check/,
    );
  });
});

describe("audit chain", () => {
  it("still verifies for both clinics after every result above", async () => {
    for (const c of [ids.clinic, ids.otherClinic]) {
      expect((await one<{ v: string | null }>("select audit_log_verify($1) as v", [c])).v, c).toBeNull();
    }
    const r = await one<{ n: number }>(
      "select count(*)::int as n from audit_log where event in ('command.result', 'command.result_after_cancel')",
    );
    expect(r.n).toBeGreaterThan(10);
  });
});
