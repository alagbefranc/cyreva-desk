/**
 * Fixtures for tests in which the AI operator's token acts.
 *
 * Since ADR 0011 that token can request an action only for an alert it has a
 * running task for, and write to a ticket only while it has a running task
 * for that ticket. These helpers put those rows in place the way a test's
 * owner connection can; the operator itself gets a task by claiming it
 * (operator.test.ts exercises that path).
 */
import { randomUUID } from "node:crypto";
import type pg from "pg";

type Db = pg.Pool;

/**
 * Clinics made in this test database have the AI operator switched on unless
 * a test switches it off. Production default: off (migration 0011).
 */
export async function operatorOnByDefault(db: { query: (sql: string) => Promise<unknown> }): Promise<void> {
  await db.query("alter table clinics alter column operator_enabled set default true");
  await db.query("update clinics set operator_enabled = true");
  // No daily brief unless a test asks for one.
  await db.query("update platform_settings set operator_brief_hour_utc = 24");
}

/** A running operator task for an alert or a ticket, as a claim would have made it. */
export async function runningTask(db: Db, clinicId: string, kind: "alert" | "ticket", subjectId: string): Promise<string> {
  // The trigger as a claim would set it: for a ticket its latest public message from the clinic (the
  // ticket's own id when it has none), which the API compares before it lets the operator answer.
  const trigger =
    kind === "alert"
      ? subjectId
      : (
          await db.query<{ id: string }>(
            `select coalesce((select m.id::text from ticket_messages m
                               where m.ticket_id = $1 and m.visibility = 'public' and m.author_kind in ('staff', 'manager')
                               order by m.created_at desc, m.id desc limit 1), $1::text) as id`,
            [subjectId],
          )
        ).rows[0]!.id;
  const have = await db.query<{ id: string }>(
    "select id from operator_tasks where clinic_id = $1 and kind = $2 and subject_id = $3 and trigger_id = $4 and state = 'running'",
    [clinicId, kind, subjectId, trigger],
  );
  if (have.rows[0]) return have.rows[0].id;
  // A running task for an earlier message of the clinic is over, as it would be once the operator had answered.
  await db.query(
    "update operator_tasks set state = 'done', outcome = 'completed' where clinic_id = $1 and kind = $2 and subject_id = $3 and state = 'running'",
    [clinicId, kind, subjectId],
  );
  const r = await db.query<{ id: string }>(
    `insert into operator_tasks (clinic_id, kind, subject_id, trigger_id, lease_until)
     values ($1, $2, $3, $4, now() + interval '1 hour') returning id`,
    [clinicId, kind, subjectId, trigger],
  );
  return r.rows[0]!.id;
}

/**
 * A medium decoy alert from this device, with a running operator task for it. Medium: detection's fixed
 * rule does not apply, so a request for it is the operator's own. The clinic
 * gets an (empty) care-safe allow-list if it has none.
 */
export async function operatorAlert(db: Db, clinicId: string, deviceId: string, severity = "medium"): Promise<string> {
  await db.query(
    `insert into clinic_isolation_allowlists (clinic_id, allow, set_by) values ($1, '', 'technician:tech-1')
     on conflict (clinic_id) do nothing`,
    [clinicId],
  );
  // Written by the database's owner: the test's device need not be enrolled.
  const r = await db.query<{ id: string }>(
    `insert into alerts (clinic_id, device_id, kind, severity, dedup_key, detail)
     values ($1, $2, 'decoy.touched', $3, $4, $5::jsonb) returning id`,
    [clinicId, deviceId, severity, `k-${randomUUID()}`, JSON.stringify({ path: "C:\\decoy\\x.docx", operation: "write" })],
  );
  const alertId = r.rows[0]!.id;
  await runningTask(db, clinicId, "alert", alertId);
  return alertId;
}

/** The body of the one request the AI operator may make for a device: isolate it, for a fresh alert of its own. */
export async function operatorIsolateBody(db: Db, clinicId: string, deviceId: string) {
  return { action: "device.isolate", targetId: deviceId, alertId: await operatorAlert(db, clinicId, deviceId) };
}
