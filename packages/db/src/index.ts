import { readFile, readdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type pg from "pg";

const MIGRATIONS_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "migrations");

/** Applies any migration files not yet recorded, in file-name order. */
export async function migrate(client: pg.Client): Promise<string[]> {
  await client.query(
    `create table if not exists schema_migrations (
       name text primary key, applied_at timestamptz not null default now())`,
  );
  const done = new Set(
    (await client.query<{ name: string }>("select name from schema_migrations")).rows.map(
      (r) => r.name,
    ),
  );
  const files = (await readdir(MIGRATIONS_DIR)).filter((f) => f.endsWith(".sql")).sort();
  const applied: string[] = [];
  for (const file of files) {
    if (done.has(file)) continue;
    const sql = await readFile(join(MIGRATIONS_DIR, file), "utf8");
    await client.query("begin");
    try {
      await client.query(sql);
      await client.query("insert into schema_migrations (name) values ($1)", [file]);
      await client.query("commit");
    } catch (err) {
      await client.query("rollback");
      throw err;
    }
    applied.push(file);
  }
  return applied;
}

export type Scope = { clinicId: string } | { providerId: string };

/**
 * Runs fn in a transaction as the unprivileged application role, scoped to
 * one clinic or one provider. The scope lasts only for the transaction.
 */
export async function withScope<T>(
  client: pg.Client,
  scope: Scope,
  fn: (client: pg.Client) => Promise<T>,
): Promise<T> {
  await client.query("begin");
  try {
    await client.query("set local role cyreva_app");
    if ("clinicId" in scope) {
      await client.query("select set_config('app.clinic_id', $1, true)", [scope.clinicId]);
    } else {
      await client.query("select set_config('app.provider_id', $1, true)", [scope.providerId]);
    }
    const result = await fn(client);
    await client.query("commit");
    return result;
  } catch (err) {
    await client.query("rollback");
    throw err;
  }
}
