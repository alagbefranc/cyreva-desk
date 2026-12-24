/**
 * The real connector process (src/main.ts): what it refuses to start with,
 * its two modes, and one pass through the database as a restricted login.
 * The database used here has no connected clinic, so the process has no
 * reason to call Microsoft and makes no network request.
 */
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { migrate } from "@cyreva/db";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { privilegedDbProblems } from "../src/dbrole.ts";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");

const MAIN = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "main.ts");
const suffix = `${process.pid}_${Date.now()}`;
const dbName = `cyreva_connector_proc_${suffix}`;
const loginRole = `cyreva_connector_login_${suffix}`;
const strangerRole = `cyreva_connector_stranger_${suffix}`;
// Logins that can become cyreva_connector and can also do more.
const manyRolesLogin = `cyreva_connector_many_${suffix}`;
const tableLogin = `cyreva_connector_tables_${suffix}`;
const columnLogin = `cyreva_connector_column_${suffix}`;
const inheritLogin = `cyreva_connector_inherit_${suffix}`;
const viaRole = `cyreva_connector_via_${suffix}`;
// Logins that hold something the table checks do not see.
const functionLogin = `cyreva_connector_fn_${suffix}`;
const schemaLogin = `cyreva_connector_schema_${suffix}`;
const databaseLogin = `cyreva_connector_dbcreate_${suffix}`;
const createroleLogin = `cyreva_connector_createrole_${suffix}`;
const createdbLogin = `cyreva_connector_createdb_${suffix}`;
const replicationLogin = `cyreva_connector_repl_${suffix}`;
const adminLogin = `cyreva_connector_admin_${suffix}`;
const ownerLogin = `cyreva_connector_owner_${suffix}`;
const moreLogins = [functionLogin, schemaLogin, databaseLogin, createroleLogin, createdbLogin, replicationLogin, adminLogin, ownerLogin];
const extraRoles = [manyRolesLogin, tableLogin, columnLogin, inheritLogin, viaRole, ...moreLogins];
// Made up for each run: a password for the throwaway roles and a client secret that opens nothing.
const LOGIN_PASSWORD = `t${randomBytes(16).toString("hex")}`;
const SECRET = `test-${randomBytes(18).toString("base64url")}`;
const M365 = { M365_CLIENT_ID: randomUUID(), M365_CLIENT_SECRET: SECRET };

let admin: pg.Client;
let db: pg.Client;
let dbUrl = "";
let clinic = "";
let user = "";
const children: ChildProcess[] = [];

function urlAs(role: string): string {
  const u = new URL(dbUrl);
  u.username = role;
  u.password = LOGIN_PASSWORD;
  return u.toString();
}

interface Run {
  child: ChildProcess;
  output: () => string;
  exited: Promise<number>;
  /** Resolves when the output matches, rejects if the process exits first. */
  saw: (re: RegExp) => Promise<void>;
}

function start(databaseUrl: string, args: string[] = [], env: Record<string, string> = M365): Run {
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => k !== "CYREVA_ALLOW_PRIVILEGED_DB" && !k.startsWith("M365_")),
  );
  const child = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", MAIN, ...args], {
    env: { ...inherited, DATABASE_URL: databaseUrl, CONNECTOR_COMMAND_INTERVAL_SECONDS: "1", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let out = "";
  const waiters: { re: RegExp; ok: () => void }[] = [];
  const onData = (chunk: Buffer) => {
    out += chunk.toString();
    for (const w of waiters.splice(0)) (w.re.test(out) ? w.ok() : waiters.push(w));
  };
  child.stdout!.on("data", onData);
  child.stderr!.on("data", onData);
  const exited = new Promise<number>((resolve) => child.on("exit", (code) => resolve(code ?? -1)));
  return {
    child,
    output: () => out,
    exited,
    saw: (re) =>
      new Promise((resolve, reject) => {
        if (re.test(out)) return resolve();
        waiters.push({ re, ok: resolve });
        void exited.then(() => (re.test(out) ? resolve() : reject(new Error(`exited without ${re}:\n${out}`))));
      }),
  };
}

async function queue(action = "account.lock"): Promise<string> {
  const req = (
    await db.query<{ id: string }>(
      `insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
       values ($1, $2, $3, 'technician', 't', 'execute', 'test', 'dispatched') returning id`,
      [clinic, action, user],
    )
  ).rows[0]!.id;
  return (
    await db.query<{ id: string }>(
      `insert into commands (clinic_id, action_request_id, target_kind, target_id, action)
       values ($1, $2, 'account', $3, $4) returning id`,
      [clinic, req, user, action],
    )
  ).rows[0]!.id;
}
const command = async (cmd: string) =>
  (
    await db.query<{ status: string; result: string | null; detail: string | null }>(
      "select status, result_status as result, result_detail as detail from commands where id = $1",
      [cmd],
    )
  ).rows[0]!;

beforeAll(async () => {
  admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  dbUrl = url.toString();
  db = new pg.Client({ connectionString: dbUrl });
  await db.connect();
  await migrate(db);
  const prov = (await db.query<{ id: string }>("insert into providers (name) values ('Cyreva') returning id")).rows[0]!.id;
  clinic = (
    await db.query<{ id: string }>(
      "insert into clinics (provider_id, name, jurisdiction) values ($1, 'A', 'CA-MB') returning id",
      [prov],
    )
  ).rows[0]!.id;
  user = (
    await db.query<{ id: string }>(
      "insert into users (clinic_id, email, display_name, role) values ($1, 'sara@a.test', 'Sara', 'staff') returning id",
      [clinic],
    )
  ).rows[0]!.id;
  await admin.query(`create role ${loginRole} login noinherit password '${LOGIN_PASSWORD}'`);
  await admin.query(`grant cyreva_connector to ${loginRole} with inherit false, set true`);
  await admin.query(`create role ${strangerRole} login noinherit password '${LOGIN_PASSWORD}'`);
  for (const r of [manyRolesLogin, tableLogin, columnLogin, inheritLogin]) {
    await admin.query(`create role ${r} login noinherit password '${LOGIN_PASSWORD}'`);
    await admin.query(`grant cyreva_connector to ${r} with inherit false, set true`);
  }
  // May also switch to the API's and the gateway's roles.
  await admin.query(`grant cyreva_app, cyreva_gateway to ${manyRolesLogin} with inherit false, set true`);
  // Holds table privileges of its own.
  await db.query(`grant select, update on users, api_tokens, identity_accounts to ${tableLogin}`);
  // Holds one column privilege of its own.
  await db.query(`grant update (status) on commands to ${columnLogin}`);
  // Inherits, through another role, from a role that reads everything.
  await admin.query(`create role ${viaRole} nologin`);
  await admin.query(`grant pg_read_all_data to ${viaRole}`);
  await admin.query(`grant ${viaRole} to ${inheritLogin} with inherit true, set false`);

  for (const r of moreLogins) {
    await admin.query(`create role ${r} login noinherit password '${LOGIN_PASSWORD}'`);
    // ADMIN option is given to adminLogin below, with its membership.
    if (r !== adminLogin) await admin.query(`grant cyreva_connector to ${r} with inherit false, set true`);
  }
  // May itself call a function of the API's: here the one that resolves API tokens.
  await db.query(`grant execute on function auth_lookup_token(bytea) to ${functionLogin}`);
  // May create objects in schema public, or schemas in the database.
  await db.query(`grant create on schema public to ${schemaLogin}`);
  await admin.query(`grant create on database ${dbName} to ${databaseLogin}`);
  // Role attributes.
  await admin.query(`alter role ${createroleLogin} createrole`);
  await admin.query(`alter role ${createdbLogin} createdb`);
  await admin.query(`alter role ${replicationLogin} replication`);
  // May hand cyreva_connector to anyone.
  await admin.query(`grant cyreva_connector to ${adminLogin} with admin true, inherit false, set true`);
  // Owns a function in schema public.
  await db.query(`create function owned_by_login_${suffix}() returns integer language sql as 'select 1'`);
  await db.query(`revoke all on function owned_by_login_${suffix}() from public`);
  await db.query(`alter function owned_by_login_${suffix}() owner to ${ownerLogin}`);
});

afterAll(async () => {
  for (const c of children) if (c.exitCode === null) c.kill("SIGKILL");
  await db?.end();
  await admin?.query(`drop database if exists ${dbName} with (force)`);
  for (const r of [loginRole, strangerRole, ...extraRoles]) {
    await admin?.query(`drop owned by ${r}`).catch(() => {});
    await admin?.query(`drop role if exists ${r}`);
  }
  await admin?.end();
});

describe("connector process", { timeout: 30_000 }, () => {
  it("refuses to start on a superuser login", async () => {
    const cmd = await queue();
    const run = start(dbUrl, ["--once"]);
    expect(await run.exited).toBe(1);
    expect(run.output()).toMatch(/refusing to start/);
    expect(run.output()).toMatch(/is a superuser/);
    expect((await command(cmd)).status).toBe("queued");
    await db.query("delete from commands where id = $1", [cmd]);
  });

  it("starts on one only with CYREVA_ALLOW_PRIVILEGED_DB=1, warns, and is in observe mode by default", async () => {
    const cmd = await queue();
    const run = start(dbUrl, ["--once"], { ...M365, CYREVA_ALLOW_PRIVILEGED_DB: "1" });
    expect(await run.exited, run.output()).toBe(0);
    expect(run.output()).toMatch(/WARNING: running with a privileged database login/);
    expect(run.output()).toMatch(/OBSERVE MODE/);
    expect(run.output()).not.toMatch(/ENFORCE MODE/);
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result: "refused",
      detail: "Microsoft 365 is not connected for this clinic",
    });
  });

  it("runs as a NOINHERIT login that may only SET ROLE cyreva_connector, without a warning", async () => {
    const cmd = await queue("account.reset_password");
    const run = start(urlAs(loginRole), ["--once"]);
    expect(await run.exited, run.output()).toBe(0);
    expect(run.output()).not.toMatch(/WARNING/);
    expect(await command(cmd)).toEqual({
      status: "delivered",
      result: "refused",
      detail: "not supported by this connector version",
    });
    // That login has no way to the tables.
    const c = new pg.Client({ connectionString: urlAs(loginRole) });
    await c.connect();
    try {
      await expect(c.query("select 1 from commands")).rejects.toThrow(/permission denied/);
      await c.query("set role cyreva_connector");
      await expect(c.query("select 1 from commands")).rejects.toThrow(/permission denied/);
    } finally {
      await c.end();
    }
  });

  it("announces enforce mode only when started with --enforce", async () => {
    const run = start(urlAs(loginRole), ["--once", "--enforce"]);
    expect(await run.exited, run.output()).toBe(0);
    expect(run.output()).toMatch(/ENFORCE MODE/);
    expect(run.output()).not.toMatch(/OBSERVE MODE/);
    // An environment variable is not the flag.
    const env = start(urlAs(loginRole), ["--once"], { ...M365, ENFORCE: "1", CONNECTOR_ENFORCE: "1", CYREVA_ENFORCE: "true" });
    expect(await env.exited).toBe(0);
    expect(env.output()).toMatch(/OBSERVE MODE/);
  });

  it("refuses a login that cannot become cyreva_connector", async () => {
    const run = start(urlAs(strangerRole), ["--once"]);
    expect(await run.exited).toBe(1);
    expect(run.output()).toMatch(/does not accept this login as cyreva_connector/);
  });

  it("refuses to start without a complete Microsoft 365 configuration, or with an unknown flag", async () => {
    const none = start(urlAs(loginRole), ["--once"], {});
    expect(await none.exited).toBe(1);
    expect(none.output()).toMatch(/M365_CLIENT_ID/);
    const half = start(urlAs(loginRole), ["--once"], { M365_CLIENT_ID: M365.M365_CLIENT_ID });
    expect(await half.exited).toBe(1);
    expect(half.output()).toMatch(/no credential/);
    const flag = start(urlAs(loginRole), ["--enforce=false"]);
    expect(await flag.exited).toBe(1);
    expect(flag.output()).toMatch(/unknown argument/);
  });

  it("keeps running, picks up a command queued later, and stops on SIGTERM", async () => {
    const run = start(urlAs(loginRole));
    await run.saw(/connector started/);
    const cmd = await queue("account.unlock");
    for (let i = 0; i < 100 && (await command(cmd)).result === null; i++) await new Promise((r) => setTimeout(r, 100));
    expect((await command(cmd)).result).toBe("refused");
    run.child.kill("SIGTERM");
    expect(await run.exited).toBe(0);
    expect(run.output()).toMatch(/connector stopped/);
  });

  async function problemsOf(role: string): Promise<string[]> {
    const c = new pg.Client({ connectionString: urlAs(role) });
    await c.connect();
    try {
      return await privilegedDbProblems(c);
    } finally {
      await c.end();
    }
  }

  it("the login check passes only a login that can do nothing but become cyreva_connector", async () => {
    expect(await problemsOf(loginRole)).toEqual([]);
    expect(await problemsOf(manyRolesLogin)).toEqual([
      `login role "${manyRolesLogin}" can also act as: cyreva_app, cyreva_gateway`,
    ]);
    expect(await problemsOf(tableLogin)).toEqual([
      `login role "${tableLogin}" holds privileges of its own on: api_tokens, identity_accounts, users`,
    ]);
    expect(await problemsOf(columnLogin)).toEqual([`login role "${columnLogin}" holds privileges of its own on: commands`]);
    const inherited = await problemsOf(inheritLogin);
    expect(inherited[0]).toMatch(new RegExp(`can also act as: .*${viaRole}`));
    expect(inherited[0]).toContain("pg_read_all_data");
    expect(inherited[1]).toMatch(/holds privileges of its own on: .* and \d+ more$/);
  });

  it("the login check also sees function, schema and database privileges, role attributes, ADMIN option and ownership", async () => {
    expect(await problemsOf(functionLogin)).toEqual([`login role "${functionLogin}" may itself execute: auth_lookup_token`]);
    expect(await problemsOf(schemaLogin)).toEqual([`login role "${schemaLogin}" may create objects in: schema public`]);
    expect(await problemsOf(databaseLogin)).toEqual([`login role "${databaseLogin}" may create objects in: database ${dbName}`]);
    expect(await problemsOf(createroleLogin)).toEqual([`login role "${createroleLogin}" has the attributes: CREATEROLE`]);
    expect(await problemsOf(createdbLogin)).toEqual([`login role "${createdbLogin}" has the attributes: CREATEDB`]);
    expect(await problemsOf(replicationLogin)).toEqual([`login role "${replicationLogin}" has the attributes: REPLICATION`]);
    expect(await problemsOf(adminLogin)).toEqual([`login role "${adminLogin}" has ADMIN option on: cyreva_connector`]);
    expect(await problemsOf(ownerLogin)).toEqual([
      `login role "${ownerLogin}" may itself execute: owned_by_login_${suffix}`,
      `login role "${ownerLogin}" owns: function owned_by_login_${suffix}`,
    ]);
    // The clean login is still clean.
    expect(await problemsOf(loginRole)).toEqual([]);
  });

  it.each([
    ["may itself execute a function of the API's", () => functionLogin, /may itself execute: auth_lookup_token/],
    ["may create objects in schema public", () => schemaLogin, /may create objects in: schema public/],
    ["has the CREATEROLE attribute", () => createroleLogin, /has the attributes: CREATEROLE/],
    ["has ADMIN option on cyreva_connector", () => adminLogin, /has ADMIN option on: cyreva_connector/],
    ["can also switch to the API's and the gateway's roles", () => manyRolesLogin, /can also act as: cyreva_app, cyreva_gateway/],
    ["holds table privileges of its own", () => tableLogin, /holds privileges of its own on: api_tokens, identity_accounts, users/],
    ["holds a column privilege of its own", () => columnLogin, /holds privileges of its own on: commands/],
    ["inherits from a role that reads every table", () => inheritLogin, /pg_read_all_data/],
  ])("refuses to start on a login that %s", async (_n, role, message) => {
    const cmd = await queue();
    const run = start(urlAs(role()), ["--once"]);
    expect(await run.exited, run.output()).toBe(1);
    expect(run.output()).toMatch(/refusing to start/);
    expect(run.output()).toMatch(message);
    expect((await command(cmd)).status).toBe("queued");
    await db.query("delete from commands where id = $1", [cmd]);
    // With the development override it starts, and says what is wrong.
    const allowed = start(urlAs(role()), ["--once"], { ...M365, CYREVA_ALLOW_PRIVILEGED_DB: "1" });
    expect(await allowed.exited, allowed.output()).toBe(0);
    expect(allowed.output()).toMatch(/WARNING: running with a privileged database login/);
    expect(allowed.output()).toMatch(message);
  });

  it("never prints the credential", async () => {
    const run = start(urlAs(loginRole), ["--once"]);
    await run.exited;
    expect(run.output()).not.toContain(SECRET);
    expect(run.output()).not.toContain(LOGIN_PASSWORD);
  });
});
