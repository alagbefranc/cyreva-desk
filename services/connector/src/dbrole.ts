import type pg from "pg";

/**
 * Reasons the login role is too powerful for the connector. `set role
 * cyreva_connector` is not a boundary, because the session can reset it, so
 * the login role itself must be able to do nothing but switch to
 * cyreva_connector. Checked, for the login role itself (before any SET ROLE):
 *   - not a superuser, no BYPASSRLS, not the owner of the tables;
 *   - none of the attributes CREATEROLE, CREATEDB, REPLICATION;
 *   - no other role it can switch to or inherits from, and no ADMIN option
 *     on any role, cyreva_connector included;
 *   - no privilege of its own on any table, column or sequence in schema
 *     public;
 *   - no EXECUTE on any function or procedure in schema public (the
 *     migrations revoke EXECUTE from PUBLIC on every function they create,
 *     so the login should see none; cyreva_connector's own functions are
 *     reached through SET ROLE, not through the login);
 *   - no CREATE on any schema but its own temporary one, and no CREATE on
 *     the database;
 *   - not the owner of the database, of a schema, or of anything in schema
 *     public.
 * Not checked: privileges on objects outside schema public (other schemas,
 * large objects, foreign servers, types, languages), settings and grants
 * made in other databases of the cluster, and what PUBLIC is granted in
 * system schemas.
 */
export async function privilegedDbProblems(db: pg.Pool | pg.ClientBase): Promise<string[]> {
  const r = await db.query<{
    name: string;
    rolsuper: boolean;
    rolbypassrls: boolean;
    rolcreaterole: boolean;
    rolcreatedb: boolean;
    rolreplication: boolean;
    owns: boolean;
  }>(
    `select r.rolname as name, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolreplication,
            coalesce((select pg_has_role(session_user, c.relowner, 'USAGE')
                      from pg_class c where c.oid = to_regclass('public.clinics')), false) as owns
     from pg_roles r where r.rolname = session_user`,
  );
  const row = r.rows[0];
  if (!row) return ["the login role could not be inspected"];
  const problems: string[] = [];
  if (row.rolsuper) problems.push(`login role "${row.name}" is a superuser`);
  if (row.rolbypassrls) problems.push(`login role "${row.name}" has BYPASSRLS`);
  if (row.owns && !row.rolsuper) problems.push(`login role "${row.name}" owns the clinics table`);
  // A superuser passes every privilege check; one line says it all.
  if (row.rolsuper) return problems;
  const attributes = [
    row.rolcreaterole ? "CREATEROLE" : "",
    row.rolcreatedb ? "CREATEDB" : "",
    row.rolreplication ? "REPLICATION" : "",
  ].filter((a) => a !== "");
  if (attributes.length > 0) problems.push(`login role "${row.name}" has the attributes: ${attributes.join(", ")}`);

  // Any role it can SET ROLE to, or whose privileges it inherits, directly or
  // through other roles. cyreva_connector is the one it is meant to have.
  const roles = await db.query<{ name: string }>(
    `select r.rolname as name from pg_roles r
     where r.rolname not in (session_user, 'cyreva_connector')
       and (pg_has_role(session_user, r.oid, 'SET') or pg_has_role(session_user, r.oid, 'USAGE'))
     order by 1`,
  );
  if (roles.rows.length > 0) {
    problems.push(`login role "${row.name}" can also act as: ${names(roles.rows)}`);
  }

  // Privileges the login holds itself (or through PUBLIC or an inherited
  // role), before any SET ROLE. cyreva_connector has none on any table.
  const objects = await db.query<{ name: string }>(
    `select c.relname as name from pg_class c
     where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p', 'v', 'm', 'f', 'S')
       and case when c.relkind = 'S'
             then has_sequence_privilege(session_user, c.oid, 'USAGE')
               or has_sequence_privilege(session_user, c.oid, 'SELECT')
               or has_sequence_privilege(session_user, c.oid, 'UPDATE')
             else has_table_privilege(session_user, c.oid, 'SELECT')
               or has_table_privilege(session_user, c.oid, 'INSERT')
               or has_table_privilege(session_user, c.oid, 'UPDATE')
               or has_table_privilege(session_user, c.oid, 'DELETE')
               or has_table_privilege(session_user, c.oid, 'TRUNCATE')
               or has_table_privilege(session_user, c.oid, 'REFERENCES')
               or has_table_privilege(session_user, c.oid, 'TRIGGER')
               or has_any_column_privilege(session_user, c.oid, 'SELECT')
               or has_any_column_privilege(session_user, c.oid, 'INSERT')
               or has_any_column_privilege(session_user, c.oid, 'UPDATE')
               or has_any_column_privilege(session_user, c.oid, 'REFERENCES')
           end
     order by 1`,
  );
  if (objects.rows.length > 0) {
    problems.push(`login role "${row.name}" holds privileges of its own on: ${names(objects.rows)}`);
  }

  // A role it may hand out or take away, cyreva_connector included: with
  // ADMIN option it could grant that role, or itself, to anyone.
  const admin = await db.query<{ name: string }>(
    `select distinct r.rolname as name
     from pg_auth_members m join pg_roles r on r.oid = m.roleid
     where m.admin_option and pg_has_role(session_user, m.member, 'USAGE')
     order by 1`,
  );
  if (admin.rows.length > 0) {
    problems.push(`login role "${row.name}" has ADMIN option on: ${names(admin.rows)}`);
  }

  // Functions it may call as itself. Every function the migrations create is
  // revoked from PUBLIC, so a login that may only SET ROLE sees none here.
  const functions = await db.query<{ name: string }>(
    `select distinct p.proname as name from pg_proc p
     where p.pronamespace = 'public'::regnamespace
       and has_function_privilege(session_user, p.oid, 'EXECUTE')
     order by 1`,
  );
  if (functions.rows.length > 0) {
    problems.push(`login role "${row.name}" may itself execute: ${names(functions.rows)}`);
  }

  // Places it may create objects in, and the database itself.
  const create = await db.query<{ name: string }>(
    `select 'schema ' || n.nspname as name from pg_namespace n
     where n.nspname !~ '^pg_te?mp_' and n.nspname !~ '^pg_toast'
       and has_schema_privilege(session_user, n.oid, 'CREATE')
     union all
     select 'database ' || current_database()
     where has_database_privilege(session_user, current_database(), 'CREATE')
     order by 1`,
  );
  if (create.rows.length > 0) {
    problems.push(`login role "${row.name}" may create objects in: ${names(create.rows)}`);
  }

  // Things it owns: an owner can replace a function, alter a schema, grant to itself.
  const owned = await db.query<{ name: string }>(
    `select 'database ' || d.datname as name from pg_database d
     where d.datname = current_database() and pg_has_role(session_user, d.datdba, 'USAGE')
     union all
     select 'schema ' || n.nspname from pg_namespace n
     where n.nspname !~ '^pg_te?mp_' and n.nspname !~ '^pg_toast' and pg_has_role(session_user, n.nspowner, 'USAGE')
     union all
     select 'function ' || p.proname from pg_proc p
     where p.pronamespace = 'public'::regnamespace and pg_has_role(session_user, p.proowner, 'USAGE')
     union all
     select 'relation ' || c.relname from pg_class c
     where c.relnamespace = 'public'::regnamespace and pg_has_role(session_user, c.relowner, 'USAGE')
     order by 1`,
  );
  if (owned.rows.length > 0) {
    problems.push(`login role "${row.name}" owns: ${names(owned.rows)}`);
  }
  return problems;
}

/** Up to eight names, then a count. Object and role names only; never data. */
function names(rows: { name: string }[]): string {
  const shown = rows.slice(0, 8).map((x) => x.name).join(", ");
  return rows.length > 8 ? `${shown} and ${rows.length - 8} more` : shown;
}
