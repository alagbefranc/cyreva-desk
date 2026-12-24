import type pg from "pg";

/**
 * Reasons the login role is too powerful for the API. `set role cyreva_app`
 * is not a boundary: the session can reset it and regain whatever the login
 * role has, so the login role itself must not be able to bypass row security.
 */
export async function privilegedDbProblems(db: pg.Pool | pg.ClientBase): Promise<string[]> {
  const r = await db.query<{ name: string; rolsuper: boolean; rolbypassrls: boolean; owns: boolean }>(
    `select r.rolname as name, r.rolsuper, r.rolbypassrls,
            coalesce((select pg_has_role(session_user, c.relowner, 'USAGE')
                      from pg_class c where c.oid = to_regclass('public.clinics')), false) as owns
     from pg_roles r where r.rolname = session_user`,
  );
  const row = r.rows[0];
  if (!row) return ["the login role could not be inspected"];
  const problems: string[] = [];
  if (row.rolsuper) problems.push(`login role "${row.name}" is a superuser`);
  if (row.rolbypassrls) problems.push(`login role "${row.name}" has BYPASSRLS`);
  // Table owners are exempt from row security on their own tables.
  if (row.owns && !row.rolsuper) problems.push(`login role "${row.name}" owns the clinics table`);
  return problems;
}
