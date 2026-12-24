/**
 * Development bootstrap: applies migrations, then creates one provider, one
 * clinic with a manager, and an API token for each kind of caller. Prints
 * the tokens as JSON. Needs a privileged DATABASE_URL. Not for production.
 */
import pg from "pg";
import { issueApiToken, migrate } from "./index.ts";

const url = process.env.DATABASE_URL;
if (!url) {
  console.error("DATABASE_URL is required");
  process.exit(1);
}
const db = new pg.Client({ connectionString: url });
await db.connect();
try {
  await migrate(db);
  const one = async (sql: string, params: unknown[]) =>
    (await db.query<{ id: string }>(sql, params)).rows[0]!.id;
  const providerId = await one("insert into providers (name) values ($1) returning id", ["Cyreva"]);
  const clinicId = await one(
    "insert into clinics (provider_id, name, jurisdiction) values ($1, $2, 'CA-MB') returning id",
    [providerId, "Demo Clinic"],
  );
  const managerId = await one(
    "insert into users (clinic_id, email, display_name, role) values ($1, $2, $3, 'manager') returning id",
    [clinicId, "manager@demo.test", "Demo Manager"],
  );
  console.log(
    JSON.stringify(
      {
        clinicId,
        aiOperatorToken: await issueApiToken(db, { kind: "ai_operator", principalId: "ai", providerId }),
        technicianToken: await issueApiToken(db, { kind: "technician", principalId: "tech-1", providerId }),
        managerToken: await issueApiToken(db, { kind: "manager", principalId: managerId, clinicId }),
      },
      null,
      2,
    ),
  );
} finally {
  await db.end();
}
