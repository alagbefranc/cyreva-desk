import pg from "pg";
import { buildApp } from "./app.ts";
import { privilegedDbProblems } from "./dbrole.ts";

const url = process.env.DATABASE_URL;
if (!url) {
  console.error("DATABASE_URL is required");
  process.exit(1);
}
const poolOptions = { connectionString: url, connectionTimeoutMillis: 5000 };
const pool = new pg.Pool({ ...poolOptions, max: 10 });
// Token lookups get their own connections so a burst of work for one clinic
// cannot lock everyone else out.
const authPool = new pg.Pool({ ...poolOptions, max: 3 });
// Reserved for the kill switch.
const controlPool = new pg.Pool({ ...poolOptions, max: 2 });
const pools = [pool, authPool, controlPool];

// buildApp attaches 'error' listeners to the pools and to every client, so a
// connection dropped by Postgres, idle or mid-request, does not kill the process.
const app = buildApp(pool, {
  authPool,
  controlPool,
  logger: { redact: ["req.headers.authorization"] },
});

// The API must log in as a role that cannot bypass row-level security.
let problems: string[];
try {
  problems = await privilegedDbProblems(authPool);
} catch (err) {
  app.log.error({ err }, "could not check the database login role");
  process.exit(1);
}
if (problems.length > 0) {
  if (process.env.CYREVA_ALLOW_PRIVILEGED_DB === "1") {
    app.log.warn(
      { problems },
      "WARNING: running with a privileged database login (CYREVA_ALLOW_PRIVILEGED_DB=1). " +
        "Tenant isolation does not hold against this process. Development only.",
    );
  } else {
    app.log.error(
      { problems },
      "refusing to start: the database login role can bypass row-level security. Connect as a " +
        "NOINHERIT login role that may only SET ROLE cyreva_app, or set CYREVA_ALLOW_PRIVILEGED_DB=1 for development.",
    );
    process.exit(1);
  }
}

async function shutdown(signal: string): Promise<void> {
  app.log.info(`${signal} received, shutting down`);
  await app.close();
  await Promise.all(pools.map((p) => p.end()));
  process.exit(0);
}
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

const port = Number(process.env.PORT ?? 8080);
await app.listen({ host: process.env.HOST ?? "127.0.0.1", port });
