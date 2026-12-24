import pg from "pg";
import { buildApp } from "./app.ts";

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

const app = buildApp(pool, {
  authPool,
  logger: { redact: ["req.headers.authorization"] },
});

// Without a listener, an idle connection dropped by Postgres is an unhandled
// 'error' event and kills the process.
for (const p of [pool, authPool]) {
  p.on("error", (err) => app.log.error({ err }, "idle database connection failed"));
}

async function shutdown(signal: string): Promise<void> {
  app.log.info(`${signal} received, shutting down`);
  await app.close();
  await Promise.all([pool.end(), authPool.end()]);
  process.exit(0);
}
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

const port = Number(process.env.PORT ?? 8080);
await app.listen({ host: process.env.HOST ?? "127.0.0.1", port });
