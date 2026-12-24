import pg from "pg";
import { buildApp } from "./app.ts";

const url = process.env.DATABASE_URL;
if (!url) {
  console.error("DATABASE_URL is required");
  process.exit(1);
}
const pool = new pg.Pool({ connectionString: url, max: 10 });
const app = buildApp(pool);
const port = Number(process.env.PORT ?? 8080);
await app.listen({ host: process.env.HOST ?? "127.0.0.1", port });
console.log(`core API listening on ${port}`);
