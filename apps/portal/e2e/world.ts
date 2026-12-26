/**
 * Starts everything an end-to-end run needs, as real processes: a database
 * of its own, migrated; the API (services/api/src/server.ts); the portal's
 * client, built; and the portal server. Everything listens on 127.0.0.1.
 */
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createWriteStream, mkdtempSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { migrate } from "@cyreva/db";
import pg from "pg";
import { seed, until, type Seeded } from "./seed.ts";

const here = dirname(fileURLToPath(import.meta.url));
const portalDir = join(here, "..");
const repo = join(portalDir, "..", "..");

export interface World {
  dbUrl: string;
  apiUrl: string;
  portalUrl: string;
  logDir: string;
  seeded: Seeded;
  stop: () => Promise<void>;
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as { port: number };
      s.close(() => resolve(port));
    });
  });
}

async function answers(url: string): Promise<boolean> {
  try {
    return (await fetch(url, { signal: AbortSignal.timeout(1000) })).status < 500;
  } catch {
    return false;
  }
}

export async function startWorld(): Promise<World> {
  const adminUrl = process.env.TEST_DATABASE_URL;
  if (!adminUrl) throw new Error("TEST_DATABASE_URL is required (a superuser connection)");
  const dbName = `portal_e2e_${process.pid}_${Date.now()}`;
  const logDir = process.env.PORTAL_E2E_LOG_DIR ?? mkdtempSync(join(tmpdir(), "portal-e2e-"));
  const children: ChildProcess[] = [];
  const admin = new pg.Client({ connectionString: adminUrl });
  await admin.connect();
  let db: pg.Client | undefined;

  const stop = async () => {
    for (const child of children) child.kill("SIGTERM");
    await Promise.all(
      children.map(
        (child) =>
          new Promise<void>((resolve) => {
            if (child.exitCode !== null || child.signalCode !== null) return resolve();
            const hard = setTimeout(() => child.kill("SIGKILL"), 5000);
            child.once("exit", () => {
              clearTimeout(hard);
              resolve();
            });
          }),
      ),
    );
    await db?.end().catch(() => {});
    await admin.query(`drop database if exists ${dbName} with (force)`);
    await admin.end();
  };

  try {
    await admin.query(`create database ${dbName}`);
    const url = new URL(adminUrl);
    url.pathname = `/${dbName}`;
    const dbUrl = url.toString();
    db = new pg.Client({ connectionString: dbUrl });
    await db.connect();
    await migrate(db);

    // The client, built the way `pnpm build` builds it.
    const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
    execFileSync(process.execPath, [tsc, "-p", join(portalDir, "tsconfig.client.json")], { stdio: "inherit" });

    const run = (name: string, script: string, env: Record<string, string>) => {
      const child = spawn(process.execPath, ["--experimental-strip-types", "--disable-warning=ExperimentalWarning", script], {
        cwd: repo,
        env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", ...env },
        stdio: ["ignore", "pipe", "pipe"],
      });
      const log = createWriteStream(join(logDir, `${name}.log`));
      child.stdout!.pipe(log);
      child.stderr!.pipe(log);
      children.push(child);
      return child;
    };
    const apiPort = await freePort();
    const portalPort = await freePort();
    const apiUrl = `http://127.0.0.1:${apiPort}`;
    const portalUrl = `http://127.0.0.1:${portalPort}`;
    const api = run("api", join(repo, "services/api/src/server.ts"), { DATABASE_URL: dbUrl, PORT: String(apiPort), HOST: "127.0.0.1", CYREVA_ALLOW_PRIVILEGED_DB: "1" });
    const portal = run("portal", join(portalDir, "src/server/main.ts"), { PORTAL_PORT: String(portalPort), HOST: "127.0.0.1", PORTAL_API_URL: apiUrl });
    await until("the API and the portal answer", async () => {
      if (api.exitCode !== null) throw new Error(`the API exited; see ${join(logDir, "api.log")}`);
      if (portal.exitCode !== null) throw new Error(`the portal exited; see ${join(logDir, "portal.log")}`);
      return (await answers(`${apiUrl}/healthz`)) && (await answers(`${portalUrl}/`));
    });
    const seeded = await seed(db, apiUrl);
    return { dbUrl, apiUrl, portalUrl, logDir, seeded, stop };
  } catch (err) {
    await stop().catch(() => {});
    throw err;
  }
}
