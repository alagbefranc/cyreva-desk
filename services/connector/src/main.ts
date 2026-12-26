/**
 * Connector process. Environment:
 *   DATABASE_URL                         a login role that may only SET ROLE cyreva_connector:
 *                                        no other role, no privilege of its own on any table
 *   M365_CLIENT_ID and a credential      see @cyreva/m365 loadM365Config
 *   CONNECTOR_SYNC_INTERVAL_SECONDS      default 900
 *   CONNECTOR_COMMAND_INTERVAL_SECONDS   default 5
 *   CONNECTOR_SIGNAL_INTERVAL_SECONDS    default 15: how often the connector asks the database
 *                                        which tenants are due for a reading of their account
 *                                        signals. How often ONE tenant is read is the database's
 *                                        platform_settings.account_poll_interval_seconds (300).
 * Flags:
 *   --enforce   carry account commands out. Without it the connector is in
 *               observe mode and changes nothing in Microsoft 365.
 *   --once      one pass, then exit.
 */
import { ConfigError, GraphClient, loadM365Config, type M365Config } from "@cyreva/m365";
import pg from "pg";
import { privilegedDbProblems } from "./dbrole.ts";
import { pollAccounts, type DetectDeps } from "./detect.ts";
import { PgStore } from "./store.ts";
import { runCommands, syncDue, type Log, type SyncSchedule, type WorkerDeps } from "./worker.ts";

const log: Log = (level, message, fields = {}) => {
  console.log(JSON.stringify({ time: new Date().toISOString(), level, msg: message, ...fields }));
};

function die(message: string, fields: Record<string, unknown> = {}): never {
  log("error", message, fields);
  process.exit(1);
}

const args = process.argv.slice(2);
const unknown = args.filter((a) => a !== "--enforce" && a !== "--once");
if (unknown.length > 0) die("unknown argument", { arguments: unknown });
const enforce = args.includes("--enforce");
const once = args.includes("--once");

function seconds(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback * 1000;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 1 || n > 86_400) die(`${name} must be a number of seconds between 1 and 86400`);
  return n * 1000;
}

const url = process.env.DATABASE_URL;
if (!url) die("DATABASE_URL is required");
const syncIntervalMs = seconds("CONNECTOR_SYNC_INTERVAL_SECONDS", 900);
const commandIntervalMs = seconds("CONNECTOR_COMMAND_INTERVAL_SECONDS", 5);
const signalIntervalMs = seconds("CONNECTOR_SIGNAL_INTERVAL_SECONDS", 15);

let config: M365Config;
try {
  config = loadM365Config(process.env);
} catch (err) {
  // ConfigError messages name variables and never contain their values.
  die(err instanceof ConfigError ? err.message : "the Microsoft 365 configuration could not be read");
}

const pool = new pg.Pool({ connectionString: url, max: 4, connectionTimeoutMillis: 5000 });
pool.on("error", () => log("error", "database connection failed"));

let problems: string[];
try {
  problems = await privilegedDbProblems(pool);
} catch {
  die("could not check the database login role");
}
if (problems.length > 0) {
  if (process.env.CYREVA_ALLOW_PRIVILEGED_DB === "1") {
    log(
      "warn",
      "WARNING: running with a privileged database login (CYREVA_ALLOW_PRIVILEGED_DB=1). " +
        "The connector's no-table-access restriction does not hold for this process. Development only.",
      { problems },
    );
  } else {
    die(
      "refusing to start: the database login role can do more than SET ROLE cyreva_connector. Connect as a " +
        "NOINHERIT login role that is a member of cyreva_connector only and holds no privilege of its own, " +
        "or set CYREVA_ALLOW_PRIVILEGED_DB=1 for development.",
      { problems },
    );
  }
}

const store = new PgStore(pool);
try {
  // Fails here, not at the first command, if the role or the schema is missing.
  await store.commandClinics();
} catch {
  die("the database does not accept this login as cyreva_connector, or the migrations have not been applied");
}

const graph = new GraphClient({ clientId: config.clientId, credential: config.credential });
const deps: WorkerDeps = { store, graph, enforce, log };
// Account takeover detection only reads, so it runs in observe mode too.
const detect: DetectDeps = { store, graph, log, apps: new Map() };
const schedule: SyncSchedule = {
  intervalMs: syncIntervalMs,
  retryMs: Math.min(syncIntervalMs, 5 * 60 * 1000),
  attempts: new Map(),
};

log(
  "info",
  enforce
    ? "ENFORCE MODE: account commands will be carried out in Microsoft 365"
    : "OBSERVE MODE: account commands are simulated; nothing in Microsoft 365 is changed (start with --enforce to act)",
  { credential: config.credential.kind },
);

let stopping = false;
const wake = new Set<() => void>();
function stop(signal: string): void {
  log("info", `${signal} received, finishing the current pass`);
  stopping = true;
  for (const w of [...wake]) w();
}
process.on("SIGTERM", () => stop("SIGTERM"));
process.on("SIGINT", () => stop("SIGINT"));

/** Waits, but returns at once when the process is asked to stop. */
function pause(ms: number): Promise<void> {
  return new Promise<void>((resolve) => {
    const done = () => {
      clearTimeout(timer);
      wake.delete(done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    wake.add(done);
  });
}

/** Runs step again and again until the process is asked to stop. */
async function loop(what: string, everyMs: number, step: () => Promise<unknown>): Promise<void> {
  while (!stopping) {
    try {
      await step();
    } catch {
      log("error", `${what} pass failed`);
    }
    if (once) return;
    await pause(everyMs);
  }
}

log("info", "connector started", { worker: store.workerId });
// Separate loops, so a long sync or a slow tenant's signals never delay a containment command.
await Promise.all([
  loop("command", commandIntervalMs, () => runCommands(deps)),
  loop("sync", Math.min(syncIntervalMs, 30_000), () => syncDue(deps, schedule)),
  loop("account signal", signalIntervalMs, () => pollAccounts(detect)),
]);
await pool.end();
log("info", "connector stopped");
