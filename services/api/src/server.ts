import { ConfigError, GraphClient, hasM365Config, loadM365Config } from "@cyreva/m365";
import pg from "pg";
import { buildApp } from "./app.ts";
import { privilegedDbProblems } from "./dbrole.ts";
import { requestLogOptions } from "./logging.ts";
import type { M365Options } from "./m365.ts";
import { ProxyConfigError, trustProxyFromEnv, trustProxyWarning } from "./proxy.ts";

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
// Reserved for the kill switch. One clinic uses at most two of these at a
// time (see controlPool in app.ts), so two more are free for other clinics
// while one clinic is stuck. Two stuck clinics fill it, and a third clinic's
// kill switch then waits for a lock timeout (seconds, measured 2 to 4).
const controlPool = new pg.Pool({ ...poolOptions, max: 4 });
// The alert responder's own connections: one to read which clinics have an
// alert waiting and one for each of the four clinics it answers at a time.
// Apart from the handler pool, so a burst of requests cannot delay a response
// and a clinic whose response is stuck takes no handler connection.
const responderPool = new pg.Pool({ ...poolOptions, max: 5 });
const pools = [pool, authPool, controlPool, responderPool];

/**
 * The Microsoft 365 connection is optional. With no M365_ variable set the
 * routes answer 503; a partial or wrong configuration stops the server.
 *   M365_CLIENT_ID, and a certificate or secret (see @cyreva/m365)
 *   M365_REDIRECT_URI   this API's public callback address, HTTPS
 * Both steps of connecting (admin consent, then an administrator's sign-in)
 * come back to that one address. The sign-in starts on this API's own page
 * next to it (.../microsoft365/sign-in), which sets a cookie: the API has to
 * be reached by browsers under the host of M365_REDIRECT_URI.
 */
// One request to Microsoft from a route handler, retries included.
const M365_CALL_BUDGET_MS = 20_000;
function m365FromEnv(): M365Options | undefined {
  if (!hasM365Config(process.env)) return undefined;
  try {
    const config = loadM365Config(process.env);
    const redirectUri = process.env.M365_REDIRECT_URI ?? "";
    let parsed: URL | undefined;
    try {
      parsed = new URL(redirectUri);
    } catch {
      parsed = undefined;
    }
    const local = parsed?.protocol === "http:" && ["127.0.0.1", "localhost"].includes(parsed.hostname);
    if (
      !parsed ||
      (parsed.protocol !== "https:" && !local) ||
      parsed.pathname !== "/v1/integrations/microsoft365/callback" ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      throw new ConfigError(
        "M365_REDIRECT_URI must be this API's HTTPS address followed by /v1/integrations/microsoft365/callback",
      );
    }
    const graph = new GraphClient({ clientId: config.clientId, credential: config.credential });
    return {
      clientId: config.clientId,
      redirectUri,
      verifyTenant: (tenantId) => graph.getOrganization(tenantId, { deadline: Date.now() + M365_CALL_BUDGET_MS }),
      verifySignIn: (tenantId, proof) =>
        graph.verifyAdministratorSignIn(tenantId, { ...proof, redirectUri }, { deadline: Date.now() + M365_CALL_BUDGET_MS }),
    };
  } catch (err) {
    // ConfigError messages name variables and never contain their values.
    console.error(err instanceof ConfigError ? err.message : "the Microsoft 365 configuration could not be read");
    process.exit(1);
  }
}
const m365 = m365FromEnv();

// TRUST_PROXY says which reverse proxies may name the client's address (see proxy.ts).
let trustProxy: ReturnType<typeof trustProxyFromEnv>;
try {
  trustProxy = trustProxyFromEnv(process.env);
} catch (err) {
  console.error(err instanceof ProxyConfigError ? err.message : "TRUST_PROXY could not be read");
  process.exit(1);
}

// buildApp attaches 'error' listeners to the pools and to every client, so a
// connection dropped by Postgres, idle or mid-request, does not kill the process.
const app = buildApp(pool, {
  authPool,
  controlPool,
  // No query string and no header is ever logged: the Microsoft 365 routes carry a sign-in code, a
  // state or a start token in the query, and a browser-binding cookie.
  logger: requestLogOptions,
  ...(m365 ? { m365 } : {}),
  ...(trustProxy !== undefined ? { trustProxy } : {}),
  responder: { pool: responderPool, maxClinics: 4 },
});

const proxyWarning = trustProxyWarning(m365?.redirectUri, trustProxy);
if (proxyWarning) app.log.warn(proxyWarning);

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

// Answers alerts by the fixed rule, about once a second (alerts.ts). Every
// API process runs one; an alert is still answered once (see createAlertResponder).
// ALERT_RESPONDER=off leaves it to the other processes.
if (process.env.ALERT_RESPONDER === "off") {
  app.log.warn("ALERT_RESPONDER=off: this process does not answer alerts");
} else {
  app.alertResponder.start();
}
