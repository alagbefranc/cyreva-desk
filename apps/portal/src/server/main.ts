/**
 * Entry point of the manager portal's server. See server.ts and ADR 0012.
 * It needs the client built first (`pnpm --filter @cyreva/portal build`).
 */
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { configFromEnv, PortalConfigError, type PortalConfig } from "./config.ts";
import { startPortal } from "./server.ts";

let config: PortalConfig;
try {
  config = configFromEnv(process.env);
} catch (err) {
  // The message names a variable and never holds a value.
  console.error(err instanceof PortalConfigError ? err.message : "the portal's configuration could not be read");
  process.exit(1);
}

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const write = (line: object) => process.stdout.write(`${JSON.stringify({ time: new Date().toISOString(), ...line })}\n`);

let portal: Awaited<ReturnType<typeof startPortal>>;
try {
  portal = await startPortal({
    ...config,
    publicDir: join(root, "public"),
    clientDir: join(root, "dist", "client"),
    log: (line) => write({ msg: "request", ...line }),
  });
} catch (err) {
  console.error(err instanceof Error ? err.message : "the portal could not start");
  process.exit(1);
}
write({ msg: "manager portal listening", origin: portal.origin, api: config.apiUrl });
write({
  msg:
    "DEVELOPMENT SIGN-IN: a manager pastes a long-lived API token. No second factor, no server-side sign-out. " +
    "Not for a pilot (docs/adr/0012-manager-portal.md).",
});

async function shutdown(signal: string): Promise<void> {
  write({ msg: `${signal} received, shutting down` });
  await portal.close();
  process.exit(0);
}
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
