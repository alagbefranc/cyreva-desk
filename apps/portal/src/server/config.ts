/**
 * The portal server's settings, read from the environment once at start.
 *
 *   PORTAL_PORT     default 8081
 *   HOST            default 127.0.0.1
 *   PORTAL_API_URL  default http://127.0.0.1:8080; https, or http on loopback only
 *   PORTAL_ORIGIN   default http://127.0.0.1:<port>; https, or http on loopback only
 *
 * None of these is a secret, and the server holds none.
 */
export class PortalConfigError extends Error {}

export interface PortalConfig {
  host: string;
  port: number;
  /** The one upstream: the Cyreva API's origin, no path. */
  apiUrl: string;
  /** The origin browsers reach this server under. Absent: http://127.0.0.1:<the port it listens on>. */
  origin?: string;
}

const LOOPBACK = /^(localhost|127(\.\d{1,3}){3}|\[::1\])$/;

/** An http(s) origin with nothing after it; plain http only on a loopback address. */
export function checkedOrigin(name: string, value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new PortalConfigError(`${name} is not an address`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new PortalConfigError(`${name} must be http or https`);
  if (url.protocol === "http:" && !LOOPBACK.test(url.hostname)) {
    throw new PortalConfigError(`${name} must be https, or http on a loopback address (127.0.0.1, localhost)`);
  }
  if (url.username !== "" || url.password !== "") throw new PortalConfigError(`${name} must not hold a user name or a password`);
  if (url.pathname !== "/" || url.search !== "" || url.hash !== "") {
    throw new PortalConfigError(`${name} must be an origin only: no path, query or fragment`);
  }
  return url.origin;
}

export function configFromEnv(env: Record<string, string | undefined>): PortalConfig {
  const portText = env.PORTAL_PORT ?? "8081";
  if (!/^[0-9]{1,5}$/.test(portText) || Number(portText) > 65535) throw new PortalConfigError("PORTAL_PORT must be a port number");
  const config: PortalConfig = {
    host: env.HOST ?? "127.0.0.1",
    port: Number(portText),
    apiUrl: checkedOrigin("PORTAL_API_URL", env.PORTAL_API_URL ?? "http://127.0.0.1:8080"),
  };
  if (env.PORTAL_ORIGIN !== undefined && env.PORTAL_ORIGIN !== "") config.origin = checkedOrigin("PORTAL_ORIGIN", env.PORTAL_ORIGIN);
  return config;
}
