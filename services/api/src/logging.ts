/**
 * What the API's request log may hold.
 *
 * A URL's query string is never logged. The Microsoft 365 callback receives
 * a sign-in's authorization code and the state in its query string, before
 * either has been used, and no other route's query is worth the risk. The
 * Authorization header is redacted as before.
 */
interface LoggedRequest {
  method?: string;
  url?: string;
  host?: string;
  hostname?: string;
  ip?: string;
  socket?: { remotePort?: number };
}

/** The path of a request target, without its query string or fragment. */
export function pathOnly(url: string | undefined): string | undefined {
  if (url === undefined) return undefined;
  const cut = url.search(/[?#]/);
  return cut === -1 ? url : url.slice(0, cut);
}

export const requestLogOptions = {
  redact: ["req.headers.authorization"],
  serializers: {
    req(request: LoggedRequest) {
      return {
        method: request.method,
        url: pathOnly(request.url),
        host: request.host ?? request.hostname,
        remoteAddress: request.ip,
        remotePort: request.socket?.remotePort,
      };
    },
  },
};
