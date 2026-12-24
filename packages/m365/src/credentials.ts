/**
 * The app registration's credential. Read at run time from the environment
 * or from a file the environment names; never stored in the database and
 * never written to a log. Error messages name variables, not values.
 */
import { X509Certificate, createHash, createPrivateKey, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";

export interface SecretCredential {
  readonly kind: "secret";
  readonly secret: string;
}

export interface CertificateCredential {
  readonly kind: "certificate";
  readonly privateKey: KeyObject;
  /** base64url SHA-256 of the DER certificate: the JWT header "x5t#S256". */
  readonly x5tS256: string;
  /** base64url SHA-1 of the DER certificate: the older JWT header "x5t". */
  readonly x5t: string;
}

export type Credential = SecretCredential | CertificateCredential;

export interface M365Config {
  readonly clientId: string;
  readonly credential: Credential;
}

export class ConfigError extends Error {}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isGuid(value: unknown): value is string {
  return typeof value === "string" && GUID.test(value);
}

/** Hides the sensitive field from JSON.stringify, console.log and object spread. */
function sealed<T extends object>(visible: object, hidden: object): T {
  const out = { ...visible, toJSON: () => ({ ...visible, redacted: true }) };
  for (const [key, value] of Object.entries(hidden)) {
    Object.defineProperty(out, key, { value, enumerable: false, writable: false });
  }
  Object.defineProperty(out, "toJSON", { enumerable: false });
  return Object.freeze(out) as unknown as T;
}

export function secretCredential(secret: string): SecretCredential {
  if (secret.length === 0) throw new ConfigError("the client secret is empty");
  return sealed<SecretCredential>({ kind: "secret" }, { secret });
}

/** Takes the certificate and its private key as PEM text. The key must be RSA and match. */
export function certificateCredential(certificatePem: string, privateKeyPem: string): CertificateCredential {
  let cert: X509Certificate;
  let privateKey: KeyObject;
  try {
    cert = new X509Certificate(certificatePem);
  } catch {
    throw new ConfigError("the client certificate is not a valid PEM certificate");
  }
  try {
    privateKey = createPrivateKey(privateKeyPem);
  } catch {
    throw new ConfigError("the client certificate key is not a valid PEM private key");
  }
  if (privateKey.asymmetricKeyType !== "rsa") {
    throw new ConfigError("the client certificate key must be an RSA key");
  }
  if (!cert.checkPrivateKey(privateKey)) {
    throw new ConfigError("the client certificate key does not match the certificate");
  }
  const digest = (alg: string) => createHash(alg).update(cert.raw).digest("base64url");
  return sealed<CertificateCredential>(
    { kind: "certificate", x5tS256: digest("sha256"), x5t: digest("sha1") },
    { privateKey },
  );
}

type Env = Record<string, string | undefined>;

/** The value of NAME, or the contents of the file NAME_FILE points at. */
function envOrFile(env: Env, name: string): string | undefined {
  const direct = env[name];
  const file = env[`${name}_FILE`];
  if (direct && file) throw new ConfigError(`set ${name} or ${name}_FILE, not both`);
  if (direct) return direct;
  if (!file) return undefined;
  try {
    return readFileSync(file, "utf8").trim();
  } catch {
    throw new ConfigError(`${name}_FILE could not be read`);
  }
}

/** True when any Microsoft 365 setting is present, so a half-set configuration is an error, not "off". */
export function hasM365Config(env: Env): boolean {
  return Object.keys(env).some((k) => k.startsWith("M365_") && env[k]);
}

/**
 * Reads the app registration from the environment:
 *   M365_CLIENT_ID                       application (client) ID
 *   M365_CLIENT_CERTIFICATE[_FILE]       certificate, PEM  } preferred
 *   M365_CLIENT_CERTIFICATE_KEY[_FILE]   its private key   }
 *   M365_CLIENT_SECRET[_FILE]            or a client secret
 */
export function loadM365Config(env: Env): M365Config {
  const clientId = env.M365_CLIENT_ID;
  if (!isGuid(clientId)) throw new ConfigError("M365_CLIENT_ID must be the application ID (a GUID)");
  const secret = envOrFile(env, "M365_CLIENT_SECRET");
  const cert = envOrFile(env, "M365_CLIENT_CERTIFICATE");
  const key = envOrFile(env, "M365_CLIENT_CERTIFICATE_KEY");
  if (secret && (cert || key)) {
    throw new ConfigError("set a client certificate or a client secret, not both");
  }
  if (cert || key) {
    if (!cert || !key) {
      throw new ConfigError("M365_CLIENT_CERTIFICATE and M365_CLIENT_CERTIFICATE_KEY must be set together");
    }
    return { clientId: clientId.toLowerCase(), credential: certificateCredential(cert, key) };
  }
  if (!secret) {
    throw new ConfigError("no credential: set M365_CLIENT_CERTIFICATE and M365_CLIENT_CERTIFICATE_KEY, or M365_CLIENT_SECRET");
  }
  return { clientId: clientId.toLowerCase(), credential: secretCredential(secret) };
}
