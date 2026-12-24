/**
 * Checking an OpenID Connect ID token from one Microsoft tenant: who signed
 * it, who it is for, and whether the person is a Global Administrator of
 * that tenant. Used once, when a clinic's link is verified.
 *
 * Endpoint and claim names are written from memory and must be checked
 * against Microsoft's documentation (see ADR 0007). Nothing here writes a
 * log, and an error never carries a token, a claim value or a response body.
 */
import { createHash, createPublicKey, createVerify, randomBytes, timingSafeEqual, type KeyObject } from "node:crypto";
import { isGuid } from "./credentials.ts";

export type SignInRefusal =
  | "token_exchange_failed"
  | "keys_unavailable"
  | "malformed_token"
  | "wrong_algorithm"
  | "unknown_key"
  | "bad_signature"
  | "wrong_issuer"
  | "wrong_audience"
  | "expired"
  | "wrong_nonce"
  | "wrong_tenant"
  | "not_global_administrator";

/** The sign-in did not prove a Global Administrator of the tenant. `reason` is safe to store and show. */
export class SignInError extends Error {
  readonly reason: SignInRefusal;

  constructor(reason: SignInRefusal) {
    super(`administrator sign-in not accepted: ${reason}`);
    this.name = "SignInError";
    this.reason = reason;
  }
}

/** A PKCE code verifier and its S256 challenge. */
export function newPkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

export interface IdTokenExpectation {
  tenantId: string;
  clientId: string;
  /** SHA-256 of the nonce that was put in the sign-in address. */
  nonceSha256: Buffer;
  /** The role the person must hold, as a role template ID. */
  requiredRole: string;
  nowMs: number;
}

const CLOCK_SKEW_S = 300;
const MIN_RSA_BITS = 2048;
const MAX_TOKEN_CHARS = 16 * 1024;

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function decodePart(part: string): Record<string, unknown> | undefined {
  if (!/^[A-Za-z0-9_-]+$/.test(part)) return undefined;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    return isObject(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

/** The RSA signing key with this ID from a JWKS document, or undefined. */
function signingKey(jwks: unknown, kid: string): KeyObject | undefined {
  if (!isObject(jwks) || !Array.isArray(jwks.keys)) return undefined;
  for (const k of jwks.keys) {
    if (!isObject(k) || k.kid !== kid || k.kty !== "RSA") continue;
    if (k.use !== undefined && k.use !== "sig") continue;
    if (typeof k.n !== "string" || typeof k.e !== "string") continue;
    try {
      // Only the public parts are passed on, whatever else the entry holds.
      const key = createPublicKey({ key: { kty: "RSA", n: k.n, e: k.e }, format: "jwk" });
      if ((key.asymmetricKeyDetails?.modulusLength ?? 0) < MIN_RSA_BITS) continue;
      return key;
    } catch {
      continue;
    }
  }
  return undefined;
}

/**
 * Validates an ID token against the tenant's published keys. Returns the
 * signed-in person's object ID (null if the token has none in GUID form), or
 * throws SignInError. The signature is checked before any claim is trusted.
 */
export function validateIdToken(idToken: unknown, jwks: unknown, expect: IdTokenExpectation): { objectId: string | null } {
  if (typeof idToken !== "string" || idToken.length > MAX_TOKEN_CHARS) throw new SignInError("malformed_token");
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new SignInError("malformed_token");
  const header = decodePart(parts[0]!);
  const claims = decodePart(parts[1]!);
  if (!header || !claims) throw new SignInError("malformed_token");

  // RS256 only: never "none", and never a symmetric algorithm keyed with a public key.
  if (header.alg !== "RS256") throw new SignInError("wrong_algorithm");
  if (typeof header.kid !== "string" || header.kid === "") throw new SignInError("unknown_key");
  const key = signingKey(jwks, header.kid);
  if (!key) throw new SignInError("unknown_key");
  let signed = false;
  try {
    signed =
      /^[A-Za-z0-9_-]+$/.test(parts[2]!) &&
      createVerify("RSA-SHA256").update(`${parts[0]}.${parts[1]}`).verify(key, parts[2]!, "base64url");
  } catch {
    signed = false;
  }
  if (!signed) throw new SignInError("bad_signature");

  const tenant = expect.tenantId.toLowerCase();
  if (claims.iss !== `https://login.microsoftonline.com/${tenant}/v2.0`) throw new SignInError("wrong_issuer");
  if (claims.aud !== expect.clientId) throw new SignInError("wrong_audience");
  const nowS = expect.nowMs / 1000;
  if (typeof claims.exp !== "number" || claims.exp <= nowS) throw new SignInError("expired");
  for (const notBefore of [claims.nbf, claims.iat]) {
    if (notBefore !== undefined && (typeof notBefore !== "number" || notBefore > nowS + CLOCK_SKEW_S)) {
      throw new SignInError("expired");
    }
  }
  if (typeof claims.nonce !== "string") throw new SignInError("wrong_nonce");
  const nonceHash = createHash("sha256").update(claims.nonce).digest();
  if (expect.nonceSha256.length !== nonceHash.length || !timingSafeEqual(nonceHash, expect.nonceSha256)) {
    throw new SignInError("wrong_nonce");
  }
  if (typeof claims.tid !== "string" || claims.tid.toLowerCase() !== tenant) throw new SignInError("wrong_tenant");
  const role = expect.requiredRole.toLowerCase();
  if (!Array.isArray(claims.wids) || !claims.wids.some((w) => typeof w === "string" && w.toLowerCase() === role)) {
    throw new SignInError("not_global_administrator");
  }
  return { objectId: isGuid(claims.oid) ? claims.oid.toLowerCase() : null };
}
