import { AuthError } from "./errors";
import type { ProxyTokenPayload, VerifiedEntraClaims } from "./types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const GUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CLOCK_SKEW_SECONDS = 60;

export function bytesToBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, "");
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function toBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64url.length + 3) % 4);
  return base64ToBytes(padded);
}

export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

export function randomTokenString(byteLength = 24): string {
  return toBase64Url(randomBytes(byteLength));
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return toBase64Url(new Uint8Array(digest));
}

export async function sha256Base64(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return bytesToBase64(new Uint8Array(digest));
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.digest("SHA-256", encoder.encode(`proxy-hmac:${secret}`));
  return crypto.subtle.importKey(
    "raw",
    keyMaterial,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function importAesKey(secret: string): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.digest("SHA-256", encoder.encode(`entra-seal:${secret}`));
  return crypto.subtle.importKey("raw", keyMaterial, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function signToken<T extends object>(payload: T, secret: string): Promise<string> {
  const encodedPayload = toBase64Url(encoder.encode(JSON.stringify(payload)));
  const signingInput = `v1.${encodedPayload}`;
  const key = await importHmacKey(secret);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(signingInput));
  return `${signingInput}.${toBase64Url(new Uint8Array(signature))}`;
}

export async function verifyToken<T extends { exp: number; iat?: number }>(
  token: string,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<T> {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts[0] !== "v1") {
    throw new AuthError("Invalid signed token format", "Invalid authentication token");
  }
  const [, encodedPayload, encodedSig] = parts;
  const signingInput = `v1.${encodedPayload}`;
  const key = await importHmacKey(secret);

  let sigBytes: Uint8Array;
  try {
    sigBytes = fromBase64Url(encodedSig);
  } catch {
    throw new AuthError("Malformed token signature encoding", "Invalid authentication token");
  }

  const valid = await crypto.subtle.verify("HMAC", key, sigBytes, encoder.encode(signingInput));
  if (!valid) {
    throw new AuthError("Invalid token signature", "Invalid authentication token");
  }

  let parsed: T;
  try {
    parsed = JSON.parse(decoder.decode(fromBase64Url(encodedPayload))) as T;
  } catch {
    throw new AuthError("Malformed token payload", "Invalid authentication token");
  }

  if (!Number.isFinite(parsed.exp) || nowSec > parsed.exp) {
    throw new AuthError("Token has expired", "Authentication token has expired");
  }
  if (parsed.iat !== undefined && (!Number.isFinite(parsed.iat) || parsed.iat > nowSec + CLOCK_SKEW_SECONDS)) {
    throw new AuthError("Token issued-at timestamp is invalid", "Invalid authentication token");
  }
  return parsed;
}

/**
 * Encrypts and authenticates a token payload (AES-256-GCM + outer HMAC) so sensitive
 * fields like PKCE `code_verifier` are never exposed in URL query parameters.
 */
export async function sealAndSignToken<T extends { exp: number; iat?: number }>(
  payload: T,
  secret: string,
): Promise<string> {
  const sealed = await sealString(JSON.stringify(payload), secret);
  return signToken({ v: 1, iat: payload.iat, exp: payload.exp, d: sealed }, secret);
}

export async function verifyAndUnsealToken<T extends { exp: number; iat?: number }>(
  token: string,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<T> {
  const outer = await verifyToken<{ v: number; iat?: number; exp: number; d?: string }>(
    token,
    secret,
    nowSec,
  );
  if (outer.v !== 1 || typeof outer.d !== "string") {
    throw new AuthError("Invalid sealed token envelope", "Invalid authentication state");
  }
  let inner: T;
  try {
    inner = JSON.parse(await unsealString(outer.d, secret)) as T;
  } catch {
    throw new AuthError("Failed to decrypt sealed token payload", "Invalid authentication state");
  }
  if (!Number.isFinite(inner.exp) || nowSec > inner.exp) {
    throw new AuthError("Sealed token has expired", "Authentication state has expired");
  }
  if (inner.iat !== undefined && (!Number.isFinite(inner.iat) || inner.iat > nowSec + CLOCK_SKEW_SECONDS)) {
    throw new AuthError("Sealed token iat is invalid", "Invalid authentication state");
  }
  return inner;
}

/**
 * Verifies a proxy token extracted from `<wsse:BinarySecurityToken>`.
 * Windows WAB may pass the `wresult` value verbatim or base64-encode it when building
 * `<wsse:BinarySecurityToken EncodingType="...#base64binary">`, so both forms are accepted.
 */
export async function verifyProxyTokenFromSoap(
  rawTokenText: string,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<ProxyTokenPayload> {
  const trimmed = rawTokenText.trim();
  if (!trimmed) {
    throw new AuthError(
      "Empty BinarySecurityToken",
      "Missing BinarySecurityToken",
      "a:InvalidSecurity",
    );
  }

  let candidate = trimmed;
  if (!trimmed.startsWith("v1.")) {
    try {
      candidate = decoder.decode(base64ToBytes(trimmed)).trim();
    } catch {
      throw new AuthError(
        "Malformed BinarySecurityToken encoding",
        "Malformed BinarySecurityToken",
        "a:InvalidSecurity",
      );
    }
  }

  const payload = await verifyToken<ProxyTokenPayload>(candidate, secret, nowSec);
  if (payload.v !== 1 || !payload.upn || !payload.sub) {
    throw new AuthError("Invalid proxy token claims", "Invalid authentication token");
  }
  return payload;
}

export async function sealString(plaintext: string, secret: string): Promise<string> {
  const key = await importAesKey(secret);
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext),
  );
  return `${toBase64Url(iv)}.${toBase64Url(new Uint8Array(ciphertext))}`;
}

export async function unsealString(sealed: string, secret: string): Promise<string> {
  const parts = sealed.split(".");
  if (parts.length !== 2) {
    throw new Error("Invalid sealed payload format");
  }
  const iv = fromBase64Url(parts[0]);
  const ciphertext = fromBase64Url(parts[1]);
  const key = await importAesKey(secret);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return decoder.decode(plaintext);
}

interface JwkKey extends JsonWebKey {
  kid?: string;
  use?: string;
  alg?: string;
  kty: string;
}

interface JwksCacheEntry {
  keys: JwkKey[];
  expiresAt: number;
}

const jwksCache = new Map<string, JwksCacheEntry>();
const JWKS_CACHE_TTL_MS = 60 * 60 * 1000;

export function clearJwksCache(): void {
  jwksCache.clear();
}

async function fetchJwks(
  tenantId: string,
  fetcher: typeof fetch,
  forceRefresh = false,
): Promise<JwkKey[]> {
  const now = Date.now();
  const cached = jwksCache.get(tenantId);
  if (!forceRefresh && cached && cached.expiresAt > now) {
    return cached.keys;
  }

  const jwksUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/discovery/v2.0/keys`;
  const resp = await fetcher(jwksUrl, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(10000),
  });
  if (!resp.ok) {
    throw new Error(`Failed to fetch Entra JWKS: HTTP ${resp.status}`);
  }
  const body = (await resp.json()) as { keys?: JwkKey[] };
  if (!Array.isArray(body.keys)) {
    throw new Error("Invalid JWKS response from Entra ID");
  }

  jwksCache.set(tenantId, {
    keys: body.keys,
    expiresAt: now + JWKS_CACHE_TTL_MS,
  });
  return body.keys;
}

function getRsaHashForAlg(alg: string): "SHA-256" | "SHA-384" | "SHA-512" {
  switch (alg) {
    case "RS256":
      return "SHA-256";
    case "RS384":
      return "SHA-384";
    case "RS512":
      return "SHA-512";
    default:
      throw new AuthError(`Unsupported JWT signing algorithm: ${alg}`);
  }
}

export async function verifyEntraIdToken(
  idToken: string,
  opts: {
    tenantId: string;
    clientId: string;
    expectedNonce: string;
    allowGuestUsers?: boolean;
    fetcher?: typeof fetch;
    nowSec?: number;
  },
): Promise<VerifiedEntraClaims> {
  if (!GUID_REGEX.test(opts.tenantId)) {
    throw new Error("Configured ENTRA_TENANT_ID must be a valid tenant GUID");
  }

  const fetcher = opts.fetcher ?? fetch;
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);

  const parts = idToken.split(".");
  if (parts.length !== 3) {
    throw new AuthError("Invalid JWT format for id_token");
  }
  const [headerB64, payloadB64, sigB64] = parts;

  let header: {
    alg?: string;
    kid?: string;
    typ?: string;
  };
  try {
    header = JSON.parse(decoder.decode(fromBase64Url(headerB64))) as {
      alg?: string;
      kid?: string;
      typ?: string;
    };
  } catch {
    throw new AuthError("Malformed id_token header");
  }
  if (!header.alg || !header.kid) {
    throw new AuthError("id_token header missing alg or kid");
  }
  const hashAlg = getRsaHashForAlg(header.alg);

  const matchesJwk = (k: JwkKey): boolean =>
    k.kid === header.kid &&
    k.kty === "RSA" &&
    (!k.use || k.use === "sig") &&
    (!k.alg || k.alg === header.alg);

  let keys = await fetchJwks(opts.tenantId, fetcher, false);
  let matchingKey = keys.find(matchesJwk);
  if (!matchingKey) {
    keys = await fetchJwks(opts.tenantId, fetcher, true);
    matchingKey = keys.find(matchesJwk);
  }
  if (!matchingKey) {
    throw new AuthError(`No matching RSA signing key found in Entra JWKS for kid=${header.kid}`);
  }

  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    matchingKey,
    { name: "RSASSA-PKCS1-v1_5", hash: hashAlg },
    false,
    ["verify"],
  );

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    fromBase64Url(sigB64),
    encoder.encode(`${headerB64}.${payloadB64}`),
  );
  if (!valid) {
    throw new AuthError("Entra id_token signature verification failed");
  }

  let rawClaims: {
    sub?: string;
    upn?: string;
    preferred_username?: string;
    email?: string;
    unique_name?: string;
    acct?: number;
    tid?: string;
    oid?: string;
    nonce?: string;
    aud?: string | string[];
    iss?: string;
    exp?: number;
    nbf?: number;
    iat?: number;
  };
  try {
    rawClaims = JSON.parse(decoder.decode(fromBase64Url(payloadB64))) as typeof rawClaims;
  } catch {
    throw new AuthError("Malformed id_token payload");
  }

  if (!Number.isFinite(rawClaims.exp) || nowSec > rawClaims.exp! + CLOCK_SKEW_SECONDS) {
    throw new AuthError("Entra id_token is expired");
  }
  if (rawClaims.nbf !== undefined && (!Number.isFinite(rawClaims.nbf) || nowSec + CLOCK_SKEW_SECONDS < rawClaims.nbf)) {
    throw new AuthError("Entra id_token is not yet valid");
  }
  if (rawClaims.iat !== undefined && (!Number.isFinite(rawClaims.iat) || rawClaims.iat > nowSec + CLOCK_SKEW_SECONDS)) {
    throw new AuthError("Entra id_token iat is invalid");
  }

  const audiences = Array.isArray(rawClaims.aud)
    ? rawClaims.aud
    : typeof rawClaims.aud === "string"
      ? [rawClaims.aud]
      : [];
  if (!audiences.includes(opts.clientId)) {
    throw new AuthError("Entra id_token audience mismatch");
  }

  if (!rawClaims.nonce || rawClaims.nonce !== opts.expectedNonce) {
    throw new AuthError("Entra id_token nonce mismatch");
  }

  if (!rawClaims.tid || rawClaims.tid.toLowerCase() !== opts.tenantId.toLowerCase()) {
    throw new AuthError("Entra id_token tenant mismatch");
  }

  const expectedIss = `https://login.microsoftonline.com/${opts.tenantId.toLowerCase()}/v2.0`;
  if (!rawClaims.iss || rawClaims.iss.toLowerCase() !== expectedIss) {
    throw new AuthError(`Entra id_token issuer mismatch: got ${rawClaims.iss}`);
  }

  if (!rawClaims.sub) {
    throw new AuthError("Entra id_token missing sub claim");
  }

  if (!opts.allowGuestUsers) {
    if (rawClaims.acct === 1) {
      throw new AuthError("Entra guest accounts are not permitted", "Guest accounts are not permitted");
    }
    const guestCandidates = [rawClaims.upn, rawClaims.preferred_username, rawClaims.unique_name];
    if (guestCandidates.some((v) => typeof v === "string" && v.toLowerCase().includes("#ext#"))) {
      throw new AuthError("Entra guest (#EXT#) accounts are not permitted", "Guest accounts are not permitted");
    }
  }

  const upn =
    rawClaims.upn ||
    rawClaims.preferred_username ||
    rawClaims.email ||
    rawClaims.unique_name ||
    rawClaims.sub;

  return {
    sub: rawClaims.sub,
    upn,
    tid: rawClaims.tid,
    oid: rawClaims.oid,
    nonce: rawClaims.nonce,
    aud: rawClaims.aud!,
    iss: rawClaims.iss,
    exp: rawClaims.exp!,
    nbf: rawClaims.nbf,
  };
}

/**
 * Normalizes Windows HWDevID into a deterministic UUID string for Fleet's `hardware_uuid`.
 */
export async function deriveHardwareUuid(hwDevId: string): Promise<string> {
  const cleaned = hwDevId.trim().replace(/^\{|\}$/g, "");
  if (GUID_REGEX.test(cleaned)) {
    return cleaned.toLowerCase();
  }
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(`fleet-hwdevid:${cleaned}`)),
  );
  digest[6] = (digest[6] & 0x0f) | 0x40;
  digest[8] = (digest[8] & 0x3f) | 0x80;

  const hex = Array.from(digest.subarray(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}
