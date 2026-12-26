import { AuthError } from "./errors";
import type { ProxyTokenPayload, VerifiedEntraClaims } from "./types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const GUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CLOCK_SKEW_SECONDS = 60;

export const TOKEN_ENVELOPE_VERSION = "v2";
const HKDF_SALT_BYTES = 16;
const AES_IV_BYTES = 12;
const AES_GCM_MIN_CIPHERTEXT_BYTES = 16;

export const PURPOSE_OIDC_STATE = "oidc-state:v2";
export const PURPOSE_ENTRA_ID_TOKEN = "entra-id-token:v2";
export const PURPOSE_PROXY_TOKEN = "proxy-token:v2";

export type SecretInput = string | readonly string[];

function normalizeSecrets(input: SecretInput): string[] {
  const raw = typeof input === "string" ? [input] : input;
  const result: string[] = [];
  for (const secret of raw) {
    if (secret && !result.includes(secret)) {
      result.push(secret);
    }
  }
  if (result.length === 0) {
    throw new Error("At least one signing/encryption secret is required");
  }
  return result;
}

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

const BASE64URL_REGEX = /^[A-Za-z0-9\-_]*$/;

export function fromBase64Url(b64url: string): Uint8Array {
  if (!BASE64URL_REGEX.test(b64url)) {
    throw new Error("Invalid base64url characters");
  }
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

async function importHkdfMasterKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HKDF" },
    false,
    ["deriveKey"],
  );
}

async function deriveHmacKey(
  secret: string,
  salt: Uint8Array,
  info: string,
): Promise<CryptoKey> {
  const masterKey = await importHkdfMasterKey(secret);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: encoder.encode(info),
    },
    masterKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign", "verify"],
  );
}

async function deriveAesGcmKey(
  secret: string,
  salt: Uint8Array,
  info: string,
): Promise<CryptoKey> {
  const masterKey = await importHkdfMasterKey(secret);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: encoder.encode(info),
    },
    masterKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Signs a token using a per-token HKDF-SHA256 derived HMAC-SHA256 key.
 * Format: `v2.<salt>.<payload>.<signature>`
 * Both HKDF `info` and the signed input bind `purpose` for domain separation.
 */
export async function signToken<T extends object>(
  payload: T,
  secret: string,
  purpose = PURPOSE_PROXY_TOKEN,
): Promise<string> {
  const salt = randomBytes(HKDF_SALT_BYTES);
  const encodedSalt = toBase64Url(salt);
  const encodedPayload = toBase64Url(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${TOKEN_ENVELOPE_VERSION}.${purpose}.${encodedSalt}.${encodedPayload}`;
  const key = await deriveHmacKey(secret, salt, purpose);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(signingInput));
  return `${TOKEN_ENVELOPE_VERSION}.${encodedSalt}.${encodedPayload}.${toBase64Url(new Uint8Array(signature))}`;
}

/**
 * Verifies a `v2.<salt>.<payload>.<signature>` token against active (and optional previous) secrets.
 * Format/encoding errors fail immediately; only signature verification failures fall back to previous secrets.
 */
export async function verifyToken<T extends { exp: number; iat?: number }>(
  token: string,
  secrets: SecretInput,
  purpose = PURPOSE_PROXY_TOKEN,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<T> {
  const parts = token.trim().split(".");
  if (parts.length !== 4 || parts[0] !== TOKEN_ENVELOPE_VERSION) {
    throw new AuthError("Invalid signed token format", "Invalid authentication token");
  }
  const [, encodedSalt, encodedPayload, encodedSig] = parts;

  let salt: Uint8Array;
  let sigBytes: Uint8Array;
  try {
    salt = fromBase64Url(encodedSalt);
    sigBytes = fromBase64Url(encodedSig);
  } catch {
    throw new AuthError("Malformed token encoding", "Invalid authentication token");
  }
  if (salt.length !== HKDF_SALT_BYTES || sigBytes.length === 0) {
    throw new AuthError("Invalid token salt or signature length", "Invalid authentication token");
  }

  const signingInput = encoder.encode(
    `${TOKEN_ENVELOPE_VERSION}.${purpose}.${encodedSalt}.${encodedPayload}`,
  );
  const candidates = normalizeSecrets(secrets);
  let valid = false;
  for (const secret of candidates) {
    const key = await deriveHmacKey(secret, salt, purpose);
    if (await crypto.subtle.verify("HMAC", key, sigBytes, signingInput)) {
      valid = true;
      break;
    }
  }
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
 * Seals (encrypts + authenticates) a token payload with a single AES-256-GCM AEAD layer
 * using a per-token HKDF-SHA256 derived key and purpose-bound AAD.
 * Sensitive fields like PKCE `code_verifier` and timestamps are never exposed in plaintext.
 */
export async function sealToken<T extends { exp: number; iat?: number }>(
  payload: T,
  secret: string,
  purpose = PURPOSE_OIDC_STATE,
): Promise<string> {
  return sealString(JSON.stringify(payload), secret, purpose);
}

/**
 * Verifies and unseals a token payload against active (and optional previous) secrets.
 */
export async function unsealToken<T extends { exp: number; iat?: number }>(
  token: string,
  secrets: SecretInput,
  purpose = PURPOSE_OIDC_STATE,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<T> {
  let inner: T;
  try {
    inner = JSON.parse(await unsealString(token, secrets, purpose)) as T;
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
  secrets: SecretInput,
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
  if (!trimmed.startsWith(`${TOKEN_ENVELOPE_VERSION}.`)) {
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

  const payload = await verifyToken<ProxyTokenPayload>(
    candidate,
    secrets,
    PURPOSE_PROXY_TOKEN,
    nowSec,
  );
  if (payload.v !== 1 || !payload.upn || !payload.sub) {
    throw new AuthError("Invalid proxy token claims", "Invalid authentication token");
  }
  return payload;
}

/**
 * Encrypts and authenticates a string using AES-256-GCM with a per-message HKDF-SHA256 key.
 * Format: `v2.<salt>.<iv>.<ciphertext>`
 * Both HKDF `info` and AES-GCM `additionalData` bind `purpose` and envelope version.
 */
export async function sealString(
  plaintext: string,
  secret: string,
  purpose = PURPOSE_ENTRA_ID_TOKEN,
): Promise<string> {
  const salt = randomBytes(HKDF_SALT_BYTES);
  const iv = randomBytes(AES_IV_BYTES);
  const key = await deriveAesGcmKey(secret, salt, purpose);
  const additionalData = encoder.encode(`${TOKEN_ENVELOPE_VERSION}:${purpose}`);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData },
    key,
    encoder.encode(plaintext),
  );
  return `${TOKEN_ENVELOPE_VERSION}.${toBase64Url(salt)}.${toBase64Url(iv)}.${toBase64Url(new Uint8Array(ciphertext))}`;
}

/**
 * Decrypts and authenticates a `v2.<salt>.<iv>.<ciphertext>` string against active
 * (and optional previous) secrets.
 */
export async function unsealString(
  sealed: string,
  secrets: SecretInput,
  purpose = PURPOSE_ENTRA_ID_TOKEN,
): Promise<string> {
  const parts = sealed.trim().split(".");
  if (parts.length !== 4 || parts[0] !== TOKEN_ENVELOPE_VERSION) {
    throw new Error("Invalid sealed payload format");
  }
  const salt = fromBase64Url(parts[1]);
  const iv = fromBase64Url(parts[2]);
  const ciphertext = fromBase64Url(parts[3]);
  if (
    salt.length !== HKDF_SALT_BYTES ||
    iv.length !== AES_IV_BYTES ||
    ciphertext.length < AES_GCM_MIN_CIPHERTEXT_BYTES
  ) {
    throw new Error("Invalid sealed payload component lengths");
  }

  const additionalData = encoder.encode(`${TOKEN_ENVELOPE_VERSION}:${purpose}`);
  const candidates = normalizeSecrets(secrets);
  let lastError: unknown;
  for (const secret of candidates) {
    try {
      const key = await deriveAesGcmKey(secret, salt, purpose);
      const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData },
        key,
        ciphertext,
      );
      return decoder.decode(plaintext);
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError instanceof Error ? lastError : new Error("Failed to decrypt sealed payload");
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
const jwksLastForceRefresh = new Map<string, number>();
const JWKS_CACHE_TTL_MS = 60 * 60 * 1000;
const JWKS_REFRESH_COOLDOWN_MS = 60 * 1000;

export function clearJwksCache(): void {
  jwksCache.clear();
  jwksLastForceRefresh.clear();
}

const consumedJtis = new Map<string, number>();
const MAX_CONSUMED_JTIS = 10_000;

export function clearConsumedJtis(): void {
  consumedJtis.clear();
}

/**
 * Best-effort in-memory single-use JTI replay protection for the current Worker isolate.
 * Returns `true` if the JTI was unused and is now marked consumed, or `false` if already seen.
 * NOTE: Cloudflare Workers isolates are ephemeral and per-PoP; use a Durable Object for
 * strict global single-use guarantees across all edge locations.
 */
export function consumeJti(
  jti: string,
  expSec: number,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (consumedJtis.size > MAX_CONSUMED_JTIS || consumedJtis.size % 128 === 0) {
    for (const [k, exp] of consumedJtis) {
      if (exp < nowSec) consumedJtis.delete(k);
    }
  }
  const existing = consumedJtis.get(jti);
  if (existing !== undefined && existing >= nowSec) {
    return false;
  }
  if (consumedJtis.size >= MAX_CONSUMED_JTIS) {
    const oldestKey = consumedJtis.keys().next().value;
    if (oldestKey !== undefined) consumedJtis.delete(oldestKey);
  }
  consumedJtis.set(jti, expSec);
  return true;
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
  if (forceRefresh && cached) {
    const lastForced = jwksLastForceRefresh.get(tenantId) ?? 0;
    if (now - lastForced < JWKS_REFRESH_COOLDOWN_MS) {
      return cached.keys;
    }
    jwksLastForceRefresh.set(tenantId, now);
  }

  const jwksUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/discovery/v2.0/keys`;
  const resp = await fetcher(jwksUrl, {
    headers: { Accept: "application/json" },
    redirect: "manual",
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
    azp?: string;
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
  if ((audiences.length > 1 || rawClaims.azp !== undefined) && rawClaims.azp !== opts.clientId) {
    throw new AuthError("Entra id_token authorized party (azp) mismatch");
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
    const guestCandidates = [
      rawClaims.upn,
      rawClaims.preferred_username,
      rawClaims.email,
      rawClaims.unique_name,
    ];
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
