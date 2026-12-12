import type { Env, TokenSwapMode, WorkerConfig } from "./types";

const DEFAULT_ALLOWED_APP_RU = "ms-app://windows.immersivecontrolpanel";
const DEFAULT_PROXY_TOKEN_TTL_SECONDS = 120;

function normalizeBaseUrl(raw: string, name: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid URL for ${name}: ${raw}`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported protocol for ${name}: ${parsed.protocol}`);
  }
  return trimmed;
}

function parseCsv(raw?: string): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export function loadConfig(env: Env, requestUrl?: string): WorkerConfig {
  if (!env.FLEET_BASE_URL) {
    throw new Error("Missing required environment variable: FLEET_BASE_URL");
  }
  if (!env.ENTRA_TENANT_ID) {
    throw new Error("Missing required environment variable: ENTRA_TENANT_ID");
  }
  if (!env.ENTRA_CLIENT_ID) {
    throw new Error("Missing required environment variable: ENTRA_CLIENT_ID");
  }
  if (!env.PROXY_HMAC_SECRET || env.PROXY_HMAC_SECRET.length < 16) {
    throw new Error("Missing or too-short secret: PROXY_HMAC_SECRET (must be >= 16 characters)");
  }

  const rawProxyBase =
    env.PROXY_BASE_URL?.trim() || (requestUrl ? new URL(requestUrl).origin : "");
  if (!rawProxyBase) {
    throw new Error("Missing required environment variable: PROXY_BASE_URL");
  }

  const modeRaw = (env.TOKEN_SWAP_MODE || "orbit").trim().toLowerCase();
  if (modeRaw !== "orbit" && modeRaw !== "entra_jwt") {
    throw new Error(`Invalid TOKEN_SWAP_MODE "${env.TOKEN_SWAP_MODE}": expected "orbit" or "entra_jwt"`);
  }
  const tokenSwapMode: TokenSwapMode = modeRaw;

  if (tokenSwapMode === "orbit" && !env.FLEET_ENROLL_SECRET?.trim()) {
    throw new Error("Missing required secret FLEET_ENROLL_SECRET for TOKEN_SWAP_MODE=orbit");
  }

  const ttlParsed = env.PROXY_TOKEN_TTL_SECONDS
    ? Number.parseInt(env.PROXY_TOKEN_TTL_SECONDS, 10)
    : DEFAULT_PROXY_TOKEN_TTL_SECONDS;
  const proxyTokenTtlSeconds =
    Number.isFinite(ttlParsed) && ttlParsed >= 30 && ttlParsed <= 600
      ? ttlParsed
      : DEFAULT_PROXY_TOKEN_TTL_SECONDS;

  const allowedAppRu = parseCsv(env.ALLOWED_APP_RU || DEFAULT_ALLOWED_APP_RU);
  if (allowedAppRu.length === 0) {
    throw new Error("ALLOWED_APP_RU allowlist cannot be empty");
  }

  return {
    fleetBaseUrl: normalizeBaseUrl(env.FLEET_BASE_URL, "FLEET_BASE_URL"),
    proxyBaseUrl: normalizeBaseUrl(rawProxyBase, "PROXY_BASE_URL"),
    entraTenantId: env.ENTRA_TENANT_ID.trim(),
    entraClientId: env.ENTRA_CLIENT_ID.trim(),
    entraClientSecret: env.ENTRA_CLIENT_SECRET?.trim() || undefined,
    proxyHmacSecret: env.PROXY_HMAC_SECRET,
    fleetEnrollSecret: env.FLEET_ENROLL_SECRET?.trim() || undefined,
    allowedAppRu,
    allowedEmailDomains: parseCsv(env.ALLOWED_EMAIL_DOMAINS).map((d) => d.toLowerCase()),
    proxyTokenTtlSeconds,
    tokenSwapMode,
  };
}

/**
 * Validates `app_ru` / `appru` strictly against the allowlist to prevent open redirects
 * and proxy token leakage to untrusted destinations.
 */
export function isAllowedAppRu(candidate: string, allowlist: string[]): boolean {
  const trimmed = candidate.trim();
  if (!trimmed) return false;

  let candidateUrl: URL;
  try {
    candidateUrl = new URL(trimmed);
  } catch {
    return false;
  }

  const normalizedCandidate = `${candidateUrl.protocol.toLowerCase()}//${candidateUrl.host.toLowerCase()}${candidateUrl.pathname.replace(/\/+$/, "")}`;

  for (const entry of allowlist) {
    let allowedUrl: URL;
    try {
      allowedUrl = new URL(entry);
    } catch {
      continue;
    }
    const normalizedAllowed = `${allowedUrl.protocol.toLowerCase()}//${allowedUrl.host.toLowerCase()}${allowedUrl.pathname.replace(/\/+$/, "")}`;
    // Exact match on scheme + host + path, and reject unexpected query/hash unless explicitly configured
    if (
      normalizedCandidate === normalizedAllowed &&
      candidateUrl.search === allowedUrl.search &&
      candidateUrl.hash === allowedUrl.hash
    ) {
      return true;
    }
  }

  return false;
}

export function isAllowedEmailDomain(emailOrUpn: string, allowedDomains: string[]): boolean {
  if (allowedDomains.length === 0) return true;
  const atIdx = emailOrUpn.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === emailOrUpn.length - 1) return false;
  const domain = emailOrUpn.slice(atIdx + 1).trim().toLowerCase();
  return allowedDomains.includes(domain);
}
