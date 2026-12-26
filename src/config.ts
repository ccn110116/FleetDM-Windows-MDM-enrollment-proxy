import type { Env, TokenSwapMode, WorkerConfig } from "./types";

const DEFAULT_ALLOWED_APP_RU = "ms-app://windows.immersivecontrolpanel";
const DEFAULT_PROXY_TOKEN_TTL_SECONDS = 120;
const GUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function normalizeBaseUrl(raw: string, name: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid URL for ${name}`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`${name} must use https://`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error(`Credentials are not allowed in ${name}`);
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new Error(`Query strings and fragments are not allowed in ${name}`);
  }
  return trimmed;
}

function normalizeHttpsUrl(raw: string, name: string): string {
  const trimmed = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid URL for ${name}`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`${name} must use https://`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error(`Credentials are not allowed in ${name}`);
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new Error(`Query strings and fragments are not allowed in ${name}`);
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

export function loadConfig(env: Env): WorkerConfig {
  if (!env.FLEET_BASE_URL?.trim()) {
    throw new Error("Missing required environment variable: FLEET_BASE_URL");
  }
  if (!env.PROXY_BASE_URL?.trim()) {
    throw new Error("Missing required environment variable: PROXY_BASE_URL");
  }
  if (!env.ENTRA_TENANT_ID?.trim()) {
    throw new Error("Missing required environment variable: ENTRA_TENANT_ID");
  }
  const entraTenantId = env.ENTRA_TENANT_ID.trim();
  if (!GUID_REGEX.test(entraTenantId)) {
    throw new Error("ENTRA_TENANT_ID must be a valid tenant GUID");
  }

  if (!env.ENTRA_CLIENT_ID?.trim()) {
    throw new Error("Missing required environment variable: ENTRA_CLIENT_ID");
  }
  const entraClientId = env.ENTRA_CLIENT_ID.trim();
  if (!GUID_REGEX.test(entraClientId)) {
    throw new Error("ENTRA_CLIENT_ID must be a valid client GUID");
  }
  if (!env.PROXY_HMAC_SECRET || env.PROXY_HMAC_SECRET.trim().length < 32) {
    throw new Error("Missing or too-short secret: PROXY_HMAC_SECRET (must be >= 32 characters)");
  }
  const proxyHmacSecretPrevious = env.PROXY_HMAC_SECRET_PREVIOUS?.trim()
    ? env.PROXY_HMAC_SECRET_PREVIOUS
    : undefined;
  if (proxyHmacSecretPrevious !== undefined && proxyHmacSecretPrevious.trim().length < 32) {
    throw new Error("Too-short secret: PROXY_HMAC_SECRET_PREVIOUS (must be >= 32 characters)");
  }

  const modeRaw = (env.TOKEN_SWAP_MODE || "orbit").trim().toLowerCase();
  if (modeRaw !== "orbit" && modeRaw !== "entra_jwt") {
    throw new Error(`Invalid TOKEN_SWAP_MODE: expected "orbit" or "entra_jwt"`);
  }
  const tokenSwapMode: TokenSwapMode = modeRaw;

  if (tokenSwapMode === "orbit" && !env.FLEET_ENROLL_SECRET?.trim()) {
    throw new Error("Missing required secret FLEET_ENROLL_SECRET for TOKEN_SWAP_MODE=orbit");
  }

  let proxyTokenTtlSeconds = DEFAULT_PROXY_TOKEN_TTL_SECONDS;
  if (env.PROXY_TOKEN_TTL_SECONDS !== undefined && env.PROXY_TOKEN_TTL_SECONDS.trim() !== "") {
    const rawTtl = env.PROXY_TOKEN_TTL_SECONDS.trim();
    if (!/^\d+$/.test(rawTtl)) {
      throw new Error("PROXY_TOKEN_TTL_SECONDS must be an integer between 30 and 600");
    }
    const parsedTtl = Number.parseInt(rawTtl, 10);
    if (!Number.isFinite(parsedTtl) || parsedTtl < 30 || parsedTtl > 600) {
      throw new Error("PROXY_TOKEN_TTL_SECONDS must be between 30 and 600 seconds");
    }
    proxyTokenTtlSeconds = parsedTtl;
  }

  const allowedAppRu = parseCsv(env.ALLOWED_APP_RU ?? DEFAULT_ALLOWED_APP_RU);
  if (allowedAppRu.length === 0) {
    throw new Error("ALLOWED_APP_RU allowlist cannot be empty");
  }
  for (const entry of allowedAppRu) {
    let parsedEntry: URL;
    try {
      parsedEntry = new URL(entry);
    } catch {
      throw new Error(`Invalid URL in ALLOWED_APP_RU: ${entry}`);
    }
    if (parsedEntry.username !== "" || parsedEntry.password !== "") {
      throw new Error(`Credentials are not allowed in ALLOWED_APP_RU entry: ${entry}`);
    }
    if (parsedEntry.protocol !== "ms-app:" && parsedEntry.protocol !== "https:") {
      throw new Error(`Unsupported scheme in ALLOWED_APP_RU entry: ${entry}`);
    }
  }

  const allowGuestRaw = (env.ALLOW_GUEST_USERS || "false").trim().toLowerCase();
  const allowGuestUsers = allowGuestRaw === "true" || allowGuestRaw === "1";

  const deviceMappingWebhookUrl = env.DEVICE_MAPPING_WEBHOOK_URL?.trim()
    ? normalizeHttpsUrl(env.DEVICE_MAPPING_WEBHOOK_URL, "DEVICE_MAPPING_WEBHOOK_URL")
    : undefined;

  const deviceMappingWebhookCfAccessClientId =
    env.DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_ID?.trim() || undefined;
  const deviceMappingWebhookCfAccessClientSecret =
    env.DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_SECRET?.trim() || undefined;
  if (
    Boolean(deviceMappingWebhookCfAccessClientId) !==
    Boolean(deviceMappingWebhookCfAccessClientSecret)
  ) {
    throw new Error(
      "DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_ID and DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_SECRET must both be set when using Cloudflare Access service token auth",
    );
  }

  const deviceMappingWebhookSecret = env.DEVICE_MAPPING_WEBHOOK_SECRET?.trim() || undefined;
  if (deviceMappingWebhookSecret !== undefined && deviceMappingWebhookSecret.length < 32) {
    throw new Error("Too-short secret: DEVICE_MAPPING_WEBHOOK_SECRET (must be >= 32 characters)");
  }

  return {
    fleetBaseUrl: normalizeBaseUrl(env.FLEET_BASE_URL, "FLEET_BASE_URL"),
    proxyBaseUrl: normalizeBaseUrl(env.PROXY_BASE_URL, "PROXY_BASE_URL"),
    entraTenantId,
    entraClientId,
    entraClientSecret: env.ENTRA_CLIENT_SECRET?.trim() || undefined,
    proxyHmacSecret: env.PROXY_HMAC_SECRET,
    proxyHmacSecretPrevious,
    fleetEnrollSecret: env.FLEET_ENROLL_SECRET?.trim() || undefined,
    allowedAppRu,
    allowedEmailDomains: parseCsv(env.ALLOWED_EMAIL_DOMAINS).map((d) => d.toLowerCase()),
    allowGuestUsers,
    proxyTokenTtlSeconds,
    tokenSwapMode,
    deviceMappingWebhookUrl,
    deviceMappingWebhookSecret,
    deviceMappingWebhookCfAccessClientId,
    deviceMappingWebhookCfAccessClientSecret,
    deviceMappingWebhookBearerToken: env.DEVICE_MAPPING_WEBHOOK_BEARER_TOKEN?.trim() || undefined,
    customMdmDisplayName: env.CUSTOM_MDM_DISPLAY_NAME?.trim() || undefined,
  };
}

/**
 * Validates `app_ru` / `appru` strictly against the allowlist to prevent open redirects,
 * credentialed URLs, and proxy token leakage to untrusted destinations.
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

  if (candidateUrl.username !== "" || candidateUrl.password !== "") {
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
    if (allowedUrl.username !== "" || allowedUrl.password !== "") {
      continue;
    }
    const normalizedAllowed = `${allowedUrl.protocol.toLowerCase()}//${allowedUrl.host.toLowerCase()}${allowedUrl.pathname.replace(/\/+$/, "")}`;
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

export function getProxySecrets(config: Pick<WorkerConfig, "proxyHmacSecret" | "proxyHmacSecretPrevious">): string[] {
  if (
    config.proxyHmacSecretPrevious &&
    config.proxyHmacSecretPrevious !== config.proxyHmacSecret
  ) {
    return [config.proxyHmacSecret, config.proxyHmacSecretPrevious];
  }
  return [config.proxyHmacSecret];
}

export function isAllowedEmailDomain(emailOrUpn: string, allowedDomains: string[]): boolean {
  if (allowedDomains.length === 0) return true;
  const atIdx = emailOrUpn.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === emailOrUpn.length - 1) return false;
  const domain = emailOrUpn.slice(atIdx + 1).trim().toLowerCase();
  return allowedDomains.includes(domain);
}
