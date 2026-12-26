export type TokenSwapMode = "orbit" | "entra_jwt";

export interface Env {
  FLEET_BASE_URL: string;
  PROXY_BASE_URL: string;
  ENTRA_TENANT_ID: string;
  ENTRA_CLIENT_ID: string;
  ENTRA_CLIENT_SECRET?: string;
  PROXY_HMAC_SECRET: string;
  PROXY_HMAC_SECRET_PREVIOUS?: string;
  FLEET_ENROLL_SECRET?: string;
  ALLOWED_APP_RU?: string;
  ALLOWED_EMAIL_DOMAINS?: string;
  ALLOW_GUEST_USERS?: string;
  PROXY_TOKEN_TTL_SECONDS?: string;
  TOKEN_SWAP_MODE?: string;
  DEVICE_MAPPING_WEBHOOK_URL?: string;
  DEVICE_MAPPING_WEBHOOK_SECRET?: string;
  DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_ID?: string;
  DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_SECRET?: string;
  DEVICE_MAPPING_WEBHOOK_BEARER_TOKEN?: string;
  CUSTOM_MDM_DISPLAY_NAME?: string;
}

export interface WorkerConfig {
  fleetBaseUrl: string;
  proxyBaseUrl: string;
  entraTenantId: string;
  entraClientId: string;
  entraClientSecret?: string;
  proxyHmacSecret: string;
  proxyHmacSecretPrevious?: string;
  fleetEnrollSecret?: string;
  allowedAppRu: string[];
  allowedEmailDomains: string[];
  allowGuestUsers: boolean;
  proxyTokenTtlSeconds: number;
  tokenSwapMode: TokenSwapMode;
  deviceMappingWebhookUrl?: string;
  deviceMappingWebhookSecret?: string;
  deviceMappingWebhookCfAccessClientId?: string;
  deviceMappingWebhookCfAccessClientSecret?: string;
  deviceMappingWebhookBearerToken?: string;
  customMdmDisplayName?: string;
}

export interface OidcStatePayload {
  v: 1;
  app_ru: string;
  login_hint?: string;
  nonce: string;
  code_verifier: string;
  csrf_hash: string;
  iat: number;
  exp: number;
}

export interface ProxyTokenPayload {
  v: 1;
  sub: string;
  upn: string;
  tid: string;
  oid?: string;
  iat: number;
  exp: number;
  jti: string;
  /** AES-GCM sealed Entra ID token when TOKEN_SWAP_MODE is "entra_jwt". */
  enc_id_token?: string;
}

export interface VerifiedEntraClaims {
  sub: string;
  upn: string;
  tid: string;
  oid?: string;
  nonce?: string;
  aud: string | string[];
  iss: string;
  exp: number;
  nbf?: number;
}

export interface DiscoveryRequestData {
  messageId: string;
  emailAddress: string;
  requestVersion: string;
  authPolicies: string[];
}

export interface HeaderBinarySecurityTokenData {
  content: string;
  valueType: string;
  encodingType: string;
}

export interface EnrollmentRequestData {
  messageId: string;
  headerToken: HeaderBinarySecurityTokenData | null;
  contextItems: Record<string, string>;
}
