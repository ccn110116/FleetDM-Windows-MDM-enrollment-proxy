import { getProxySecrets, isAllowedAppRu, isAllowedEmailDomain } from "../config";
import {
  PURPOSE_ENTRA_ID_TOKEN,
  PURPOSE_OIDC_STATE,
  PURPOSE_PROXY_TOKEN,
  randomTokenString,
  sealString,
  sealToken,
  sha256Base64,
  sha256Base64Url,
  signToken,
  unsealToken,
  verifyEntraIdToken,
} from "../crypto";
import type { OidcStatePayload, ProxyTokenPayload, WorkerConfig } from "../types";

const STATE_TTL_SECONDS = 300;
const AUTO_SUBMIT_SCRIPT = "document.forms[0].submit();";
const OIDC_CSRF_COOKIE_NAME = "__Host-oidc_bind";

function parseCookieValue(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key === name) {
      return part.slice(eqIdx + 1).trim();
    }
  }
  return null;
}

function clearCsrfCookieHeader(): string {
  return `${OIDC_CSRF_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function htmlErrorResponse(status: number, title: string, detail: string): Response {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${escapeHtml(title)}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #111827; }
    .box { max-width: 520px; padding: 1.25rem; border: 1px solid #fecaca; background: #fef2f2; border-radius: 8px; }
    h1 { font-size: 1.1rem; margin: 0 0 0.5rem; color: #991b1b; }
    p { margin: 0; font-size: 0.95rem; line-height: 1.4; }
  </style>
</head>
<body>
  <div class="box">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(detail)}</p>
  </div>
</body>
</html>`;
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    },
  });
}

export async function handleAuthStart(
  request: Request,
  config: WorkerConfig,
): Promise<Response> {
  if (request.method !== "GET") {
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET" } });
  }

  const url = new URL(request.url);
  // Windows Settings WAB typically sends `appru`, while docs sometimes refer to `app_ru`.
  const appRu = (url.searchParams.get("appru") ?? url.searchParams.get("app_ru") ?? "").trim();
  if (!isAllowedAppRu(appRu, config.allowedAppRu)) {
    return htmlErrorResponse(
      400,
      "Invalid redirect target",
      "The requested callback URI is missing or not permitted.",
    );
  }

  const loginHint = url.searchParams.get("login_hint")?.trim() || undefined;
  if (
    loginHint &&
    config.allowedEmailDomains.length > 0 &&
    !isAllowedEmailDomain(loginHint, config.allowedEmailDomains)
  ) {
    return htmlErrorResponse(
      403,
      "Unauthorized domain",
      "The provided account domain is not permitted for enrollment.",
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const nonce = randomTokenString(24);
  const codeVerifier = randomTokenString(32);
  const codeChallenge = await sha256Base64Url(codeVerifier);
  const csrfToken = randomTokenString(24);
  const csrfHash = await sha256Base64Url(csrfToken);

  const statePayload: OidcStatePayload = {
    v: 1,
    app_ru: appRu,
    login_hint: loginHint,
    nonce,
    code_verifier: codeVerifier,
    csrf_hash: csrfHash,
    iat: nowSec,
    exp: nowSec + STATE_TTL_SECONDS,
  };
  const encryptedState = await sealToken(statePayload, config.proxyHmacSecret, PURPOSE_OIDC_STATE);

  const authorizeUrl = new URL(
    `https://login.microsoftonline.com/${encodeURIComponent(config.entraTenantId)}/oauth2/v2.0/authorize`,
  );
  authorizeUrl.searchParams.set("client_id", config.entraClientId);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("redirect_uri", `${config.proxyBaseUrl}/auth/callback`);
  authorizeUrl.searchParams.set("response_mode", "query");
  authorizeUrl.searchParams.set("scope", "openid profile email");
  authorizeUrl.searchParams.set("state", encryptedState);
  authorizeUrl.searchParams.set("nonce", nonce);
  authorizeUrl.searchParams.set("code_challenge", codeChallenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");
  if (loginHint) {
    authorizeUrl.searchParams.set("login_hint", loginHint);
  }

  return new Response(null, {
    status: 302,
    headers: {
      Location: authorizeUrl.toString(),
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Set-Cookie": `${OIDC_CSRF_COOKIE_NAME}=${csrfToken}; Path=/; Max-Age=${STATE_TTL_SECONDS}; HttpOnly; Secure; SameSite=Lax`,
    },
  });
}

export async function handleAuthCallback(
  request: Request,
  config: WorkerConfig,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method !== "GET") {
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET" } });
  }

  const url = new URL(request.url);
  const oauthError = url.searchParams.get("error");
  if (oauthError) {
    console.error("Entra OIDC error callback", {
      error: oauthError.slice(0, 100),
      description: url.searchParams.get("error_description")?.slice(0, 200),
    });
    return htmlErrorResponse(
      401,
      "Sign-in failed",
      "Authentication was cancelled or denied by the identity provider.",
    );
  }

  const code = url.searchParams.get("code")?.trim();
  const stateParam = url.searchParams.get("state")?.trim();
  if (!code || !stateParam) {
    return htmlErrorResponse(400, "Invalid callback", "Missing OIDC code or state parameter.");
  }

  let statePayload: OidcStatePayload;
  try {
    statePayload = await unsealToken<OidcStatePayload>(
      stateParam,
      getProxySecrets(config),
      PURPOSE_OIDC_STATE,
    );
  } catch (err) {
    console.error("Invalid OIDC state in callback", err);
    return htmlErrorResponse(
      400,
      "Invalid or expired login state",
      "Please restart device enrollment from Windows Settings.",
    );
  }

  if (!isAllowedAppRu(statePayload.app_ru, config.allowedAppRu)) {
    return htmlErrorResponse(400, "Invalid redirect target", "Disallowed callback target.");
  }

  const csrfCookie = parseCookieValue(request.headers.get("Cookie"), OIDC_CSRF_COOKIE_NAME);
  if (!csrfCookie || (await sha256Base64Url(csrfCookie)) !== statePayload.csrf_hash) {
    const resp = htmlErrorResponse(
      400,
      "Invalid login session",
      "Your sign-in session could not be verified. Please restart enrollment from Windows Settings.",
    );
    resp.headers.set("Set-Cookie", clearCsrfCookieHeader());
    return resp;
  }

  const tokenEndpoint = `https://login.microsoftonline.com/${encodeURIComponent(config.entraTenantId)}/oauth2/v2.0/token`;
  const form = new URLSearchParams();
  form.set("client_id", config.entraClientId);
  form.set("grant_type", "authorization_code");
  form.set("code", code);
  form.set("redirect_uri", `${config.proxyBaseUrl}/auth/callback`);
  form.set("code_verifier", statePayload.code_verifier);
  if (config.entraClientSecret) {
    form.set("client_secret", config.entraClientSecret);
  }

  let tokenResp: Response;
  try {
    tokenResp = await fetcher(tokenEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
      redirect: "manual",
      signal: AbortSignal.timeout(10000),
    });
  } catch (err) {
    console.error("Entra token exchange request failed", err);
    return htmlErrorResponse(
      502,
      "Sign-in failed",
      "Failed to contact Microsoft Entra ID for token exchange.",
    );
  }

  if (tokenResp.status >= 300 && tokenResp.status < 400) {
    console.error("Entra token exchange returned unexpected redirect", { status: tokenResp.status });
    return htmlErrorResponse(
      502,
      "Sign-in failed",
      "Unexpected redirect from Microsoft Entra ID during token exchange.",
    );
  }

  if (!tokenResp.ok) {
    const detail = await tokenResp.text();
    console.error("Entra token exchange failed", {
      status: tokenResp.status,
      detail: detail.slice(0, 500),
    });
    return htmlErrorResponse(
      502,
      "Sign-in failed",
      "Failed to exchange authorization code with Microsoft Entra ID.",
    );
  }

  let tokenJson: {
    id_token?: string;
    error?: string;
    error_description?: string;
  };
  try {
    tokenJson = (await tokenResp.json()) as typeof tokenJson;
  } catch {
    console.error("Entra token response was not valid JSON");
    return htmlErrorResponse(
      502,
      "Sign-in failed",
      "Identity provider returned an invalid token response.",
    );
  }
  if (!tokenJson.id_token) {
    console.error("Entra token response missing id_token", {
      error: tokenJson.error?.slice(0, 100),
      description: tokenJson.error_description?.slice(0, 200),
    });
    return htmlErrorResponse(
      502,
      "Sign-in failed",
      "Identity provider did not return an ID token.",
    );
  }

  let claims;
  try {
    claims = await verifyEntraIdToken(tokenJson.id_token, {
      tenantId: config.entraTenantId,
      clientId: config.entraClientId,
      expectedNonce: statePayload.nonce,
      allowGuestUsers: config.allowGuestUsers,
      fetcher,
    });
  } catch (err) {
    console.error("Entra id_token verification failed", err);
    return htmlErrorResponse(
      401,
      "Identity token verification failed",
      "Your sign-in token could not be verified.",
    );
  }

  if (!isAllowedEmailDomain(claims.upn, config.allowedEmailDomains)) {
    return htmlErrorResponse(
      403,
      "Unauthorized user domain",
      "Your account domain is not permitted for device enrollment.",
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const proxyPayload: ProxyTokenPayload = {
    v: 1,
    sub: claims.sub,
    upn: claims.upn,
    tid: claims.tid,
    oid: claims.oid,
    iat: nowSec,
    exp: nowSec + config.proxyTokenTtlSeconds,
    jti: randomTokenString(16),
  };

  if (config.tokenSwapMode === "entra_jwt") {
    proxyPayload.enc_id_token = await sealString(
      tokenJson.id_token,
      config.proxyHmacSecret,
      PURPOSE_ENTRA_ID_TOKEN,
    );
  }

  const proxyToken = await signToken(proxyPayload, config.proxyHmacSecret, PURPOSE_PROXY_TOKEN);
  const scriptHash = await sha256Base64(AUTO_SUBMIT_SCRIPT);

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Completing Windows MDM Sign-In</title>
</head>
<body>
  <p>Completing enrollment sign-in&hellip;</p>
  <form method="post" action="${escapeHtml(statePayload.app_ru)}">
    <input type="hidden" name="wresult" value="${escapeHtml(proxyToken)}" />
    <noscript>
      <button type="submit">Continue to Windows Settings</button>
    </noscript>
  </form>
  <script>${AUTO_SUBMIT_SCRIPT}</script>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Set-Cookie": clearCsrfCookieHeader(),
      "Content-Security-Policy": `default-src 'none'; script-src 'sha256-${scriptHash}'; frame-ancestors 'none'`,
    },
  });
}
