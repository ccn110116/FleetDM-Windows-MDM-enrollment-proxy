import { isAllowedAppRu, isAllowedEmailDomain } from "../config";
import {
  randomTokenString,
  sealString,
  sha256Base64Url,
  signToken,
  verifyEntraIdToken,
  verifyToken,
} from "../crypto";
import type { OidcStatePayload, ProxyTokenPayload, WorkerConfig } from "../types";

const STATE_TTL_SECONDS = 300;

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
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export async function handleAuthStart(
  request: Request,
  config: WorkerConfig,
): Promise<Response> {
  if (request.method !== "GET") {
    return new Response("Method Not Allowed", { status: 405 });
  }

  const url = new URL(request.url);
  // Windows Settings WAB typically sends `appru`, while docs sometimes refer to `app_ru`.
  const appRu = (url.searchParams.get("appru") ?? url.searchParams.get("app_ru") ?? "").trim();
  if (!isAllowedAppRu(appRu, config.allowedAppRu)) {
    return htmlErrorResponse(
      400,
      "Invalid redirect target",
      "The requested app_ru callback URI is missing or not in the allowlist.",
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

  const statePayload: OidcStatePayload = {
    v: 1,
    app_ru: appRu,
    login_hint: loginHint,
    nonce,
    code_verifier: codeVerifier,
    iat: nowSec,
    exp: nowSec + STATE_TTL_SECONDS,
  };
  const signedState = await signToken(statePayload, config.proxyHmacSecret);

  const authorizeUrl = new URL(
    `https://login.microsoftonline.com/${encodeURIComponent(config.entraTenantId)}/oauth2/v2.0/authorize`,
  );
  authorizeUrl.searchParams.set("client_id", config.entraClientId);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("redirect_uri", `${config.proxyBaseUrl}/auth/callback`);
  authorizeUrl.searchParams.set("response_mode", "query");
  authorizeUrl.searchParams.set("scope", "openid profile email");
  authorizeUrl.searchParams.set("state", signedState);
  authorizeUrl.searchParams.set("nonce", nonce);
  authorizeUrl.searchParams.set("code_challenge", codeChallenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");
  if (loginHint) {
    authorizeUrl.searchParams.set("login_hint", loginHint);
  }

  return Response.redirect(authorizeUrl.toString(), 302);
}

export async function handleAuthCallback(
  request: Request,
  config: WorkerConfig,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method !== "GET") {
    return new Response("Method Not Allowed", { status: 405 });
  }

  const url = new URL(request.url);
  const oauthError = url.searchParams.get("error");
  if (oauthError) {
    const desc = url.searchParams.get("error_description") || oauthError;
    return htmlErrorResponse(401, "Sign-in failed", desc);
  }

  const code = url.searchParams.get("code")?.trim();
  const stateParam = url.searchParams.get("state")?.trim();
  if (!code || !stateParam) {
    return htmlErrorResponse(400, "Invalid callback", "Missing OIDC code or state parameter.");
  }

  let statePayload: OidcStatePayload;
  try {
    statePayload = await verifyToken<OidcStatePayload>(stateParam, config.proxyHmacSecret);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid state token";
    return htmlErrorResponse(400, "Invalid or expired login state", msg);
  }

  if (!isAllowedAppRu(statePayload.app_ru, config.allowedAppRu)) {
    return htmlErrorResponse(400, "Invalid redirect target", "Disallowed app_ru in state.");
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

  const tokenResp = await fetcher(tokenEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });

  if (!tokenResp.ok) {
    const detail = await tokenResp.text();
    return htmlErrorResponse(
      502,
      "Entra ID token exchange failed",
      `Upstream returned HTTP ${tokenResp.status}: ${detail.slice(0, 300)}`,
    );
  }

  const tokenJson = (await tokenResp.json()) as {
    id_token?: string;
    error?: string;
    error_description?: string;
  };
  if (!tokenJson.id_token) {
    return htmlErrorResponse(
      502,
      "Entra ID token missing",
      tokenJson.error_description || tokenJson.error || "No id_token returned by Entra ID.",
    );
  }

  let claims;
  try {
    claims = await verifyEntraIdToken(tokenJson.id_token, {
      tenantId: config.entraTenantId,
      clientId: config.entraClientId,
      expectedNonce: statePayload.nonce,
      fetcher,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to verify id_token";
    return htmlErrorResponse(401, "Identity token verification failed", msg);
  }

  if (!isAllowedEmailDomain(claims.upn, config.allowedEmailDomains)) {
    return htmlErrorResponse(
      403,
      "Unauthorized user domain",
      `Account ${claims.upn} is not in an allowed domain.`,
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
    proxyPayload.enc_id_token = await sealString(tokenJson.id_token, config.proxyHmacSecret);
  }

  const proxyToken = await signToken(proxyPayload, config.proxyHmacSecret);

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
  <script>
    document.forms[0].submit();
  </script>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
