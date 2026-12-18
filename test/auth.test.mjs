import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { handleAuthCallback, handleAuthStart } from "../src/handlers/auth.ts";
import { sealAndSignToken, sha256Base64Url, verifyAndUnsealToken } from "../src/crypto.ts";

const appRu = "ms-app://windows.immersivecontrolpanel";
const secret = "test-proxy-hmac-secret-that-is-long-enough";
const config = {
  fleetBaseUrl: "https://fleet.example.com",
  proxyBaseUrl: "https://proxy.example.com",
  entraTenantId: "12345678-1234-1234-1234-123456789012",
  entraClientId: "client-id",
  proxyHmacSecret: secret,
  allowedAppRu: [appRu],
  allowedEmailDomains: [],
  allowGuestUsers: false,
  proxyTokenTtlSeconds: 120,
  tokenSwapMode: "orbit",
};

async function createState(isSilent) {
  const nowSec = Math.floor(Date.now() / 1000);
  const state = {
    v: 1,
    app_ru: appRu,
    login_hint: "user@example.com",
    is_silent: isSilent,
    nonce: "original-nonce",
    code_verifier: "original-code-verifier",
    iat: nowSec,
    exp: nowSec + 300,
  };
  return sealAndSignToken(state, secret);
}

function getAuthorizeUrl(response) {
  const location = response.headers.get("location");
  assert.ok(location);
  return new URL(location);
}

describe("Entra silent SSO", () => {
  it("starts authorization with prompt=none and a silent state", async () => {
    const response = await handleAuthStart(
      new Request(`https://proxy.example.com/auth?appru=${encodeURIComponent(appRu)}`),
      config,
    );
    const authorizeUrl = getAuthorizeUrl(response);
    const stateToken = authorizeUrl.searchParams.get("state");
    assert.ok(stateToken);
    const state = await verifyAndUnsealToken(stateToken, secret);

    assert.equal(response.status, 302);
    assert.equal(authorizeUrl.searchParams.get("prompt"), "none");
    assert.equal(state.is_silent, true);
    assert.equal(state.app_ru, appRu);
  });

  it("retries login_required once with a fresh interactive state", async () => {
    const oldStateToken = await createState(true);
    const oldState = await verifyAndUnsealToken(oldStateToken, secret);
    const response = await handleAuthCallback(
      new Request(
        `https://proxy.example.com/auth/callback?error=login_required&state=${encodeURIComponent(oldStateToken)}`,
      ),
      config,
    );
    const authorizeUrl = getAuthorizeUrl(response);
    const newStateToken = authorizeUrl.searchParams.get("state");
    assert.ok(newStateToken);
    const newState = await verifyAndUnsealToken(newStateToken, secret);

    assert.equal(response.status, 302);
    assert.equal(authorizeUrl.searchParams.has("prompt"), false);
    assert.equal(authorizeUrl.searchParams.get("login_hint"), oldState.login_hint);
    assert.notEqual(newStateToken, oldStateToken);
    assert.equal(newState.is_silent, false);
    assert.equal(newState.app_ru, oldState.app_ru);
    assert.equal(newState.login_hint, oldState.login_hint);
    assert.notEqual(newState.nonce, oldState.nonce);
    assert.notEqual(newState.code_verifier, oldState.code_verifier);
    assert.ok(newState.iat >= oldState.iat);
    assert.ok(newState.exp > newState.iat);
    assert.equal(
      authorizeUrl.searchParams.get("code_challenge"),
      await sha256Base64Url(newState.code_verifier),
    );
  });

  it("does not retry when state is already interactive or the error is access_denied", async () => {
    const stateToken = await createState(false);
    for (const error of ["login_required", "access_denied"]) {
      const response = await handleAuthCallback(
        new Request(
          `https://proxy.example.com/auth/callback?error=${error}&state=${encodeURIComponent(stateToken)}`,
        ),
        config,
      );

      assert.equal(response.status, 401);
      assert.equal(response.headers.has("location"), false);
    }
  });
});
