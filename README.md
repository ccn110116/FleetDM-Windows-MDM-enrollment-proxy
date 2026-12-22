# Fleet Entra ID Free → Windows Settings MDM Proxy

Stateless **Cloudflare Worker** implementing Microsoft's **MS-MDE2 / MS-XCEP / MS-WSTEP** federated enrollment proxy so Windows 10/11 devices can enroll into **Fleet** (`mdm.ccn11.com`) directly via **Windows Settings > Accounts > Access work or school** using **Entra ID Free** OIDC.

---

## Architecture & Fleet Codebase Findings

Inspecting Fleet's actual Windows MDM implementation (`server/service/microsoft_mdm.go` and `server/fleet/microsoft_mdm.go`) reveals two critical protocol constraints accounted for in this Worker:

1. **Both `Policy.svc` and `Enrollment.svc` validate `<wsse:BinarySecurityToken>`:**
   - Fleet's `authBinarySecurityToken` only accepts two token types:
     1. **Programmatic Device Token (`TOKEN_SWAP_MODE="orbit"`, default — works on Fleet Free):**
        - `ValueType="http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentUserToken"`
        - Base64-encoded JSON: `{"type":1,"payload":{"orbit_node_key":"<key>"}}`
        - Requires an existing **osquery-enrolled Windows host** in Fleet (`host.FleetPlatform() == "windows"` and `host.IsOsqueryEnrolled() == true`).
        - Because Windows does **not** include `HWDevID` in `Policy.svc` (`GetPolicies`), the Worker validates the short-lived proxy token and returns Fleet's exact MS-XCEP `GetPoliciesResponse` XML directly from `Policy.svc`. Then at `Enrollment.svc`, the Worker extracts `HWDevID`/`DeviceID`/`DeviceName`/`OSVersion`, registers the host in Fleet via `POST /api/fleet/orbit/enroll` + `POST /api/v1/osquery/enroll` using `FLEET_ENROLL_SECRET`, swaps only the SOAP **Header** `<wsse:BinarySecurityToken>` (preserving the CSR inside `<s:Body>`), and forwards to `POST /api/mdm/microsoft/enroll`.
     2. **Entra ID JWT Passthrough (`TOKEN_SWAP_MODE="entra_jwt"` — requires Fleet Premium):**
        - `ValueType="urn:ietf:params:oauth:token-type:jwt"`
        - Base64-encoded Entra JWT (`btoa(id_token)`).
        - Requires `mdm.windows_entra_tenant_ids` and `mdm.windows_entra_client_ids` configured in Fleet (gated to Fleet Premium).

2. **Post-Enrollment Direct mTLS & 1-Year Certificate Renewal Caveat:**
   - After `Enrollment.svc` returns Fleet's `<wap-provisioningdoc>`, Windows communicates directly with `https://mdm.ccn11.com/api/mdm/microsoft/management` over mTLS (the Worker is out of the loop).
   - **Renewal Caveat:** ~1 year later, Windows hits `Policy.svc` and `Enrollment.svc` using mTLS client certs for certificate renewal. Because Cloudflare Workers terminate TLS at the edge and do not forward raw client certificates to Fleet, renewal requires either installing `fleetd` on the enrolled host or pointing renewal directly to Fleet.

---

## Endpoints

| Route | Purpose |
| :--- | :--- |
| `GET /healthz` | Worker health & mode check |
| `POST /EnrollmentServer/Discovery.svc` | MS-MDE2 `DiscoverResponse` (`AuthPolicy=Federated`) |
| `GET /auth` | Validates `app_ru`/`appru` allowlist, packs HMAC-signed `state` + PKCE, redirects to Entra ID OIDC |
| `GET /auth/callback` | Exchanges `code`, verifies `id_token` via Microsoft JWKS, returns auto-POST HTML form (`wresult`) |
| `POST /EnrollmentServer/Policy.svc` | Verifies short-lived proxy token; returns MS-XCEP policy (`orbit` mode) or forwards swapped JWT (`entra_jwt` mode) |
| `POST /EnrollmentServer/Enrollment.svc` | Verifies proxy token, swaps header `<wsse:BinarySecurityToken>`, forwards to Fleet `/api/mdm/microsoft/enroll` |

---

## Setup Instructions

### 1. Entra ID Free App Registration
1. In **Microsoft Entra admin center** > **App registrations** > **New registration**:
   - Name: `Fleet Windows MDM Proxy`
   - Supported account types: `Accounts in this organizational directory only`
   - Redirect URI (Web): `https://enterpriseenrollment.ccn11.com/auth/callback`
2. Copy **Application (client) ID** (`ENTRA_CLIENT_ID`) and **Directory (tenant) ID** (`ENTRA_TENANT_ID`).
3. Under **Certificates & secrets**, create a client secret (`ENTRA_CLIENT_SECRET`).
4. Under **Token configuration** (optional), ensure `upn` / `email` is emitted (the Worker falls back `upn -> preferred_username -> email -> sub`).

### 2. DNS & Cloudflare Worker Configuration
1. Add DNS record in Cloudflare for `enterpriseenrollment.ccn11.com` (Proxied `CNAME` or `AAAA 100::` placeholder for the Worker route).
2. Configure `wrangler.toml` variables (`FLEET_BASE_URL`, `PROXY_BASE_URL`, `ENTRA_TENANT_ID` as a tenant GUID, `ENTRA_CLIENT_ID`, `ALLOWED_APP_RU`, `ALLOWED_EMAIL_DOMAINS`, `ALLOW_GUEST_USERS`, `TOKEN_SWAP_MODE`, optional `DEVICE_MAPPING_WEBHOOK_URL` — must use `https://` — to POST `{ fleet_uuid, windows_device_id, hw_dev_id, device_name, os_version, upn, enrolled_at }` in the background via `ctx.waitUntil` after enrollment succeeds, and optional `CUSTOM_MDM_DISPLAY_NAME` to override the MDM display name shown in Windows Settings; leaving it blank or omitting it skips rewriting the display name).
3. Set Secrets (in **Cloudflare Dashboard > Workers & Pages > Settings > Variables and Secrets**, or via `wrangler secret put`):
   - `ENTRA_CLIENT_SECRET`
   - `PROXY_HMAC_SECRET` (random >= 32-byte secret, e.g. `openssl rand -base64 32`)
   - `FLEET_ENROLL_SECRET` (from Fleet UI: **Hosts > Add hosts > Enroll secret**)
   - `FLEET_API_TOKEN` *(optional)* — Fleet API token (e.g. from an admin/maintainer API-only user). When set in `orbit` mode, if a device re-enrolls from Windows Settings and hits Fleet's `enrolled = 1` conflict, the Worker automatically deletes the stale host record and retries enrollment once.

### 3. Deploying via Cloudflare Online (GitHub / Dashboard)
- Connect this repository in **Cloudflare Dashboard > Workers & Pages > Create > Connect to Git** (build command: none / default Wrangler deploy; Cloudflare runs `npm install` + `wrangler deploy` automatically using `wrangler.toml`).
- Or locally in WSL after installing devDependencies:
  ```bash
  npm install
  npm run typecheck
  npm test
  npx wrangler deploy
  ```


## Architecture
  ### orbit Mode (Default — Fleet Free)
  <img width="1230" height="1071" alt="image" src="https://github.com/user-attachments/assets/c716eb21-9627-484e-a94d-890ce19a5c35" />


  ### entra_jwt Mode (Fleet Premium)
  <img width="1268" height="938" alt="image" src="https://github.com/user-attachments/assets/3b09a576-2659-40de-8876-b3b3456c66ac" />


