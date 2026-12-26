# FleetDM Windows Entra ID MDM Proxy

A stateless **Cloudflare Worker proxy** implementing Microsoft's **MS-MDE2 / MS-XCEP / MS-WSTEP** federated enrollment protocol so **Windows 10/11** devices can enroll directly into **FleetDM** via **Windows Settings > Accounts > Access work or school** using **Microsoft Entra ID Free OIDC**.

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ccn110116/FleetDM-Windows-MDM-enrollment-proxy)

---

## Key Features

- **Works with Fleet Free & Entra ID Free (`orbit` mode):** Enrolls Windows 10/11 devices via Fleet's `orbit` and `osquery` enroll endpoints using `FLEET_ENROLL_SECRET`—no Fleet Premium or Entra ID P1/P2 required.
- **Fleet Premium Passthrough (`entra_jwt` mode):** Optionally seals and forwards the verified Microsoft Entra ID JWT directly to Fleet.
- **Async Device ID Mapping Webhook:** Sends `{ fleet_uuid, windows_device_id, hw_dev_id, device_name, os_version, upn, enrolled_at }` to an HTTPS endpoint in the background via `ctx.waitUntil`, with optional Cloudflare Access service token headers, Bearer token auth, and HMAC-SHA256 signing.
- **Configurable MDM Display Name:** Customize the name shown in Windows Settings via `CUSTOM_MDM_DISPLAY_NAME` (or leave blank to skip rewriting `<wap-provisioningdoc>`).
- **Hardened & Stateless:** PKCE + encrypted OIDC state, JWKS verification, strict HTTPS-only URLs & allowlists (`ALLOWED_APP_RU`, `ALLOWED_EMAIL_DOMAINS`), CSP `frame-ancestors 'none'`, request size limits, and upstream timeouts.

---

## Architecture Diagrams

### 1. `orbit` Mode (Default — Fleet Free)

```mermaid
sequenceDiagram
    actor User as Windows Settings
    participant W as Cloudflare Worker
    participant E as Microsoft Entra ID
    participant F as Fleet MDM
    participant WH as Mapping Webhook (Optional)

    User->>W: POST /EnrollmentServer/Discovery.svc
    W-->>User: DiscoverResponse (AuthPolicy=Federated)

    User->>W: GET /auth?appru=...
    W-->>User: 302 Redirect (OIDC + PKCE + encrypted state)
    User->>E: Sign in
    E-->>User: GET /auth/callback?code=...&state=...
    W->>E: Exchange code for id_token + verify JWKS
    W-->>User: Auto-POST HTML (wresult = HMAC proxy token, CSP frame-ancestors 'none')

    User->>W: POST /EnrollmentServer/Policy.svc (proxy token)
    Note over W: Verifies proxy token only (no HWDevID yet)
    W-->>User: Static MS-XCEP GetPoliciesResponse XML

    User->>W: POST /EnrollmentServer/Enrollment.svc (proxy token, HWDevID, DeviceID, CSR)
    W->>F: POST /api/fleet/orbit/enroll (FLEET_ENROLL_SECRET)
    F-->>W: orbit_node_key
    W->>F: POST /api/v1/osquery/enroll (FLEET_ENROLL_SECRET)
    F-->>W: node_key (host marked osquery-enrolled)
    Note over W: Swap header token to DeviceEnrollmentUserToken (orbit_node_key)
    W->>F: POST /api/mdm/microsoft/enroll (15s timeout)
    F-->>W: WSTEP Response (<wap-provisioningdoc>)
    opt CUSTOM_MDM_DISPLAY_NAME is non-empty
        Note over W: Rewrite display name in <wap-provisioningdoc>
    end
    W-->>User: Enrollment Response
    opt DEVICE_MAPPING_WEBHOOK_URL set (HTTPS)
        W-)WH: Async POST via ctx.waitUntil (10s timeout, optional HMAC signature)
    end
```

### 2. `entra_jwt` Mode (Fleet Premium)

```mermaid
sequenceDiagram
    actor User as Windows Settings
    participant W as Cloudflare Worker
    participant E as Microsoft Entra ID
    participant F as Fleet MDM
    participant WH as Mapping Webhook (Optional)

    User->>W: POST /EnrollmentServer/Discovery.svc
    W-->>User: DiscoverResponse (AuthPolicy=Federated)

    User->>W: GET /auth?appru=...
    W-->>User: 302 Redirect (OIDC + PKCE + encrypted state)
    User->>E: Sign in
    E-->>User: GET /auth/callback?code=...&state=...
    W->>E: Exchange code for id_token + verify JWKS
    Note over W: Seal Entra id_token (AES-GCM) inside proxy token
    W-->>User: Auto-POST HTML (wresult = proxy token with enc_id_token, CSP frame-ancestors 'none')

    User->>W: POST /EnrollmentServer/Policy.svc (proxy token)
    Note over W: Unseal id_token & swap header to JWT token type
    W->>F: POST /api/mdm/microsoft/policy (base64 Entra JWT, 15s timeout)
    F-->>W: MS-XCEP GetPoliciesResponse XML
    W-->>User: Policy Response

    User->>W: POST /EnrollmentServer/Enrollment.svc (proxy token, DeviceID, CSR)
    Note over W: Unseal id_token & swap header to JWT token type
    W->>F: POST /api/mdm/microsoft/enroll (base64 Entra JWT, 15s timeout)
    F-->>W: WSTEP Response (<wap-provisioningdoc>)
    opt CUSTOM_MDM_DISPLAY_NAME is non-empty
        Note over W: Rewrite display name in <wap-provisioningdoc>
    end
    W-->>User: Enrollment Response
    opt DEVICE_MAPPING_WEBHOOK_URL set (HTTPS)
        W-)WH: Async POST via ctx.waitUntil (10s timeout, optional HMAC signature)
    end
```

---

## Endpoints

| Route | Purpose |
| :--- | :--- |
| `GET /healthz` | Worker health & status check |
| `POST /EnrollmentServer/Discovery.svc` | MS-MDE2 `DiscoverResponse` (`AuthPolicy=Federated`) |
| `GET /auth` | Validates `app_ru`/`appru` allowlist, packs HKDF + AES-256-GCM sealed `state` + PKCE, redirects to Entra ID OIDC |
| `GET /auth/callback` | Exchanges `code`, verifies `id_token` via Microsoft JWKS, returns auto-POST HTML form (`wresult`) |
| `POST /EnrollmentServer/Policy.svc` | Verifies short-lived proxy token; returns MS-XCEP policy (`orbit` mode) or forwards swapped JWT (`entra_jwt` mode) |
| `POST /EnrollmentServer/Enrollment.svc` | Verifies proxy token, swaps header `<wsse:BinarySecurityToken>`, forwards to Fleet `/api/mdm/microsoft/enroll`, optionally fires async device mapping webhook |

---

## Prerequisites

- A **Cloudflare** account with a domain managed by Cloudflare DNS
- A **FleetDM** server (`https://mdm.example.com`)
- A **Microsoft Entra ID** tenant (Free tier is sufficient)
- **Node.js** 18+ (only required for local typechecking or CLI deployment)

---

## How to Install & Deploy the FleetDM Windows MDM Proxy

### 1. Register an App in Microsoft Entra ID
1. In **Microsoft Entra admin center** > **App registrations** > **New registration**:
   - Name: `Fleet Windows MDM Proxy`
   - Supported account types: `Accounts in this organizational directory only`
   - Redirect URI (Web): `https://enterpriseenrollment.<your-domain>/auth/callback`
2. Copy **Application (client) ID** (`ENTRA_CLIENT_ID`) and **Directory (tenant) ID** (`ENTRA_TENANT_ID`).
3. Under **Certificates & secrets**, create a client secret (`ENTRA_CLIENT_SECRET`).
4. Under **Token configuration** (optional), ensure `upn` / `email` is emitted (the Worker falls back `upn -> preferred_username -> email -> sub`).

### 2. Configure DNS in Cloudflare
Add a proxied DNS record for `enterpriseenrollment.<your-domain>` (e.g., `AAAA 100::` placeholder or `CNAME`) matching the route in `wrangler.toml`.

### 3. Fork this repository

### 4. Deploy to Cloudflare Workers

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ccn110116/FleetDM-Windows-MDM-enrollment-proxy)

---

## Configuration Reference

### Environment Variables (`wrangler.toml` `[vars]`)

| Variable | Description | Required | Default |
| :--- | :--- | :--- | :--- |
| `FLEET_BASE_URL` | Base URL of your FleetDM instance | Yes | — |
| `PROXY_BASE_URL` | Public base URL of this Worker proxy | Yes | — |
| `ENTRA_TENANT_ID` | Microsoft Entra ID Directory (tenant) ID GUID | Yes | — |
| `ENTRA_CLIENT_ID` | Microsoft Entra App Registration Application (client) ID GUID | Yes | — |
| `ALLOWED_APP_RU` | Comma-separated allowlist for `/auth` callback target | No | `ms-app://windows.immersivecontrolpanel` |
| `ALLOWED_EMAIL_DOMAINS` | Comma-separated allowlist of allowed UPN/email domains | No | All domains |
| `ALLOW_GUEST_USERS` | Set to `"true"` to allow B2B guest (`#EXT#`) accounts | No | `"false"` |
| `PROXY_TOKEN_TTL_SECONDS` | Short-lived proxy token TTL (`30`–`600` seconds) | No | `"120"` |
| `TOKEN_SWAP_MODE` | `"orbit"` (Fleet Free) or `"entra_jwt"` (Fleet Premium) | No | `"orbit"` |
| `CUSTOM_MDM_DISPLAY_NAME` | Custom display name written into `<wap-provisioningdoc>`; leave blank/unset to skip rewriting | No | Unset |
| `DEVICE_MAPPING_WEBHOOK_URL` | Optional `https://` endpoint to receive async `POST` mapping `{ fleet_uuid, windows_device_id, hw_dev_id, device_name, os_version, upn, enrolled_at }` | No | Unset |
| `DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_ID` | Cloudflare Access service token Client ID sent as `CF-Access-Client-Id` on webhook requests (must be paired with `DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_SECRET`) | No | Unset |


### Secrets (`wrangler secret put` or Cloudflare Dashboard)

| Secret | Description | Required |
| :--- | :--- | :--- |
| `ENTRA_CLIENT_SECRET` | Microsoft Entra App Registration client secret | Yes (for confidential client) |
| `PROXY_HMAC_SECRET` | Active random master secret (`>= 32` characters, e.g., `openssl rand -base64 32`) used with HKDF-SHA256 + per-token random salt for state and proxy tokens | Yes |
| `PROXY_HMAC_SECRET_PREVIOUS` | Optional previous master secret (`>= 32` characters) checked as a fallback during zero-downtime key rotation | No |
| `FLEET_ENROLL_SECRET` | Fleet enroll secret (**Hosts > Add hosts > Enroll secret**) | Yes (`orbit` mode) |
| `DEVICE_MAPPING_WEBHOOK_SECRET` | Signs webhook POSTs with `X-Webhook-Timestamp` and HMAC-SHA256 `X-Webhook-Signature` | No |
| `DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_SECRET` | Cloudflare Access service token Client Secret sent as `CF-Access-Client-Secret` on webhook requests (must be paired with `DEVICE_MAPPING_WEBHOOK_CF_ACCESS_CLIENT_ID`) | No |
| `DEVICE_MAPPING_WEBHOOK_BEARER_TOKEN` | Bearer token (raw token, without `Bearer ` prefix) sent as `Authorization: Bearer <token>` on webhook requests | No |

---

## Fleet Protocol Notes

- **Post-Enrollment Direct mTLS:** After `Enrollment.svc` returns `<wap-provisioningdoc>`, Windows communicates directly with `<FLEET_BASE_URL>/api/mdm/microsoft/management` over mTLS (the Worker is out of the loop).
- **1-Year Certificate Renewal Caveat:** Because Cloudflare Workers terminate TLS at the edge and do not forward raw client certificates to Fleet, renewal after ~1 year requires either installing `fleetd` on the enrolled host or routing renewal directly to Fleet.

---

## Warning
AI may make mistake, audit it comprehensively before use.
For laboratory use only, don't use in production!
