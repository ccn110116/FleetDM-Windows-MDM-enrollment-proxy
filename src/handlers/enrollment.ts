import { getProxySecrets } from "../config";
import {
  bytesToBase64,
  consumeJti,
  PURPOSE_ENTRA_ID_TOKEN,
  unsealString,
  verifyProxyTokenFromSoap,
} from "../crypto";
import {
  AuthError,
  BadRequestError,
  PayloadTooLargeError,
  type SoapFaultSubcode,
  UpstreamError,
} from "../errors";
import {
  forwardSoapToFleet,
  mintFleetProgrammaticBinaryToken,
} from "../fleet";
import type { WorkerConfig } from "../types";
import {
  BINARY_SECURITY_AZURE_ENROLL,
  BINARY_SECURITY_DEVICE_ENROLL,
  BINARY_SECURITY_PROVISION_DOC,
  buildSoapFaultXml,
  MAX_ENROLLMENT_BODY_BYTES,
  parseEnrollmentRequest,
  readLimitedSoapBody,
  replaceHeaderBinarySecurityToken,
  rewriteProvisioningDocName,
  SOAP_CONTENT_TYPE,
} from "../xml";

const encoder = new TextEncoder();
const ENROLL_FAULT_ACTION =
  "http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep";

function sanitizeWebhookField(raw: string, maxLen: number): string {
  return raw.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, maxLen);
}

function normalizeWindowsDeviceId(raw: string): string {
  return sanitizeWebhookField(raw, 128).replace(/^\{|\}$/g, "").toLowerCase();
}

async function sendDeviceMappingWebhook(
  config: WorkerConfig,
  payload: {
    fleet_uuid: string | null;
    windows_device_id: string;
    hw_dev_id: string;
    device_name: string;
    os_version: string;
    upn: string;
    enrolled_at: string;
  },
  fetcher: typeof fetch,
): Promise<void> {
  if (!config.deviceMappingWebhookUrl) {
    return;
  }

  try {
    const body = JSON.stringify(payload);
    const headers: Record<string, string> = { "Content-Type": "application/json" };

    if (
      config.deviceMappingWebhookCfAccessClientId &&
      config.deviceMappingWebhookCfAccessClientSecret
    ) {
      headers["CF-Access-Client-Id"] = config.deviceMappingWebhookCfAccessClientId;
      headers["CF-Access-Client-Secret"] = config.deviceMappingWebhookCfAccessClientSecret;
    }

    if (config.deviceMappingWebhookBearerToken) {
      headers["Authorization"] = `Bearer ${config.deviceMappingWebhookBearerToken}`;
    }

    if (config.deviceMappingWebhookSecret) {
      const timestamp = String(Math.floor(Date.now() / 1000));
      const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(config.deviceMappingWebhookSecret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      );
      const sig = await crypto.subtle.sign(
        "HMAC",
        key,
        encoder.encode(`${timestamp}.${body}`),
      );
      headers["X-Webhook-Timestamp"] = timestamp;
      headers["X-Webhook-Signature"] = bytesToBase64(new Uint8Array(sig));
    }

    const resp = await fetcher(config.deviceMappingWebhookUrl, {
      method: "POST",
      headers,
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(10000),
    });
    if (resp.status >= 300 && resp.status < 400) {
      console.error("Device mapping webhook returned unexpected redirect", { status: resp.status });
      return;
    }
    if (!resp.ok) {
      const errText = await resp.text();
      console.error("Device mapping webhook failed", {
        status: resp.status,
        body: errText.slice(0, 300),
      });
    }
  } catch (err) {
    console.error("Device mapping webhook error", err);
  }
}

export async function handleEnrollment(
  request: Request,
  config: WorkerConfig,
  fetcher: typeof fetch = fetch,
  ctx?: Pick<ExecutionContext, "waitUntil">,
): Promise<Response> {
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST" } });
  }

  let messageId = "invalid_message_id";

  try {
    const rawBody = await readLimitedSoapBody(request, MAX_ENROLLMENT_BODY_BYTES);
    const parsed = parseEnrollmentRequest(rawBody);
    messageId = parsed.messageId;

    if (!parsed.headerToken) {
      throw new AuthError(
        "Missing wsse:BinarySecurityToken in Enrollment SOAP header",
        "Missing BinarySecurityToken in SOAP header",
        "a:InvalidSecurity",
      );
    }

    const proxySecrets = getProxySecrets(config);
    const proxyClaims = await verifyProxyTokenFromSoap(
      parsed.headerToken.content,
      proxySecrets,
    );
    if (!proxyClaims.jti || !consumeJti(proxyClaims.jti, proxyClaims.exp)) {
      throw new AuthError(
        "Replayed proxy token jti in Enrollment.svc",
        "Authentication token has already been used",
        "a:InvalidSecurity",
      );
    }

    let fleetBinaryToken: string;
    let fleetValueType: string;
    let mintedHardwareUuid: string | null = null;

    if (config.tokenSwapMode === "entra_jwt") {
      if (!proxyClaims.enc_id_token) {
        throw new AuthError("Proxy token missing sealed Entra ID token", "Invalid authentication token");
      }
      const idToken = await unsealString(
        proxyClaims.enc_id_token,
        proxySecrets,
        PURPOSE_ENTRA_ID_TOKEN,
      );
      fleetBinaryToken = bytesToBase64(encoder.encode(idToken));
      fleetValueType = BINARY_SECURITY_AZURE_ENROLL;
      console.log("Enrollment.svc forwarding Entra JWT", {
        upn: proxyClaims.upn,
        tid: proxyClaims.tid,
        oid: proxyClaims.oid,
        deviceId: parsed.contextItems.DeviceID || "",
      });
    } else {
      const deviceCtx = {
        hwDevId: parsed.contextItems.HWDevID || "",
        deviceId: parsed.contextItems.DeviceID || "",
        deviceName: parsed.contextItems.DeviceName || "",
        osVersion: parsed.contextItems.OSVersion || "",
      };
      const minted = await mintFleetProgrammaticBinaryToken(config, deviceCtx, fetcher);
      fleetBinaryToken = minted.binaryToken;
      fleetValueType = BINARY_SECURITY_DEVICE_ENROLL;
      mintedHardwareUuid = minted.hardwareUuid;
      console.log("Enrollment.svc minted Orbit MDM token", {
        upn: proxyClaims.upn,
        tid: proxyClaims.tid,
        oid: proxyClaims.oid,
        hardwareUuid: minted.hardwareUuid,
        hostname: minted.hostname,
      });
    }

    const updatedSoap = replaceHeaderBinarySecurityToken(
      rawBody,
      fleetBinaryToken,
      fleetValueType,
    );

    const fleetResp = await forwardSoapToFleet(
      `${config.fleetBaseUrl}/api/mdm/microsoft/enroll`,
      updatedSoap,
      request.headers,
      fetcher,
    );
    let fleetRespBody = await fleetResp.text();

    if (!fleetResp.ok || /<(?:\w+:)?fault\b/i.test(fleetRespBody)) {
      console.error("Fleet Enrollment.svc returned fault/error", {
        status: fleetResp.status,
        body: fleetRespBody.slice(0, 500),
      });
    } else {
      const hasProvisionDoc =
        fleetRespBody.includes(BINARY_SECURITY_PROVISION_DOC) ||
        /<(?:\w+:)?wap-provisioningdoc\b/i.test(fleetRespBody);

      if (hasProvisionDoc) {
        const webhookPromise = sendDeviceMappingWebhook(
          config,
          {
            fleet_uuid: mintedHardwareUuid,
            windows_device_id: normalizeWindowsDeviceId(parsed.contextItems.DeviceID || ""),
            hw_dev_id: sanitizeWebhookField(parsed.contextItems.HWDevID || "", 256),
            device_name: sanitizeWebhookField(parsed.contextItems.DeviceName || "", 255),
            os_version: sanitizeWebhookField(parsed.contextItems.OSVersion || "", 64),
            upn: proxyClaims.upn,
            enrolled_at: new Date().toISOString(),
          },
          fetcher,
        );
        if (ctx) {
          ctx.waitUntil(webhookPromise);
        } else {
          await webhookPromise;
        }
      }

      if (config.customMdmDisplayName) {
        fleetRespBody = rewriteProvisioningDocName(fleetRespBody, config.customMdmDisplayName);
      }
    }

    const respHeaders = new Headers(fleetResp.headers);
    respHeaders.set("Cache-Control", "no-store");
    respHeaders.set("X-Content-Type-Options", "nosniff");
    return new Response(fleetRespBody, {
      status: fleetResp.status,
      headers: respHeaders,
    });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return new Response("Payload Too Large", { status: 413 });
    }
    console.error("Enrollment.svc error", err);
    let subcode: SoapFaultSubcode = "s:MessageFormat";
    let reason = "Enrollment request failed";
    if (err instanceof AuthError || err instanceof BadRequestError) {
      subcode = err.subcode;
      reason = err.publicMessage;
    } else if (err instanceof UpstreamError) {
      subcode = "s:EnrollmentServer";
      reason = err.publicMessage;
    }
    return new Response(
      buildSoapFaultXml({
        relatesTo: messageId,
        action: ENROLL_FAULT_ACTION,
        subcode,
        reason,
      }),
      {
        status: 200,
        headers: {
          "Content-Type": SOAP_CONTENT_TYPE,
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      },
    );
  }
}
