import { bytesToBase64, unsealString, verifyProxyTokenFromSoap } from "../crypto";
import { forwardSoapToFleet, mintFleetProgrammaticBinaryToken } from "../fleet";
import type { WorkerConfig } from "../types";
import {
  BINARY_SECURITY_AZURE_ENROLL,
  BINARY_SECURITY_DEVICE_ENROLL,
  buildSoapFaultXml,
  parseEnrollmentRequest,
  replaceHeaderBinarySecurityToken,
  SOAP_CONTENT_TYPE,
} from "../xml";

const encoder = new TextEncoder();
const ENROLL_FAULT_ACTION =
  "http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep";

export async function handleEnrollment(
  request: Request,
  config: WorkerConfig,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405 });
  }

  const rawBody = await request.text();
  let messageId = "invalid_message_id";

  try {
    const parsed = parseEnrollmentRequest(rawBody);
    messageId = parsed.messageId;

    if (!parsed.headerToken) {
      return new Response(
        buildSoapFaultXml({
          relatesTo: messageId,
          action: ENROLL_FAULT_ACTION,
          subcode: "a:invalidsecurity",
          reason: "Missing wsse:BinarySecurityToken in SOAP header",
        }),
        { status: 200, headers: { "Content-Type": SOAP_CONTENT_TYPE } },
      );
    }

    const proxyClaims = await verifyProxyTokenFromSoap(
      parsed.headerToken.content,
      config.proxyHmacSecret,
    );

    let fleetBinaryToken: string;
    let fleetValueType: string;

    if (config.tokenSwapMode === "entra_jwt") {
      if (!proxyClaims.enc_id_token) {
        throw new Error("Proxy token missing sealed Entra ID token");
      }
      const idToken = await unsealString(proxyClaims.enc_id_token, config.proxyHmacSecret);
      fleetBinaryToken = bytesToBase64(encoder.encode(idToken));
      fleetValueType = BINARY_SECURITY_AZURE_ENROLL;
    } else {
      fleetBinaryToken = await mintFleetProgrammaticBinaryToken(
        config,
        {
          hwDevId: parsed.contextItems.HWDevID || "",
          deviceId: parsed.contextItems.DeviceID || "",
          deviceName: parsed.contextItems.DeviceName || "",
          osVersion: parsed.contextItems.OSVersion || "",
        },
        fetcher,
      );
      fleetValueType = BINARY_SECURITY_DEVICE_ENROLL;
    }

    const updatedSoap = replaceHeaderBinarySecurityToken(
      rawBody,
      fleetBinaryToken,
      fleetValueType,
    );

    return await forwardSoapToFleet(
      `${config.fleetBaseUrl}/api/mdm/microsoft/enroll`,
      updatedSoap,
      request.headers,
      fetcher,
    );
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Enrollment request failed";
    const subcode =
      reason.includes("signature") || reason.includes("expired") || reason.includes("BinarySecurityToken")
        ? "s:authentication"
        : reason.includes("Fleet")
          ? "s:enrollmentserver"
          : "s:messageformat";
    return new Response(
      buildSoapFaultXml({
        relatesTo: messageId,
        action: ENROLL_FAULT_ACTION,
        subcode,
        reason,
      }),
      { status: 200, headers: { "Content-Type": SOAP_CONTENT_TYPE } },
    );
  }
}
