import { bytesToBase64, unsealString, verifyProxyTokenFromSoap } from "../crypto";
import {
  AuthError,
  BadRequestError,
  PayloadTooLargeError,
  type SoapFaultSubcode,
  UpstreamError,
} from "../errors";
import {
  deleteFleetHostByUuid,
  forwardSoapToFleet,
  isFleetMdmConflictFault,
  mintFleetProgrammaticBinaryToken,
} from "../fleet";
import type { WorkerConfig } from "../types";
import {
  BINARY_SECURITY_AZURE_ENROLL,
  BINARY_SECURITY_DEVICE_ENROLL,
  buildSoapFaultXml,
  MAX_ENROLLMENT_BODY_BYTES,
  parseEnrollmentRequest,
  readLimitedSoapBody,
  replaceHeaderBinarySecurityToken,
  rewriteProvisioningDocName,
  SOAP_CONTENT_TYPE,
} from "../xml";

const CUSTOM_MDM_DISPLAY_NAME = "ccn110116";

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

    const proxyClaims = await verifyProxyTokenFromSoap(
      parsed.headerToken.content,
      config.proxyHmacSecret,
    );

    let fleetBinaryToken: string;
    let fleetValueType: string;
    let mintedHardwareUuid: string | null = null;

    if (config.tokenSwapMode === "entra_jwt") {
      if (!proxyClaims.enc_id_token) {
        throw new AuthError("Proxy token missing sealed Entra ID token", "Invalid authentication token");
      }
      const idToken = await unsealString(proxyClaims.enc_id_token, config.proxyHmacSecret);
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

let fleetResp = await forwardSoapToFleet(
      `${config.fleetBaseUrl}/api/mdm/microsoft/enroll`,
      updatedSoap,
      request.headers,
      fetcher,
    );
    let fleetRespBody = await fleetResp.text();

    if (
      config.tokenSwapMode === "orbit" &&
      config.fleetApiToken &&
      mintedHardwareUuid &&
      isFleetMdmConflictFault(fleetRespBody)
    ) {
      const deleted = await deleteFleetHostByUuid(config, mintedHardwareUuid, fetcher);
      if (deleted) {
        console.log("Enrollment.svc deleted stale Fleet host and retrying enrollment", {
          upn: proxyClaims.upn,
          hardwareUuid: mintedHardwareUuid,
        });
        const reminted = await mintFleetProgrammaticBinaryToken(
          config,
          {
            hwDevId: parsed.contextItems.HWDevID || "",
            deviceId: parsed.contextItems.DeviceID || "",
            deviceName: parsed.contextItems.DeviceName || "",
            osVersion: parsed.contextItems.OSVersion || "",
          },
          fetcher,
        );
        const retriedSoap = replaceHeaderBinarySecurityToken(
          rawBody,
          reminted.binaryToken,
          BINARY_SECURITY_DEVICE_ENROLL,
        );
        fleetResp = await forwardSoapToFleet(
          `${config.fleetBaseUrl}/api/mdm/microsoft/enroll`,
          retriedSoap,
          request.headers,
          fetcher,
        );
        fleetRespBody = await fleetResp.text();
      }
    }

    if (!fleetResp.ok || /<(?:\w+:)?fault\b/i.test(fleetRespBody)) {
      console.error("Fleet Enrollment.svc returned fault/error", {
        status: fleetResp.status,
        body: fleetRespBody.slice(0, 1500),
      });
    } else if (CUSTOM_MDM_DISPLAY_NAME) {
      fleetRespBody = rewriteProvisioningDocName(fleetRespBody, CUSTOM_MDM_DISPLAY_NAME);
    }

    return new Response(fleetRespBody, {
      status: fleetResp.status,
      headers: fleetResp.headers,
    });

    return fleetResp;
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
      { status: 200, headers: { "Content-Type": SOAP_CONTENT_TYPE } },
    );
  }
}
