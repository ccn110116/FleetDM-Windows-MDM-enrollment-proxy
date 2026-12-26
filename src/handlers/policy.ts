import { getProxySecrets } from "../config";
import { bytesToBase64, PURPOSE_ENTRA_ID_TOKEN, unsealString, verifyProxyTokenFromSoap } from "../crypto";
import { AuthError, BadRequestError, PayloadTooLargeError, type SoapFaultSubcode, UpstreamError } from "../errors";
import { forwardSoapToFleet } from "../fleet";
import type { WorkerConfig } from "../types";
import {
  BINARY_SECURITY_AZURE_ENROLL,
  buildGetPoliciesResponseXml,
  buildSoapFaultXml,
  MAX_POLICY_BODY_BYTES,
  parsePolicyRequest,
  readLimitedSoapBody,
  replaceHeaderBinarySecurityToken,
  SOAP_CONTENT_TYPE,
} from "../xml";

const encoder = new TextEncoder();
const POLICY_FAULT_ACTION =
  "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse";

export async function handlePolicy(
  request: Request,
  config: WorkerConfig,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST" } });
  }

  let messageId = "invalid_message_id";

  try {
    const rawBody = await readLimitedSoapBody(request, MAX_POLICY_BODY_BYTES);
    const parsed = parsePolicyRequest(rawBody);
    messageId = parsed.messageId;

    if (!parsed.headerToken) {
      throw new AuthError(
        "Missing wsse:BinarySecurityToken in Policy SOAP header",
        "Missing BinarySecurityToken in SOAP header",
        "a:InvalidSecurity",
      );
    }

    const proxySecrets = getProxySecrets(config);
    const proxyClaims = await verifyProxyTokenFromSoap(
      parsed.headerToken.content,
      proxySecrets,
    );

    if (config.tokenSwapMode === "entra_jwt") {
      if (!proxyClaims.enc_id_token) {
        throw new AuthError("Proxy token missing sealed Entra ID token", "Invalid authentication token");
      }
      const idToken = await unsealString(
        proxyClaims.enc_id_token,
        proxySecrets,
        PURPOSE_ENTRA_ID_TOKEN,
      );
      const b64Jwt = bytesToBase64(encoder.encode(idToken));
      const updatedSoap = replaceHeaderBinarySecurityToken(
        rawBody,
        b64Jwt,
        BINARY_SECURITY_AZURE_ENROLL,
      );
      return forwardSoapToFleet(
        `${config.fleetBaseUrl}/api/mdm/microsoft/policy`,
        updatedSoap,
        request.headers,
        fetcher,
      );
    }

    // In "orbit" mode (Fleet Free), device HWDevID is not present in MS-XCEP GetPolicies
    // yet, and Fleet's policy response is static XCEP metadata once auth succeeds.
    const policyXml = buildGetPoliciesResponseXml(messageId);
    return new Response(policyXml, {
      status: 200,
      headers: {
        "Content-Type": SOAP_CONTENT_TYPE,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return new Response("Payload Too Large", { status: 413 });
    }
    console.error("Policy.svc error", err);
    let subcode: SoapFaultSubcode = "s:MessageFormat";
    let reason = "Invalid Policy SOAP request";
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
        action: POLICY_FAULT_ACTION,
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
