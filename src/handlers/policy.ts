import { bytesToBase64, unsealString, verifyProxyTokenFromSoap } from "../crypto";
import { forwardSoapToFleet } from "../fleet";
import type { WorkerConfig } from "../types";
import {
  BINARY_SECURITY_AZURE_ENROLL,
  buildGetPoliciesResponseXml,
  buildSoapFaultXml,
  parsePolicyRequest,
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
    return new Response("Method Not Allowed", { status: 405 });
  }

  const rawBody = await request.text();
  let messageId = "invalid_message_id";

  try {
    const parsed = parsePolicyRequest(rawBody);
    messageId = parsed.messageId;

    if (!parsed.headerToken) {
      return new Response(
        buildSoapFaultXml({
          relatesTo: messageId,
          action: POLICY_FAULT_ACTION,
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

    if (config.tokenSwapMode === "entra_jwt") {
      if (!proxyClaims.enc_id_token) {
        throw new Error("Proxy token missing sealed Entra ID token");
      }
      const idToken = await unsealString(proxyClaims.enc_id_token, config.proxyHmacSecret);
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
      headers: { "Content-Type": SOAP_CONTENT_TYPE },
    });
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Policy request failed";
    const subcode =
      reason.includes("signature") || reason.includes("expired") || reason.includes("BinarySecurityToken")
        ? "s:authentication"
        : "s:messageformat";
    return new Response(
      buildSoapFaultXml({
        relatesTo: messageId,
        action: POLICY_FAULT_ACTION,
        subcode,
        reason,
      }),
      { status: 200, headers: { "Content-Type": SOAP_CONTENT_TYPE } },
    );
  }
}
