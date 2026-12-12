import { isAllowedEmailDomain } from "../config";
import type { WorkerConfig } from "../types";
import {
  buildDiscoveryResponseXml,
  buildSoapFaultXml,
  isEnrollmentVersionAtLeast,
  parseDiscoveryRequest,
  SOAP_CONTENT_TYPE,
} from "../xml";

const DISCOVERY_FAULT_ACTION =
  "http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/DiscoverResponse";

export async function handleDiscovery(
  request: Request,
  config: WorkerConfig,
): Promise<Response> {
  if (request.method === "GET") {
    return new Response("OK", {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405 });
  }

  const rawBody = await request.text();
  let messageId = "invalid_message_id";

  try {
    const reqData = parseDiscoveryRequest(rawBody);
    messageId = reqData.messageId;

    if (!isEnrollmentVersionAtLeast(reqData.requestVersion, "4.0")) {
      return new Response(
        buildSoapFaultXml({
          relatesTo: messageId,
          action: DISCOVERY_FAULT_ACTION,
          subcode: "s:messageformat",
          reason: `Unsupported RequestVersion: ${reqData.requestVersion || "missing"}`,
        }),
        { status: 200, headers: { "Content-Type": SOAP_CONTENT_TYPE } },
      );
    }

    if (
      config.allowedEmailDomains.length > 0 &&
      reqData.emailAddress &&
      !isAllowedEmailDomain(reqData.emailAddress, config.allowedEmailDomains)
    ) {
      return new Response(
        buildSoapFaultXml({
          relatesTo: messageId,
          action: DISCOVERY_FAULT_ACTION,
          subcode: "s:authorization",
          reason: "Email domain is not authorized for MDM enrollment",
        }),
        { status: 200, headers: { "Content-Type": SOAP_CONTENT_TYPE } },
      );
    }

    const xml = buildDiscoveryResponseXml({
      messageId,
      proxyBaseUrl: config.proxyBaseUrl,
    });
    return new Response(xml, {
      status: 200,
      headers: { "Content-Type": SOAP_CONTENT_TYPE },
    });
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Invalid Discovery SOAP request";
    return new Response(
      buildSoapFaultXml({
        relatesTo: messageId,
        action: DISCOVERY_FAULT_ACTION,
        subcode: "s:messageformat",
        reason,
      }),
      { status: 200, headers: { "Content-Type": SOAP_CONTENT_TYPE } },
    );
  }
}
