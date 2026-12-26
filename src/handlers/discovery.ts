import { isAllowedEmailDomain } from "../config";
import { BadRequestError, PayloadTooLargeError } from "../errors";
import type { WorkerConfig } from "../types";
import {
  buildDiscoveryResponseXml,
  buildSoapFaultXml,
  isEnrollmentVersionAtLeast,
  MAX_DISCOVERY_BODY_BYTES,
  parseDiscoveryRequest,
  readLimitedSoapBody,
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
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, POST" } });
  }

  let messageId = "invalid_message_id";

  try {
    const rawBody = await readLimitedSoapBody(request, MAX_DISCOVERY_BODY_BYTES);
    const reqData = parseDiscoveryRequest(rawBody);
    messageId = reqData.messageId;

    if (!isEnrollmentVersionAtLeast(reqData.requestVersion, "4.0")) {
      throw new BadRequestError(
        `Unsupported RequestVersion: ${reqData.requestVersion || "missing"}`,
        "Unsupported enrollment protocol version",
      );
    }

    if (
      config.allowedEmailDomains.length > 0 &&
      reqData.emailAddress &&
      !isAllowedEmailDomain(reqData.emailAddress, config.allowedEmailDomains)
    ) {
      throw new BadRequestError(
        `Disallowed email domain in Discovery: ${reqData.emailAddress}`,
        "Email domain is not authorized for MDM enrollment",
        "s:Authorization",
      );
    }

    const xml = buildDiscoveryResponseXml({
      messageId,
      proxyBaseUrl: config.proxyBaseUrl,
    });
    return new Response(xml, {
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
    console.error("Discovery.svc error", err);
    const subcode = err instanceof BadRequestError ? err.subcode : "s:MessageFormat";
    const reason = err instanceof BadRequestError ? err.publicMessage : "Invalid Discovery SOAP request";
    return new Response(
      buildSoapFaultXml({
        relatesTo: messageId,
        action: DISCOVERY_FAULT_ACTION,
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
