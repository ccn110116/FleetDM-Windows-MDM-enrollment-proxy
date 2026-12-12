import { XMLParser } from "fast-xml-parser";
import type {
  DiscoveryRequestData,
  EnrollmentRequestData,
  HeaderBinarySecurityTokenData,
} from "./types";

export const SOAP_CONTENT_TYPE = "application/soap+xml; charset=utf-8";

export const ENROLL_ENCODE_BASE64 =
  "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary";
export const BINARY_SECURITY_DEVICE_ENROLL =
  "http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentUserToken";
export const BINARY_SECURITY_AZURE_ENROLL = "urn:ietf:params:oauth:token-type:jwt";

const soapParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  removeNSPrefix: true,
  parseTagValue: false,
  parseAttributeValue: false,
  trimValues: true,
  isArray: (tagName) => tagName === "AuthPolicy" || tagName === "ContextItem",
});

export function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function asRecord(val: unknown): Record<string, unknown> | null {
  if (val && typeof val === "object" && !Array.isArray(val)) {
    return val as Record<string, unknown>;
  }
  return null;
}

function extractText(val: unknown): string {
  if (typeof val === "string") return val.trim();
  const rec = asRecord(val);
  if (rec && typeof rec["#text"] === "string") {
    return rec["#text"].trim();
  }
  return "";
}

function extractAttr(val: unknown, attrName: string): string {
  const rec = asRecord(val);
  if (!rec) return "";
  const attrVal = rec[`@_${attrName}`];
  return typeof attrVal === "string" ? attrVal.trim() : "";
}

function parseEnvelope(xmlBody: string): {
  envelope: Record<string, unknown>;
  header: Record<string, unknown>;
  body: Record<string, unknown>;
  messageId: string;
} {
  const parsed = soapParser.parse(xmlBody) as Record<string, unknown>;
  const envelope = asRecord(parsed?.Envelope);
  if (!envelope) {
    throw new Error("Invalid SOAP request: missing Envelope");
  }
  const header = asRecord(envelope.Header);
  const body = asRecord(envelope.Body);
  if (!header || !body) {
    throw new Error("Invalid SOAP request: missing Header or Body");
  }
  const messageId = extractText(header.MessageID);
  if (!messageId) {
    throw new Error("Invalid SOAP request: missing MessageID");
  }
  return { envelope, header, body, messageId };
}

function extractHeaderBinarySecurityToken(
  header: Record<string, unknown>,
): HeaderBinarySecurityTokenData | null {
  const security = asRecord(header.Security);
  if (!security) return null;
  const bst = security.BinarySecurityToken;
  if (!bst) return null;
  const content = extractText(bst);
  if (!content) return null;
  return {
    content,
    valueType: extractAttr(bst, "ValueType"),
    encodingType: extractAttr(bst, "EncodingType"),
  };
}

export function isEnrollmentVersionAtLeast(versionStr: string, minVersionStr = "4.0"): boolean {
  const v = versionStr.trim();
  if (!v) return false;
  const vParts = v.split(".");
  const minParts = minVersionStr.split(".");
  const len = Math.max(vParts.length, minParts.length);

  for (let i = 0; i < len; i++) {
    const vRaw = vParts[i] ?? "0";
    const mRaw = minParts[i] ?? "0";
    if (!/^\d+$/.test(vRaw) || !/^\d+$/.test(mRaw)) {
      return false;
    }
    const vNum = Number.parseInt(vRaw, 10);
    const mNum = Number.parseInt(mRaw, 10);
    if (vNum !== mNum) {
      return vNum > mNum;
    }
  }
  return true;
}

export function parseDiscoveryRequest(xmlBody: string): DiscoveryRequestData {
  const { body, messageId } = parseEnvelope(xmlBody);
  const discover = asRecord(body.Discover);
  if (!discover) {
    throw new Error("Invalid Discover request: missing Discover element");
  }
  const request = asRecord(discover.request);
  if (!request) {
    throw new Error("Invalid Discover request: missing request element");
  }

  const emailAddress = extractText(request.EmailAddress);
  const requestVersion = extractText(request.RequestVersion);
  const authPoliciesNode = asRecord(request.AuthPolicies);
  const rawPolicies = authPoliciesNode?.AuthPolicy;
  const authPolicies = Array.isArray(rawPolicies)
    ? rawPolicies.map((p) => extractText(p)).filter(Boolean)
    : rawPolicies
      ? [extractText(rawPolicies)].filter(Boolean)
      : [];

  return {
    messageId,
    emailAddress,
    requestVersion,
    authPolicies,
  };
}

export function parsePolicyRequest(xmlBody: string): {
  messageId: string;
  headerToken: HeaderBinarySecurityTokenData | null;
} {
  const { header, body, messageId } = parseEnvelope(xmlBody);
  if (!asRecord(body.GetPolicies)) {
    throw new Error("Invalid Policy request: missing GetPolicies element");
  }
  return {
    messageId,
    headerToken: extractHeaderBinarySecurityToken(header),
  };
}

export function parseEnrollmentRequest(xmlBody: string): EnrollmentRequestData {
  const { header, body, messageId } = parseEnvelope(xmlBody);
  const rst = asRecord(body.RequestSecurityToken);
  if (!rst) {
    throw new Error("Invalid Enrollment request: missing RequestSecurityToken element");
  }

  const contextItems: Record<string, string> = {};
  const additionalContext = asRecord(rst.AdditionalContext);
  const rawItems = additionalContext?.ContextItem;
  const itemsList = Array.isArray(rawItems) ? rawItems : rawItems ? [rawItems] : [];

  for (const item of itemsList) {
    const rec = asRecord(item);
    if (!rec) continue;
    const name = extractAttr(rec, "Name");
    const value = extractText(rec.Value);
    if (name) {
      contextItems[name] = value;
    }
  }

  return {
    messageId,
    headerToken: extractHeaderBinarySecurityToken(header),
    contextItems,
  };
}

/**
 * Replaces ONLY the `<wsse:BinarySecurityToken>` inside `<s:Header>`, leaving `<s:Body>`
 * (including the client's CSR `<wsse:BinarySecurityToken>` inside `<RequestSecurityToken>`) untouched.
 */
export function replaceHeaderBinarySecurityToken(
  soapXml: string,
  newToken: string,
  newValueType: string,
  newEncodingType = ENROLL_ENCODE_BASE64,
): string {
  const headerRegex = /(<((?:[A-Za-z_][\w.-]*:)?)Header(?:\s[^>]*)?>)([\s\S]*?)(<\/\2Header>)/;
  const headerMatch = headerRegex.exec(soapXml);
  if (!headerMatch) {
    throw new Error("SOAP Header element not found");
  }

  const [fullHeader, openTag, , headerInner, closeTag] = headerMatch;
  const bstRegex =
    /<((?:[A-Za-z_][\w.-]*:)?)BinarySecurityToken(?:\s[^>]*)?>[\s\S]*?<\/\1BinarySecurityToken>/;
  const bstMatch = bstRegex.exec(headerInner);
  if (!bstMatch) {
    throw new Error("Header BinarySecurityToken element not found");
  }

  const prefix = bstMatch[1] ?? "";
  const replacement = `<${prefix}BinarySecurityToken ValueType="${escapeXml(newValueType)}" EncodingType="${escapeXml(newEncodingType)}">${escapeXml(newToken)}</${prefix}BinarySecurityToken>`;
  const updatedHeaderInner =
    headerInner.slice(0, bstMatch.index) +
    replacement +
    headerInner.slice(bstMatch.index + bstMatch[0].length);

  return (
    soapXml.slice(0, headerMatch.index) +
    openTag +
    updatedHeaderInner +
    closeTag +
    soapXml.slice(headerMatch.index + fullHeader.length)
  );
}

export function buildDiscoveryResponseXml(opts: {
  messageId: string;
  proxyBaseUrl: string;
  correlationId?: string;
}): string {
  const correlationId = opts.correlationId ?? crypto.randomUUID();
  const base = opts.proxyBaseUrl.replace(/\/+$/, "");
  return `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/DiscoverResponse</a:Action>
    <a:RelatesTo>${escapeXml(opts.messageId)}</a:RelatesTo>
    <ActivityId CorrelationId="${escapeXml(correlationId)}" xmlns="http://schemas.microsoft.com/2004/09/ServiceModel/Diagnostics">${escapeXml(correlationId)}</ActivityId>
  </s:Header>
  <s:Body>
    <DiscoverResponse xmlns="http://schemas.microsoft.com/windows/management/2012/01/enrollment">
      <DiscoverResult>
        <AuthPolicy>Federated</AuthPolicy>
        <EnrollmentVersion>4.0</EnrollmentVersion>
        <EnrollmentPolicyServiceUrl>${escapeXml(base)}/EnrollmentServer/Policy.svc</EnrollmentPolicyServiceUrl>
        <EnrollmentServiceUrl>${escapeXml(base)}/EnrollmentServer/Enrollment.svc</EnrollmentServiceUrl>
        <AuthenticationServiceUrl>${escapeXml(base)}/auth</AuthenticationServiceUrl>
      </DiscoverResult>
    </DiscoverResponse>
  </s:Body>
</s:Envelope>`;
}

/**
 * Builds an MS-XCEP GetPoliciesResponse matching Fleet's `NewGetPoliciesResponse` schema.
 */
export function buildGetPoliciesResponseXml(messageId: string): string {
  return `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse</a:Action>
    <a:RelatesTo>${escapeXml(messageId)}</a:RelatesTo>
  </s:Header>
  <s:Body xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
    <GetPoliciesResponse xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy">
      <response>
        <policyID />
        <policyFriendlyName xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" />
        <nextUpdateHours xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" />
        <policiesNotChanged xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" />
        <policies>
          <policy>
            <policyOIDReference>0</policyOIDReference>
            <cAs xsi:nil="true" />
            <attributes>
              <commonName>FleetDMAttributes</commonName>
              <policySchema>3</policySchema>
              <certificateValidity>
                <validityPeriodSeconds>31536000</validityPeriodSeconds>
                <renewalPeriodSeconds>15552000</renewalPeriodSeconds>
              </certificateValidity>
              <permission>
                <enroll>true</enroll>
                <autoEnroll>false</autoEnroll>
              </permission>
              <privateKeyAttributes>
                <minimalKeyLength>2048</minimalKeyLength>
                <keySpec xsi:nil="true" />
                <keyUsageProperty xsi:nil="true" />
                <permissions xsi:nil="true" />
                <algorithmOIDReference xsi:nil="true" />
                <cryptoProviders>
                  <provider>Microsoft Platform Crypto Provider</provider>
                  <provider>Microsoft Software Key Storage Provider</provider>
                </cryptoProviders>
              </privateKeyAttributes>
              <revision>
                <majorRevision>101</majorRevision>
                <minorRevision>0</minorRevision>
              </revision>
              <supersededPolicies xsi:nil="true" />
              <privateKeyFlags xsi:nil="true" />
              <subjectNameFlags xsi:nil="true" />
              <enrollmentFlags xsi:nil="true" />
              <generalFlags xsi:nil="true" />
              <hashAlgorithmOIDReference>0</hashAlgorithmOIDReference>
              <rARequirements xsi:nil="true" />
              <keyArchivalAttributes xsi:nil="true" />
              <extensions xsi:nil="true" />
            </attributes>
          </policy>
        </policies>
      </response>
      <oIDs>
        <oID>
          <value>2.16.840.1.101.3.4.2.1</value>
          <group>4</group>
          <oIDReferenceID>0</oIDReferenceID>
          <defaultName>szOID_NIST_sha256</defaultName>
        </oID>
        <oID>
          <value>1.2.840.113549.1.1.1</value>
          <group>3</group>
          <oIDReferenceID>1</oIDReferenceID>
          <defaultName>szOID_RSA_RSA</defaultName>
        </oID>
      </oIDs>
    </GetPoliciesResponse>
  </s:Body>
</s:Envelope>`;
}

export function buildSoapFaultXml(opts: {
  relatesTo: string;
  action: string;
  subcode:
    | "s:messageformat"
    | "s:authentication"
    | "s:authorization"
    | "s:enrollmentserver"
    | "a:invalidsecurity";
  reason: string;
}): string {
  const correlationId = crypto.randomUUID();
  return `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing">
  <s:Header>
    <a:Action s:mustUnderstand="1">${escapeXml(opts.action)}</a:Action>
    <a:RelatesTo>${escapeXml(opts.relatesTo || "invalid_message_id")}</a:RelatesTo>
    <ActivityId CorrelationId="${escapeXml(correlationId)}" xmlns="http://schemas.microsoft.com/2004/09/ServiceModel/Diagnostics">${escapeXml(correlationId)}</ActivityId>
  </s:Header>
  <s:Body>
    <s:Fault>
      <s:Code>
        <s:Value>s:receiver</s:Value>
        <s:Subcode>
          <s:Value>${escapeXml(opts.subcode)}</s:Value>
        </s:Subcode>
      </s:Code>
      <s:Reason>
        <s:Text xml:lang="en-us">${escapeXml(opts.reason)}</s:Text>
      </s:Reason>
    </s:Fault>
  </s:Body>
</s:Envelope>`;
}
