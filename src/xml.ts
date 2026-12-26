import { XMLBuilder, XMLParser } from "fast-xml-parser";
import { BadRequestError, PayloadTooLargeError, type SoapFaultSubcode } from "./errors";
import { base64ToBytes, bytesToBase64 } from "./crypto";
import type {
  DiscoveryRequestData,
  EnrollmentRequestData,
  HeaderBinarySecurityTokenData,
} from "./types";

export const SOAP_CONTENT_TYPE = "application/soap+xml; charset=utf-8";
export const MAX_DISCOVERY_BODY_BYTES = 64 * 1024;
export const MAX_POLICY_BODY_BYTES = 64 * 1024;
export const MAX_ENROLLMENT_BODY_BYTES = 256 * 1024;
const MAX_XML_DEPTH = 64;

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
  processEntities: false,
  isArray: (tagName) => tagName === "AuthPolicy" || tagName === "ContextItem",
});

const FORBIDDEN_XML_PATTERNS = [/<!doctype/i, /<!entity/i, /<!--/, /<!\[cdata\[/i, /<\?(?!xml\s)/i];

export async function readLimitedSoapBody(request: Request, maxBytes: number): Promise<string> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader) {
    const declaredLength = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
  }

  if (!request.body) {
    return "";
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

export function assertSafeSoapXml(xmlBody: string): void {
  if (!xmlBody.trim()) {
    throw new BadRequestError("Empty SOAP request body", "Empty SOAP request body");
  }
  for (const pattern of FORBIDDEN_XML_PATTERNS) {
    if (pattern.test(xmlBody)) {
      throw new BadRequestError(
        `SOAP body contains forbidden XML construct matching ${pattern}`,
        "Unsupported XML construct in SOAP request",
      );
    }
  }
}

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
  assertSafeSoapXml(xmlBody);
  const parsed = soapParser.parse(xmlBody) as Record<string, unknown>;
  const envelope = asRecord(parsed?.Envelope);
  if (!envelope) {
    throw new BadRequestError("Invalid SOAP request: missing Envelope");
  }
  const header = asRecord(envelope.Header);
  const body = asRecord(envelope.Body);
  if (!header || !body) {
    throw new BadRequestError("Invalid SOAP request: missing Header or Body");
  }
  const messageId = extractText(header.MessageID);
  if (!messageId) {
    throw new BadRequestError("Invalid SOAP request: missing MessageID");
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
  if (Array.isArray(bst)) {
    throw new BadRequestError(
      "Multiple BinarySecurityToken elements in SOAP header",
      "Duplicate BinarySecurityToken in SOAP header",
      "a:InvalidSecurity",
    );
  }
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
    throw new BadRequestError("Invalid Discover request: missing Discover element");
  }
  const request = asRecord(discover.request);
  if (!request) {
    throw new BadRequestError("Invalid Discover request: missing request element");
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
    throw new BadRequestError("Invalid Policy request: missing GetPolicies element");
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
    throw new BadRequestError("Invalid Enrollment request: missing RequestSecurityToken element");
  }

  const contextItems: Record<string, string> = Object.create(null);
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

function findAllNodesDeep(
  nodes: OrderedXmlNode[],
  predicate: (node: OrderedXmlNode, tagName: string) => boolean,
  depth = 0,
): Array<{ node: OrderedXmlNode; tagName: string }> {
  if (depth > MAX_XML_DEPTH) {
    throw new BadRequestError("XML nesting exceeds maximum allowed depth", "Malformed SOAP request");
  }
  const results: Array<{ node: OrderedXmlNode; tagName: string }> = [];
  for (const node of nodes) {
    const tagName = getNodeTagName(node);
    if (!tagName) continue;
    if (predicate(node, tagName)) {
      results.push({ node, tagName });
    }
    const children = node[tagName];
    if (Array.isArray(children)) {
      results.push(...findAllNodesDeep(children as OrderedXmlNode[], predicate, depth + 1));
    }
  }
  return results;
}

/**
 * Replaces ONLY the single `<wsse:BinarySecurityToken>` inside `<s:Header>`, leaving `<s:Body>`
 * (including the client's CSR `<wsse:BinarySecurityToken>` inside `<RequestSecurityToken>`) untouched.
 * Rejects comments/CDATA/DOCTYPE and ambiguous/duplicate Header or BinarySecurityToken elements.
 */
export function replaceHeaderBinarySecurityToken(
  soapXml: string,
  newToken: string,
  newValueType: string,
  newEncodingType = ENROLL_ENCODE_BASE64,
): string {
  assertSafeSoapXml(soapXml);

  const soapNodes = orderedParser.parse(soapXml) as OrderedXmlNode[];
  const rootElements = soapNodes.filter((node) => getNodeTagName(node) !== undefined);
  const envelopeNode = rootElements.length === 1 ? rootElements[0] : undefined;
  const envelopeTag = envelopeNode ? getNodeTagName(envelopeNode) : undefined;
  if (
    !envelopeNode ||
    !envelopeTag ||
    getLocalName(envelopeTag) !== "Envelope" ||
    !Array.isArray(envelopeNode[envelopeTag])
  ) {
    throw new BadRequestError("Invalid SOAP request: missing root Envelope", "Malformed SOAP envelope");
  }

  const envelopeChildren = envelopeNode[envelopeTag] as OrderedXmlNode[];
  const headerMatches = envelopeChildren.filter((child) => {
    const tag = getNodeTagName(child);
    return tag !== undefined && getLocalName(tag) === "Header";
  });
  if (headerMatches.length !== 1) {
    throw new BadRequestError(
      `Expected exactly 1 SOAP Header element, found ${headerMatches.length}`,
      "Malformed SOAP header",
    );
  }

  const headerNode = headerMatches[0];
  const headerTag = getNodeTagName(headerNode)!;
  const headerChildren = headerNode[headerTag];
  if (!Array.isArray(headerChildren)) {
    throw new BadRequestError("Malformed SOAP Header element", "Malformed SOAP header");
  }

  const securityMatches = (headerChildren as OrderedXmlNode[]).filter((child) => {
    const tag = getNodeTagName(child);
    return tag !== undefined && getLocalName(tag) === "Security";
  });
  if (securityMatches.length !== 1) {
    throw new BadRequestError(
      `Expected exactly 1 Security element in SOAP Header, found ${securityMatches.length}`,
      "Invalid Security element in SOAP header",
      "a:InvalidSecurity",
    );
  }
  const securityNode = securityMatches[0];
  const securityTag = getNodeTagName(securityNode)!;
  const securityChildren = securityNode[securityTag];
  if (!Array.isArray(securityChildren)) {
    throw new BadRequestError("Malformed Security element in SOAP Header", "Malformed SOAP header");
  }

  const bstMatches = (securityChildren as OrderedXmlNode[])
    .map((node) => ({ node, tagName: getNodeTagName(node) }))
    .filter(
      (entry): entry is { node: OrderedXmlNode; tagName: string } =>
        entry.tagName !== undefined && getLocalName(entry.tagName) === "BinarySecurityToken",
    );
  if (bstMatches.length !== 1) {
    throw new BadRequestError(
      `Expected exactly 1 BinarySecurityToken in SOAP Header, found ${bstMatches.length}`,
      "Invalid BinarySecurityToken in SOAP header",
      "a:InvalidSecurity",
    );
  }

  const bstMatch = bstMatches[0];
  bstMatch.node[":@"] = {
    ...(bstMatch.node[":@"] ?? {}),
    "@_ValueType": escapeXml(newValueType),
    "@_EncodingType": escapeXml(newEncodingType),
  };
  bstMatch.node[bstMatch.tagName] = [{ "#text": escapeXml(newToken) }];

  return orderedBuilder.build(soapNodes);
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
  subcode: SoapFaultSubcode;
  reason: string;
}): string {
  const correlationId = crypto.randomUUID();
  const codeValue = opts.subcode === "s:EnrollmentServer" ? "s:Receiver" : "s:Sender";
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
        <s:Value>${codeValue}</s:Value>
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

export const BINARY_SECURITY_PROVISION_DOC =
  "http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentProvisionDoc";

type OrderedXmlNode = Record<string, unknown> & {
  ":@"?: Record<string, string>;
  "#text"?: string;
};

const orderedParser = new XMLParser({
  preserveOrder: true,
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  removeNSPrefix: false,
  parseTagValue: false,
  parseAttributeValue: false,
  trimValues: false,
  processEntities: false,
});

const orderedBuilder = new XMLBuilder({
  preserveOrder: true,
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  suppressEmptyNode: false,
  processEntities: false,
  format: false,
});

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

function getNodeTagName(node: OrderedXmlNode): string | undefined {
  return Object.keys(node).find(
    (k) => k !== ":@" && k !== "#text" && !k.startsWith("?"),
  );
}

function getLocalName(tagName: string): string {
  const idx = tagName.indexOf(":");
  return idx === -1 ? tagName : tagName.slice(idx + 1);
}

function findNodeDeep(
  nodes: OrderedXmlNode[],
  predicate: (node: OrderedXmlNode, tagName: string) => boolean,
  depth = 0,
): { node: OrderedXmlNode; tagName: string } | null {
  if (depth > MAX_XML_DEPTH) {
    throw new BadRequestError("XML nesting exceeds maximum allowed depth", "Malformed SOAP request");
  }
  for (const node of nodes) {
    const tagName = getNodeTagName(node);
    if (!tagName) continue;
    if (predicate(node, tagName)) {
      return { node, tagName };
    }
    const children = node[tagName];
    if (Array.isArray(children)) {
      const found = findNodeDeep(children as OrderedXmlNode[], predicate, depth + 1);
      if (found) return found;
    }
  }
  return null;
}

/**
 * Parses Fleet's WSTEP response and inner `<wap-provisioningdoc>` using
 * XMLParser + XMLBuilder (`preserveOrder: true`), updating only
 * `<characteristic type="APPLICATION"><parm name="NAME" value="...">`.
 */
export function rewriteProvisioningDocName(
  soapXml: string,
  customName: string,
): string {
  const trimmedName = customName.trim();
  if (!trimmedName) return soapXml;

  try {
    const soapNodes = orderedParser.parse(soapXml) as OrderedXmlNode[];
    const bstMatch = findNodeDeep(
      soapNodes,
      (node, tagName) =>
        getLocalName(tagName) === "BinarySecurityToken" &&
        node[":@"]?.["@_ValueType"] === BINARY_SECURITY_PROVISION_DOC,
    );
    if (!bstMatch) return soapXml;

    const bstChildren = bstMatch.node[bstMatch.tagName];
    if (!Array.isArray(bstChildren)) return soapXml;

    const textNode = (bstChildren as OrderedXmlNode[]).find(
      (c) => typeof c["#text"] === "string",
    );
    if (!textNode || typeof textNode["#text"] !== "string") return soapXml;

    const docXml = utf8Decoder.decode(base64ToBytes(textNode["#text"]));
    const docNodes = orderedParser.parse(docXml) as OrderedXmlNode[];

    const provDoc = findNodeDeep(
      docNodes,
      (_node, tagName) => getLocalName(tagName) === "wap-provisioningdoc",
    );
    if (!provDoc || !Array.isArray(provDoc.node[provDoc.tagName])) {
      return soapXml;
    }

    const appChar = (provDoc.node[provDoc.tagName] as OrderedXmlNode[]).find(
      (child) =>
        getNodeTagName(child) === "characteristic" &&
        child[":@"]?.["@_type"] === "APPLICATION",
    );
    if (!appChar || !Array.isArray(appChar.characteristic)) {
      return soapXml;
    }

    const nameParm = (appChar.characteristic as OrderedXmlNode[]).find(
      (child) =>
        getNodeTagName(child) === "parm" &&
        child[":@"]?.["@_name"] === "NAME",
    );
    if (!nameParm || !nameParm[":@"]) {
      return soapXml;
    }

    nameParm[":@"]["@_value"] = escapeXml(trimmedName);

    const updatedDocXml = orderedBuilder.build(docNodes);
    textNode["#text"] = bytesToBase64(utf8Encoder.encode(updatedDocXml));

    return orderedBuilder.build(soapNodes);
  } catch (err) {
    console.error("Failed to rewrite provisioning doc display name", err);
    return soapXml;
  }
}
