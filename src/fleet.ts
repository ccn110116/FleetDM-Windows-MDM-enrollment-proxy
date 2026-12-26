import { bytesToBase64, deriveHardwareUuid } from "./crypto";
import { BadRequestError, UpstreamError } from "./errors";
import type { WorkerConfig } from "./types";
import { SOAP_CONTENT_TYPE } from "./xml";

const encoder = new TextEncoder();

export interface DeviceContextForFleet {
  hwDevId: string;
  deviceId: string;
  deviceName: string;
  osVersion: string;
}

export interface FleetProgrammaticResult {
  binaryToken: string;
  hardwareUuid: string;
  hostname: string;
}

function sanitizeDeviceField(raw: string, maxLen: number): string {
  return raw.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, maxLen);
}

/**
 * Registers or updates a Windows host via Fleet's Orbit + Osquery enrollment endpoints
 * using `FLEET_ENROLL_SECRET`, then encodes the resulting `orbit_node_key` into
 * Fleet's `WindowsMDMAccessTokenPayload` base64 JSON format.
 */
export async function mintFleetProgrammaticBinaryToken(
  config: WorkerConfig,
  device: DeviceContextForFleet,
  fetcher: typeof fetch = fetch,
): Promise<FleetProgrammaticResult> {
  if (!config.fleetEnrollSecret) {
    throw new UpstreamError("FLEET_ENROLL_SECRET is required for orbit token swap mode");
  }

  const rawId = device.hwDevId || device.deviceId;
  if (!rawId) {
    throw new BadRequestError(
      "Missing HWDevID and DeviceID in RequestSecurityToken AdditionalContext",
      "Missing required device identifiers",
    );
  }

  const hardwareUuid = await deriveHardwareUuid(rawId);
  const hostname =
    sanitizeDeviceField(device.deviceName || "", 255) || `win-${hardwareUuid.slice(0, 8)}`;
  const osVersion = sanitizeDeviceField(device.osVersion || "", 64) || "10.0";

  let orbitResp: Response;
  try {
    orbitResp = await fetcher(`${config.fleetBaseUrl}/api/fleet/orbit/enroll`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enroll_secret: config.fleetEnrollSecret,
        hardware_uuid: hardwareUuid,
        hostname,
        computer_name: hostname,
        platform: "windows",
        osquery_identifier: hardwareUuid,
      }),
      redirect: "manual",
      signal: AbortSignal.timeout(15000),
    });
  } catch (err) {
    throw new UpstreamError(
      `Fleet orbit enroll request failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (orbitResp.status >= 300 && orbitResp.status < 400) {
    throw new UpstreamError(`Fleet orbit enroll returned unexpected redirect (HTTP ${orbitResp.status})`);
  }

  if (!orbitResp.ok) {
    const errText = await orbitResp.text();
    throw new UpstreamError(
      `Fleet orbit enroll failed (HTTP ${orbitResp.status}): ${errText.slice(0, 300)}`,
    );
  }

  let orbitData: {
    orbit_node_key?: string;
    error?: string;
    message?: string;
  };
  try {
    orbitData = (await orbitResp.json()) as typeof orbitData;
  } catch {
    throw new UpstreamError("Fleet orbit enroll returned invalid JSON");
  }
  if (!orbitData.orbit_node_key) {
    throw new UpstreamError(
      `Fleet orbit enroll did not return orbit_node_key: ${orbitData.error || orbitData.message || "unknown error"}`,
    );
  }

  // Fleet's `authBinarySecurityToken` requires `host.IsOsqueryEnrolled()` to be true
  // (`hosts.osquery_host_id` populated) before accepting programmatic MDM enrollment.
  let osqueryResp: Response;
  try {
    osqueryResp = await fetcher(`${config.fleetBaseUrl}/api/v1/osquery/enroll`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enroll_secret: config.fleetEnrollSecret,
        host_identifier: hardwareUuid,
        host_details: {
          os_version: {
            name: "Microsoft Windows",
            platform: "windows",
            version: osVersion,
          },
          system_info: {
            uuid: hardwareUuid,
            hostname,
            computer_name: hostname,
          },
          osquery_info: {
            uuid: hardwareUuid,
          },
        },
      }),
      redirect: "manual",
      signal: AbortSignal.timeout(15000),
    });
  } catch (err) {
    throw new UpstreamError(
      `Fleet osquery enroll request failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (osqueryResp.status >= 300 && osqueryResp.status < 400) {
    throw new UpstreamError(`Fleet osquery enroll returned unexpected redirect (HTTP ${osqueryResp.status})`);
  }

  if (!osqueryResp.ok) {
    const errText = await osqueryResp.text();
    throw new UpstreamError(
      `Fleet osquery enroll failed (HTTP ${osqueryResp.status}): ${errText.slice(0, 300)}`,
    );
  }

  let osqueryData: {
    node_key?: string;
    node_invalid?: boolean;
    error?: string;
  };
  try {
    osqueryData = (await osqueryResp.json()) as typeof osqueryData;
  } catch {
    throw new UpstreamError("Fleet osquery enroll returned invalid JSON");
  }
  if (!osqueryData.node_key || osqueryData.node_invalid) {
    throw new UpstreamError(
      `Fleet osquery enroll rejected host: ${osqueryData.error || "node_invalid=true"}`,
    );
  }

  const tokenPayload = {
    type: 1,
    payload: {
      orbit_node_key: orbitData.orbit_node_key,
    },
  };
  return {
    binaryToken: bytesToBase64(encoder.encode(JSON.stringify(tokenPayload))),
    hardwareUuid,
    hostname,
  };
}

export async function forwardSoapToFleet(
  fleetEndpointUrl: string,
  soapBody: string,
  incomingHeaders: Headers,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  const forwardHeaders = new Headers();
  forwardHeaders.set(
    "Content-Type",
    incomingHeaders.get("Content-Type") || SOAP_CONTENT_TYPE,
  );
  const soapAction = incomingHeaders.get("SOAPAction");
  if (soapAction) {
    forwardHeaders.set("SOAPAction", soapAction);
  }

  let upstreamResp: Response;
  try {
    upstreamResp = await fetcher(fleetEndpointUrl, {
      method: "POST",
      headers: forwardHeaders,
      body: soapBody,
      redirect: "manual",
      signal: AbortSignal.timeout(15000),
    });
  } catch (err) {
    throw new UpstreamError(
      `Fleet SOAP request failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (upstreamResp.status >= 300 && upstreamResp.status < 400) {
    throw new UpstreamError(`Fleet SOAP endpoint returned unexpected redirect (HTTP ${upstreamResp.status})`);
  }

  const respHeaders = new Headers();
  respHeaders.set(
    "Content-Type",
    upstreamResp.headers.get("Content-Type") || SOAP_CONTENT_TYPE,
  );
  respHeaders.set("Cache-Control", "no-store");
  respHeaders.set("X-Content-Type-Options", "nosniff");

  return new Response(upstreamResp.body, {
    status: upstreamResp.status,
    headers: respHeaders,
  });
}
