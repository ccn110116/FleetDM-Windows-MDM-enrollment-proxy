import { bytesToBase64, deriveHardwareUuid } from "./crypto";
import type { WorkerConfig } from "./types";
import { SOAP_CONTENT_TYPE } from "./xml";

const encoder = new TextEncoder();

export interface DeviceContextForFleet {
  hwDevId: string;
  deviceId: string;
  deviceName: string;
  osVersion: string;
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
): Promise<string> {
  if (!config.fleetEnrollSecret) {
    throw new Error("FLEET_ENROLL_SECRET is required for orbit token swap mode");
  }

  const rawId = device.hwDevId || device.deviceId;
  if (!rawId) {
    throw new Error("Missing HWDevID and DeviceID in RequestSecurityToken AdditionalContext");
  }

  const hardwareUuid = await deriveHardwareUuid(rawId);
  const hardwareSerial = rawId.slice(0, 255);
  const hostname = (device.deviceName || `win-${hardwareUuid.slice(0, 8)}`).slice(0, 255);

  const orbitResp = await fetcher(`${config.fleetBaseUrl}/api/fleet/orbit/enroll`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      enroll_secret: config.fleetEnrollSecret,
      hardware_uuid: hardwareUuid,
      hardware_serial: hardwareSerial,
      hostname,
      computer_name: hostname,
      platform: "windows",
      osquery_identifier: hardwareUuid,
    }),
  });

  if (!orbitResp.ok) {
    const errText = await orbitResp.text();
    throw new Error(`Fleet orbit enroll failed (HTTP ${orbitResp.status}): ${errText}`);
  }

  const orbitData = (await orbitResp.json()) as {
    orbit_node_key?: string;
    error?: string;
    message?: string;
  };
  if (!orbitData.orbit_node_key) {
    throw new Error(
      `Fleet orbit enroll did not return orbit_node_key: ${orbitData.error || orbitData.message || "unknown error"}`,
    );
  }

  // Fleet's `authBinarySecurityToken` requires `host.IsOsqueryEnrolled()` to be true
  // (`hosts.osquery_host_id` populated) before accepting programmatic MDM enrollment.
  const osqueryResp = await fetcher(`${config.fleetBaseUrl}/api/v1/osquery/enroll`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      enroll_secret: config.fleetEnrollSecret,
      host_identifier: hardwareUuid,
      host_details: {
        os_version: {
          name: "Microsoft Windows",
          platform: "windows",
          version: device.osVersion || "10.0",
        },
        system_info: {
          uuid: hardwareUuid,
          hardware_serial: hardwareSerial,
          hostname,
          computer_name: hostname,
        },
        osquery_info: {
          uuid: hardwareUuid,
        },
      },
    }),
  });

  if (!osqueryResp.ok) {
    const errText = await osqueryResp.text();
    throw new Error(`Fleet osquery enroll failed (HTTP ${osqueryResp.status}): ${errText}`);
  }

  const osqueryData = (await osqueryResp.json()) as {
    node_key?: string;
    node_invalid?: boolean;
    error?: string;
  };
  if (!osqueryData.node_key || osqueryData.node_invalid) {
    throw new Error(
      `Fleet osquery enroll rejected host: ${osqueryData.error || "node_invalid=true"}`,
    );
  }

  const tokenPayload = {
    type: 1,
    payload: {
      orbit_node_key: orbitData.orbit_node_key,
    },
  };
  return bytesToBase64(encoder.encode(JSON.stringify(tokenPayload)));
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

  const upstreamResp = await fetcher(fleetEndpointUrl, {
    method: "POST",
    headers: forwardHeaders,
    body: soapBody,
  });

  const respHeaders = new Headers();
  respHeaders.set(
    "Content-Type",
    upstreamResp.headers.get("Content-Type") || SOAP_CONTENT_TYPE,
  );

  return new Response(upstreamResp.body, {
    status: upstreamResp.status,
    headers: respHeaders,
  });
}
