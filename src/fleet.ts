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
  const hostname = (device.deviceName || `win-${hardwareUuid.slice(0, 8)}`).slice(0, 255);

  const orbitResp = await fetcher(`${config.fleetBaseUrl}/api/fleet/orbit/enroll`, {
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
  });

  if (!orbitResp.ok) {
    const errText = await orbitResp.text();
    throw new UpstreamError(
      `Fleet orbit enroll failed (HTTP ${orbitResp.status}): ${errText.slice(0, 300)}`,
    );
  }

  const orbitData = (await orbitResp.json()) as {
    orbit_node_key?: string;
    error?: string;
    message?: string;
  };
  if (!orbitData.orbit_node_key) {
    throw new UpstreamError(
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
    throw new UpstreamError(
      `Fleet osquery enroll failed (HTTP ${osqueryResp.status}): ${errText.slice(0, 300)}`,
    );
  }

  const osqueryData = (await osqueryResp.json()) as {
    node_key?: string;
    node_invalid?: boolean;
    error?: string;
  };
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
      signal: AbortSignal.timeout(15000),
    });
  } catch (err) {
    throw new UpstreamError(
      `Fleet SOAP request failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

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

/**
 * Checks whether Fleet's WSTEP response is a SOAP Fault caused by a stale
 * `host_mdm.enrolled = 1` record blocking re-enrollment (including Fleet's "elegible" spelling).
 */
export function isFleetMdmConflictFault(responseBody: string): boolean {
  const lower = responseBody.toLowerCase();
  return (
    lower.includes("not elegible for windows mdm enrollment") ||
    lower.includes("not eligible for windows mdm enrollment") ||
    lower.includes("enrolled to another host")
  );
}

/**
 * Looks up a host in Fleet by its deterministic hardware UUID and deletes it so a
 * Windows device can cleanly re-enroll via Windows Settings.
 */
export async function deleteFleetHostByUuid(
  config: WorkerConfig,
  hardwareUuid: string,
  fetcher: typeof fetch = fetch,
): Promise<boolean> {
  if (!config.fleetApiToken) {
    return false;
  }

  const authHeaders = {
    Authorization: `Bearer ${config.fleetApiToken}`,
    Accept: "application/json",
  };

  let hostId: number | null = null;

  const byIdResp = await fetcher(
    `${config.fleetBaseUrl}/api/v1/fleet/hosts/identifier/${encodeURIComponent(hardwareUuid)}`,
    { method: "GET", headers: authHeaders },
  );

  if (byIdResp.ok) {
    const data = (await byIdResp.json()) as { host?: { id?: number } };
    if (typeof data.host?.id === "number") {
      hostId = data.host.id;
    }
  } else if (byIdResp.status !== 404) {
    // Fallback to query search in case the Fleet version restricts /hosts/identifier
    const queryResp = await fetcher(
      `${config.fleetBaseUrl}/api/v1/fleet/hosts?query=${encodeURIComponent(hardwareUuid)}`,
      { method: "GET", headers: authHeaders },
    );
    if (queryResp.ok) {
      const listData = (await queryResp.json()) as {
        hosts?: Array<{ id?: number; uuid?: string }>;
      };
      const match = listData.hosts?.find(
        (h) => typeof h.id === "number" && h.uuid?.toLowerCase() === hardwareUuid.toLowerCase(),
      );
      if (match && typeof match.id === "number") {
        hostId = match.id;
      }
    }
  }

  if (hostId === null) {
    return false;
  }

  const deleteResp = await fetcher(`${config.fleetBaseUrl}/api/v1/fleet/hosts/${hostId}`, {
    method: "DELETE",
    headers: authHeaders,
  });

  if (!deleteResp.ok && deleteResp.status !== 404) {
    const errText = await deleteResp.text();
    throw new UpstreamError(
      `Failed to delete stale Fleet host ${hostId} (HTTP ${deleteResp.status}): ${errText.slice(0, 300)}`,
    );
  }

  return true;
}
