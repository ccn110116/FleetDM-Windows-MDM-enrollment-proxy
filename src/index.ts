import { loadConfig } from "./config";
import { handleAuthCallback, handleAuthStart } from "./handlers/auth";
import { handleDiscovery } from "./handlers/discovery";
import { handleEnrollment } from "./handlers/enrollment";
import { handlePolicy } from "./handlers/policy";
import type { Env } from "./types";

export function createApp(fetcher: typeof fetch = fetch) {
  return {
    async fetch(request: Request, env: Env): Promise<Response> {
      const url = new URL(request.url);
      const path = url.pathname.toLowerCase();

      if (path === "/healthz" && request.method === "GET") {
        return Response.json({
          ok: true,
          mode: (env.TOKEN_SWAP_MODE || "orbit").toLowerCase(),
          fleetBaseUrl: env.FLEET_BASE_URL || null,
        });
      }

      let config;
      try {
        config = loadConfig(env, request.url);
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Worker misconfigured";
        return Response.json({ error: msg }, { status: 500 });
      }

      switch (path) {
        case "/enrollmentserver/discovery.svc":
          return handleDiscovery(request, config);
        case "/auth":
          return handleAuthStart(request, config);
        case "/auth/callback":
          return handleAuthCallback(request, config, fetcher);
        case "/enrollmentserver/policy.svc":
          return handlePolicy(request, config, fetcher);
        case "/enrollmentserver/enrollment.svc":
          return handleEnrollment(request, config, fetcher);
        default:
          return new Response("Not Found", { status: 404 });
      }
    },
  };
}

export default createApp();
