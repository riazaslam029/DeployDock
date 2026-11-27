import { NextResponse } from "next/server";
import { getEnvConfig } from "./config";

function getAllowedOrigins(request: Request): Set<string> {
  const { appUrl } = getEnvConfig();
  const allowed = new Set<string>([appUrl, "http://localhost:3000", "http://127.0.0.1:3000"]);

  if (process.env.VERCEL_URL) {
    allowed.add(`https://${process.env.VERCEL_URL}`);
  }
  if (process.env.VERCEL_PROJECT_PRODUCTION_URL) {
    allowed.add(`https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`);
  }

  const host = request.headers.get("x-forwarded-host") || request.headers.get("host");
  const proto = request.headers.get("x-forwarded-proto") || (host?.startsWith("localhost") || host?.startsWith("127.0.0.1") ? "http" : "https");
  if (host) {
    allowed.add(`${proto}://${host}`);
  }

  return allowed;
}

export function applyCorsHeaders(request: Request, response: NextResponse): NextResponse {
  const origin = request.headers.get("origin");
  const allowedOrigins = getAllowedOrigins(request);

  if (origin && allowedOrigins.has(origin)) {
    response.headers.set("Access-Control-Allow-Origin", origin);
    response.headers.set("Access-Control-Allow-Credentials", "true");
    response.headers.set("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS");
    response.headers.set("Access-Control-Allow-Headers", "Content-Type,Authorization");
  }

  return response;
}

export function isOriginAllowed(request: Request): boolean {
  const origin = request.headers.get("origin");
  if (!origin) return true; // Same-origin server/CLI calls without Origin header
  const allowedOrigins = getAllowedOrigins(request);
  if (allowedOrigins.has(origin)) return true;

  // Also verify exact host match between Origin and Host/X-Forwarded-Host
  try {
    const originHost = new URL(origin).host;
    const reqHost = request.headers.get("x-forwarded-host") || request.headers.get("host");
    return Boolean(reqHost && originHost === reqHost);
  } catch {
    return false;
  }
}
