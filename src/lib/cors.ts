import { NextResponse } from "next/server";
import { getEnvConfig } from "./config";

export function applyCorsHeaders(request: Request, response: NextResponse): NextResponse {
  const origin = request.headers.get("origin");
  const { appUrl } = getEnvConfig();
  const allowedOrigins = new Set([appUrl, "http://localhost:3000", "http://127.0.0.1:3000"]);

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
  const { appUrl } = getEnvConfig();
  const allowedOrigins = new Set([appUrl, "http://localhost:3000", "http://127.0.0.1:3000"]);
  return allowedOrigins.has(origin);
}
