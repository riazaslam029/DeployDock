import { NextResponse } from "next/server";
import { getEnvConfig } from "@/lib/config";
import { checkDbHealth } from "@/lib/db";

export async function GET() {
  const db = checkDbHealth();
  const cfg = getEnvConfig();
  const status = db.ok ? 200 : 503;

  return NextResponse.json(
    {
      status: db.ok ? "healthy" : "degraded",
      service: "deploydock",
      timestamp: new Date().toISOString(),
      checks: {
        database: db,
        githubOAuthConfigured: cfg.githubOAuthConfigured,
        aiProviderConfigured: Boolean(cfg.geminiApiKey || cfg.openaiApiKey),
      },
    },
    { status }
  );
}
