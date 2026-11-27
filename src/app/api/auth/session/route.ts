import { NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { getEnvConfig } from "@/lib/config";

export async function GET() {
  const user = await getSessionUser();
  const { githubOAuthConfigured, geminiApiKey, openaiApiKey } = getEnvConfig();
  return NextResponse.json({
    user,
    capabilities: {
      githubOAuthConfigured,
      aiConfigured: Boolean(geminiApiKey || openaiApiKey),
    },
  });
}
