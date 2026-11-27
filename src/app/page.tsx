import { getSessionUser } from "@/lib/auth";
import { getEnvConfig } from "@/lib/config";
import { LandingClient } from "@/components/landing/LandingClient";

export const dynamic = "force-dynamic";

export default async function HomePage({
  searchParams,
}: {
  searchParams: Promise<{ auth_error?: string }>;
}) {
  const user = await getSessionUser();
  const { githubOAuthConfigured, geminiApiKey, openaiApiKey } = getEnvConfig();
  const params = await searchParams;

  return (
    <LandingClient
      user={user}
      githubOAuthConfigured={githubOAuthConfigured}
      aiConfigured={Boolean(geminiApiKey || openaiApiKey)}
      authError={params.auth_error || null}
    />
  );
}
