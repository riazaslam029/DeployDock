import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { createSessionCookie, OAUTH_STATE_COOKIE_NAME } from "@/lib/auth";
import { getEnvConfig } from "@/lib/config";
import { encryptSecret, generateId } from "@/lib/crypto";
import { upsertUser } from "@/lib/db";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const code = searchParams.get("code");
  const state = searchParams.get("state");
  const oauthError = searchParams.get("error");
  const { appUrl, githubClientId, githubClientSecret, githubOAuthConfigured } = getEnvConfig();

  if (oauthError) {
    return NextResponse.redirect(`${appUrl}/?auth_error=${encodeURIComponent(oauthError)}`);
  }

  if (!githubOAuthConfigured) {
    return NextResponse.redirect(`${appUrl}/?auth_error=oauth_not_configured`);
  }

  const cookieStore = await cookies();
  const expectedState = cookieStore.get(OAUTH_STATE_COOKIE_NAME)?.value;
  cookieStore.delete(OAUTH_STATE_COOKIE_NAME);

  if (!code || !state || !expectedState || state !== expectedState) {
    return NextResponse.redirect(`${appUrl}/?auth_error=invalid_state`);
  }

  try {
    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        client_id: githubClientId,
        client_secret: githubClientSecret,
        code,
        redirect_uri: `${appUrl}/api/auth/github/callback`,
      }),
      cache: "no-store",
    });

    const tokenData = (await tokenRes.json()) as { access_token?: string; error?: string };
    if (!tokenRes.ok || !tokenData.access_token) {
      return NextResponse.redirect(`${appUrl}/?auth_error=token_exchange_failed`);
    }

    const userRes = await fetch("https://api.github.com/user", {
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "DeployDock-Auth/1.0",
      },
      cache: "no-store",
    });

    if (!userRes.ok) {
      return NextResponse.redirect(`${appUrl}/?auth_error=github_user_failed`);
    }

    const ghUser = (await userRes.json()) as {
      id: number;
      login: string;
      name: string | null;
      avatar_url: string;
    };

    const user = upsertUser({
      id: generateId("usr"),
      githubId: String(ghUser.id),
      login: ghUser.login,
      name: ghUser.name || ghUser.login,
      avatarUrl: ghUser.avatar_url || "",
      mode: "oauth",
      encryptedToken: encryptSecret(tokenData.access_token),
    });

    await createSessionCookie(user, tokenData.access_token);
    return NextResponse.redirect(`${appUrl}/dashboard`);
  } catch {
    return NextResponse.redirect(`${appUrl}/?auth_error=callback_exception`);
  }
}
