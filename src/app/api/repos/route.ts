import { NextResponse } from "next/server";
import { DEMO_REPOS } from "@/engine/demo-repos";
import { fetchAuthenticatedRepos } from "@/engine/github";
import { getGitHubTokenForUser, getSessionUser } from "@/lib/auth";
import { getLatestScoresByRepo } from "@/lib/db";
import { safeErrorMessage } from "@/lib/utils";

export async function GET(request: Request) {
  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  const { searchParams } = new URL(request.url);
  const page = Math.max(1, Number(searchParams.get("page") || "1") || 1);
  const perPage = Math.min(50, Math.max(5, Number(searchParams.get("perPage") || "24") || 24));
  const latestScores = getLatestScoresByRepo(user.id);

  if (user.mode === "demo") {
    const repos = DEMO_REPOS.map((d) => ({
      ...d.repo,
      lastScan: latestScores.get(d.repo.fullName) || null,
    }));
    return NextResponse.json({
      repos,
      page: 1,
      hasNextPage: false,
      mode: "demo",
      rateLimit: null,
    });
  }

  const token = await getGitHubTokenForUser(user.id);
  if (!token) {
    return NextResponse.json(
      { detail: "GitHub access token unavailable. Please reconnect GitHub OAuth." },
      { status: 401 }
    );
  }

  try {
    const result = await fetchAuthenticatedRepos(token, page, perPage);
    const repos = result.repos.map((r) => ({
      ...r,
      lastScan: latestScores.get(r.fullName) || null,
    }));

    return NextResponse.json({
      repos,
      page,
      hasNextPage: result.hasNextPage,
      mode: "oauth",
      rateLimit: result.rateLimit,
    });
  } catch (error) {
    return NextResponse.json(
      { detail: safeErrorMessage(error, "Failed to fetch GitHub repositories") },
      { status: 502 }
    );
  }
}
