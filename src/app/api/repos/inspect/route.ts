import { NextResponse } from "next/server";
import { fetchRepoMetadata, parseGitHubRepoInput } from "@/engine/github";
import { getGitHubTokenForUser, getSessionUser } from "@/lib/auth";
import { isOriginAllowed } from "@/lib/cors";
import { getLatestScoresByRepo } from "@/lib/db";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";
import { InspectPublicRepoSchema } from "@/lib/types";
import { safeErrorMessage } from "@/lib/utils";

export async function POST(request: Request) {
  if (!isOriginAllowed(request)) {
    return NextResponse.json({ detail: "Origin not allowed" }, { status: 403 });
  }

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const limit = checkRateLimit(`inspect:${user.id}:${ip}`, 30, 60_000);
  if (!limit.allowed) {
    return NextResponse.json({ detail: "Rate limit exceeded. Try again shortly." }, { status: 429 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ detail: "Invalid JSON payload" }, { status: 400 });
  }

  const parsed = InspectPublicRepoSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { detail: parsed.error.issues[0]?.message || "Invalid repository input" },
      { status: 422 }
    );
  }

  const fullName = parseGitHubRepoInput(parsed.data.repoInput);
  if (!fullName) {
    return NextResponse.json(
      { detail: "Enter a valid GitHub repository URL or owner/repo slug (e.g. vercel/next.js)." },
      { status: 422 }
    );
  }

  const token = user.mode === "oauth" ? await getGitHubTokenForUser(user.id) : null;

  try {
    const repo = await fetchRepoMetadata(fullName, token);
    const latestScores = getLatestScoresByRepo(user.id);
    return NextResponse.json({
      repo: {
        ...repo,
        lastScan: latestScores.get(repo.fullName) || null,
      },
    });
  } catch (error) {
    return NextResponse.json(
      { detail: safeErrorMessage(error, "Could not inspect repository") },
      { status: 404 }
    );
  }
}
