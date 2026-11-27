import { NextResponse } from "next/server";
import { findDemoRepo } from "@/engine/demo-repos";
import { runScanPipeline } from "@/engine/scan-runner";
import { getGitHubTokenForUser, getSessionUser } from "@/lib/auth";
import { isOriginAllowed } from "@/lib/cors";
import { generateId } from "@/lib/crypto";
import { createScanRecord, ensureUserRow, getScanById, listScansByUser } from "@/lib/db";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";
import { CreateScanRequestSchema } from "@/lib/types";

export async function GET() {
  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }
  const scans = listScansByUser(user.id, 40);
  return NextResponse.json({ scans });
}

export async function POST(request: Request) {
  if (!isOriginAllowed(request)) {
    return NextResponse.json({ detail: "Origin not allowed" }, { status: 403 });
  }

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const rl = checkRateLimit(`scan:${user.id}:${ip}`, 15, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { detail: "Scan rate limit exceeded. Wait a minute before starting another scan." },
      { status: 429 }
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ detail: "Invalid JSON body" }, { status: 400 });
  }

  const parsed = CreateScanRequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { detail: parsed.error.issues[0]?.message || "Invalid scan payload" },
      { status: 422 }
    );
  }

  const { repoFullName, branch = "main" } = parsed.data;
  const isDemoRepo = Boolean(findDemoRepo(repoFullName));
  const token = user.mode === "oauth" ? await getGitHubTokenForUser(user.id) : null;

  const sourceMode: "oauth" | "public" | "demo" = isDemoRepo
    ? "demo"
    : user.mode === "oauth" && token
      ? "oauth"
      : "public";

  ensureUserRow(user);
  const scanId = generateId("scn");
  const scan = createScanRecord({
    id: scanId,
    userId: user.id,
    repoFullName,
    repoUrl: `https://github.com/${repoFullName}`,
    branch,
    sourceMode,
  });

  // On serverless Vercel, execute scan pipeline inline so the response includes the full
  // completed ScanRecord regardless of which lambda handles subsequent page requests.
  if (process.env.VERCEL === "1") {
    await runScanPipeline({
      scanId,
      repoFullName,
      branch,
      sourceMode,
      token,
    });
    const completed = getScanById(scanId) || scan;
    return NextResponse.json({ scan: completed }, { status: 201 });
  }

  void runScanPipeline({
    scanId,
    repoFullName,
    branch,
    sourceMode,
    token,
  });

  return NextResponse.json({ scan }, { status: 201 });
}
