import { after, NextResponse } from "next/server";
import { runScanPipeline } from "@/engine/scan-runner";
import { getGitHubTokenForUser, getSessionUser } from "@/lib/auth";
import { isOriginAllowed } from "@/lib/cors";
import { getDb, getScanById, updateScanRecord } from "@/lib/db";

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  const { id } = await context.params;
  const scan = getScanById(id);
  if (!scan) {
    return NextResponse.json({ detail: "Scan not found" }, { status: 404 });
  }
  if (scan.userId !== user.id) {
    return NextResponse.json({ detail: "Forbidden" }, { status: 403 });
  }

  return NextResponse.json({ scan });
}

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  if (!isOriginAllowed(request)) {
    return NextResponse.json({ detail: "Origin not allowed" }, { status: 403 });
  }

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  const { id } = await context.params;
  const scan = getScanById(id);
  if (!scan) {
    return NextResponse.json({ detail: "Scan not found" }, { status: 404 });
  }
  if (scan.userId !== user.id) {
    return NextResponse.json({ detail: "Forbidden" }, { status: 403 });
  }

  const now = new Date().toISOString();
  updateScanRecord(id, {
    status: "queued",
    errorMessage: null,
    completedAt: null,
    durationMs: null,
    logs: [
      {
        timestamp: now,
        stage: "queued",
        level: "info",
        message: `Retrying scan for ${scan.repoFullName} (${scan.branch})...`,
      },
    ],
  });

  const token = user.mode === "oauth" ? getGitHubTokenForUser(user.id) : null;
  if (process.env.VERCEL) {
    after(async () => {
      await runScanPipeline({
        scanId: id,
        repoFullName: scan.repoFullName,
        branch: scan.branch,
        sourceMode: scan.sourceMode,
        token,
      });
    });
  } else {
    void runScanPipeline({
      scanId: id,
      repoFullName: scan.repoFullName,
      branch: scan.branch,
      sourceMode: scan.sourceMode,
      token,
    });
  }

  return NextResponse.json({ scan: getScanById(id) });
}

export async function DELETE(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  if (!isOriginAllowed(request)) {
    return NextResponse.json({ detail: "Origin not allowed" }, { status: 403 });
  }

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  const { id } = await context.params;
  const scan = getScanById(id);
  if (!scan) {
    return NextResponse.json({ detail: "Scan not found" }, { status: 404 });
  }
  if (scan.userId !== user.id) {
    return NextResponse.json({ detail: "Forbidden" }, { status: 403 });
  }

  getDb().prepare("DELETE FROM scans WHERE id = ? AND user_id = ?").run(id, user.id);
  return NextResponse.json({ ok: true });
}
