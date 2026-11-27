import { notFound, redirect } from "next/navigation";
import { getSessionUser } from "@/lib/auth";
import { getEnvConfig } from "@/lib/config";
import { getScanById } from "@/lib/db";
import type { ScanRecord } from "@/lib/types";
import { ScanWorkspaceClient } from "@/components/scan/ScanWorkspaceClient";

export const dynamic = "force-dynamic";

export default async function ScanDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ repo?: string; branch?: string; mode?: string }>;
}) {
  const user = await getSessionUser();
  if (!user) {
    redirect("/dashboard");
  }

  const { id } = await params;
  const sp = await searchParams;
  let scan = getScanById(id);

  if (scan && scan.userId !== user.id) {
    notFound();
  }

  // On stateless serverless platforms (e.g. Vercel /tmp), a different lambda instance
  // may serve the page route. Allow clean client hydration / recovery when ?repo= is passed.
  if (!scan && sp.repo && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(sp.repo)) {
    const mode = sp.mode === "oauth" || sp.mode === "demo" ? sp.mode : "public";
    scan = {
      id,
      userId: user.id,
      repoFullName: sp.repo,
      repoUrl: `https://github.com/${sp.repo}`,
      branch: sp.branch || "main",
      sourceMode: mode,
      status: "queued",
      durationMs: null,
      errorMessage: null,
      analysis: null,
      vulnerabilities: [],
      secrets: [],
      scorecard: null,
      remediations: [],
      configs: null,
      logs: [],
      createdAt: new Date().toISOString(),
      completedAt: null,
    } satisfies ScanRecord;
  }

  if (!scan) {
    notFound();
  }

  const { githubOAuthConfigured } = getEnvConfig();

  return (
    <ScanWorkspaceClient
      user={user}
      initialScan={scan}
      githubOAuthConfigured={githubOAuthConfigured}
    />
  );
}
