import { notFound, redirect } from "next/navigation";
import { getSessionUser } from "@/lib/auth";
import { getEnvConfig } from "@/lib/config";
import { getScanById } from "@/lib/db";
import { ScanWorkspaceClient } from "@/components/scan/ScanWorkspaceClient";

export const dynamic = "force-dynamic";

export default async function ScanDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const user = await getSessionUser();
  if (!user) {
    redirect("/dashboard");
  }

  const { id } = await params;
  const scan = getScanById(id);
  if (!scan || scan.userId !== user.id) {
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
