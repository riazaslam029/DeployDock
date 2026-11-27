import { redirect } from "next/navigation";
import { getSessionUser } from "@/lib/auth";
import { getEnvConfig } from "@/lib/config";
import { listScansByUser } from "@/lib/db";
import { ScanHistoryClient } from "@/components/scan/ScanHistoryClient";

export const dynamic = "force-dynamic";

export default async function ScansPage() {
  const user = await getSessionUser();
  if (!user) {
    redirect("/dashboard");
  }

  const scans = listScansByUser(user.id, 40);
  const { githubOAuthConfigured } = getEnvConfig();

  return (
    <ScanHistoryClient
      user={user}
      initialScans={scans}
      githubOAuthConfigured={githubOAuthConfigured}
    />
  );
}
