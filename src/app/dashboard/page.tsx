import Link from "next/link";
import { Github, ShieldCheck } from "lucide-react";
import { getSessionUser } from "@/lib/auth";
import { getEnvConfig } from "@/lib/config";
import { DashboardClient } from "@/components/dashboard/DashboardClient";
import { Navbar } from "@/components/layout/Navbar";
import { DemoSignInButton } from "@/components/dashboard/DemoSignInButton";

export const dynamic = "force-dynamic";

export default async function DashboardPage() {
  const user = await getSessionUser();
  const { githubOAuthConfigured } = getEnvConfig();

  if (!user) {
    return (
      <div className="min-h-screen bg-[#070B12] bg-atmosphere text-slate-100 flex flex-col">
        <Navbar user={null} githubOAuthConfigured={githubOAuthConfigured} />
        <main className="flex-1 flex items-center justify-center px-4 py-16">
          <div className="max-w-md w-full rounded-2xl border border-slate-800 bg-[#0D1420] p-8 text-center space-y-5">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-blue-500/25 bg-blue-500/10 text-blue-400">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div>
              <h1 className="font-display text-2xl font-bold text-slate-100">
                Sign in to DeployDock
              </h1>
              <p className="mt-2 text-sm text-slate-400">
                Connect your GitHub account to browse private and public repositories, or launch the interactive Demo Workspace to scan sample &amp; public repos immediately.
              </p>
            </div>
            <div className="space-y-3 pt-1">
              {githubOAuthConfigured && (
                <a
                  href="/api/auth/github"
                  className="flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-500"
                >
                  <Github className="h-4 w-4" />
                  Login with GitHub
                </a>
              )}
              <DemoSignInButton primary={!githubOAuthConfigured} />
              <Link href="/" className="block text-xs text-slate-500 hover:text-slate-300 pt-1">
                Return to Landing Page
              </Link>
            </div>
          </div>
        </main>
      </div>
    );
  }

  return <DashboardClient user={user} githubOAuthConfigured={githubOAuthConfigured} />;
}
