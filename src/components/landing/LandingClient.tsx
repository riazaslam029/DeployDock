"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { motion } from "framer-motion";
import {
  ArrowRight,
  CheckCircle2,
  Container,
  FileCode2,
  GitBranch,
  Github,
  KeyRound,
  Lock,
  PackageCheck,
  ShieldCheck,
  Sparkles,
  Terminal,
  Zap,
} from "lucide-react";
import type { SessionUser } from "@/lib/types";
import { Button, Panel } from "@/components/ui/primitives";
import { Navbar } from "@/components/layout/Navbar";

interface LandingClientProps {
  user: SessionUser | null;
  githubOAuthConfigured: boolean;
  aiConfigured: boolean;
  authError?: string | null;
}

const CAPABILITIES = [
  {
    icon: PackageCheck,
    title: "OSV Dependency Auditing",
    desc: "Batch-queries Google's OSV database across npm, PyPI, Go, Maven, and Packagist manifests to surface real CVEs and fixed versions.",
  },
  {
    icon: KeyRound,
    title: "Context-Aware Secrets Scanner",
    desc: "Detects AWS keys, GitHub tokens, private keys, JWT secrets, and database URIs with confidence levels and strict redaction.",
  },
  {
    icon: ShieldCheck,
    title: "Weighted Security Scorecard",
    desc: "Deterministic 0–100 score across Dependencies (35%), Secrets (25%), Config (20%), Docker (10%), and Best Practices (10%).",
  },
  {
    icon: Sparkles,
    title: "Grounded Remediation Engine",
    desc: "Translates actual scan advisories into exact upgrade commands, impact briefs, and credential rotation playbooks.",
  },
  {
    icon: Container,
    title: "Framework-Aware Docker Studio",
    desc: "Tailors multi-stage non-root Dockerfiles, docker-compose.yml, Nginx reverse proxies, and .dockerignore to your detected stack.",
  },
  {
    icon: FileCode2,
    title: "SHA-256 Verified ZIP Export",
    desc: "Packages production-ready deployment artifacts with a generated README and deploy.sh—verified before download.",
  },
];

const PIPELINE_STEPS = [
  { step: "01", title: "Connect Repository", detail: "Authenticate with GitHub OAuth 2.0 or inspect any public GitHub URL in volatile memory." },
  { step: "02", title: "Analyze & Parse", detail: "Identify framework, runtime, lockfiles, database dependencies, and existing container specs." },
  { step: "03", title: "Scan & Score", detail: "Run live OSV CVE lookups and secrets detection, then compute your transparent 0–100 score." },
  { step: "04", title: "Ship Hardened Stack", detail: "Preview remediation steps and download a verified ZIP with Dockerfile, Compose, and Nginx." },
];

export function LandingClient({
  user,
  githubOAuthConfigured,
  aiConfigured,
  authError,
}: LandingClientProps) {
  const router = useRouter();
  const [demoLoading, setDemoLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(
    authError === "oauth_not_configured"
      ? "GitHub OAuth credentials are not set in this environment. Use Interactive Demo Workspace or scan any public GitHub repository."
      : authError
        ? `Authentication error (${authError}). Please try again.`
        : null
  );

  const startDemoMode = async () => {
    setDemoLoading(true);
    setErrorMsg(null);
    try {
      const res = await fetch("/api/auth/demo", { method: "POST" });
      if (!res.ok) throw new Error("Failed to start demo session");
      router.push("/dashboard");
      router.refresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Could not initialize workspace");
    } finally {
      setDemoLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070B12] bg-atmosphere text-slate-100 flex flex-col">
      <Navbar user={user} githubOAuthConfigured={githubOAuthConfigured} />

      <main className="flex-1">
        {/* Hero */}
        <section className="relative border-b border-slate-800/80 bg-grid-pattern">
          <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8 lg:py-24">
            {errorMsg && (
              <div
                role="alert"
                className="mb-8 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200 flex items-center justify-between gap-4"
              >
                <span>{errorMsg}</span>
                <button
                  type="button"
                  onClick={() => setErrorMsg(null)}
                  className="font-mono text-xs uppercase text-amber-300 hover:text-amber-100"
                >
                  Dismiss
                </button>
              </div>
            )}

            <div className="grid grid-cols-1 gap-12 lg:grid-cols-12 lg:items-center">
              <motion.div
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
                className="lg:col-span-7 space-y-6"
              >
                <div className="inline-flex items-center gap-2 rounded-full border border-blue-500/25 bg-blue-500/10 px-3 py-1 font-mono text-xs text-blue-300">
                  <Lock className="h-3.5 w-3.5" strokeWidth={1.75} />
                  <span>OSV CVE Intelligence • Zero Source Persistence</span>
                </div>

                <h1 className="font-display text-4xl font-bold tracking-tight text-slate-50 sm:text-5xl lg:text-[3.5rem] lg:leading-[1.08]">
                  From Repository to Deployment —{" "}
                  <span className="text-blue-400">Secured, Scored &amp; Shipped.</span>
                </h1>

                <p className="max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
                  DeployDock connects to your GitHub repositories, audits dependencies against Google&apos;s OSV
                  database, redacts exposed credentials, computes a deterministic 100-point security score, and
                  generates framework-tuned Docker, Compose, and Nginx configurations ready to ship.
                </p>

                <div className="flex flex-wrap items-center gap-3 pt-2">
                  {user ? (
                    <Button size="lg" onClick={() => router.push("/dashboard")}>
                      <span>Open Repository Dashboard</span>
                      <ArrowRight className="h-4 w-4" strokeWidth={1.75} />
                    </Button>
                  ) : (
                    <>
                      {githubOAuthConfigured ? (
                        <a
                          href="/api/auth/github"
                          className="inline-flex min-h-[46px] items-center gap-2.5 rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm shadow-blue-950/50 transition hover:bg-blue-500"
                        >
                          <Github className="h-4 w-4" strokeWidth={1.75} />
                          <span>Login with GitHub</span>
                        </a>
                      ) : (
                        <Button size="lg" onClick={startDemoMode} disabled={demoLoading}>
                          <Github className="h-4 w-4" strokeWidth={1.75} />
                          <span>
                            {demoLoading ? "Starting Workspace..." : "Launch Demo & Public Repo Scanner"}
                          </span>
                          <ArrowRight className="h-4 w-4" strokeWidth={1.75} />
                        </Button>
                      )}

                      {githubOAuthConfigured && (
                        <Button
                          variant="secondary"
                          size="lg"
                          onClick={startDemoMode}
                          disabled={demoLoading}
                        >
                          <Zap className="h-4 w-4 text-violet-400" strokeWidth={1.75} />
                          <span>{demoLoading ? "Starting..." : "Try Demo Workspace"}</span>
                        </Button>
                      )}
                    </>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-x-6 gap-y-2 pt-2 text-xs font-mono text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                    npm, PyPI, Go, Maven, Packagist
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                    Non-root multi-stage Dockerfiles
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                    {aiConfigured ? "AI + Rule-Based Remediation" : "Rule-Based Remediation Engine"}
                  </span>
                </div>
              </motion.div>

              {/* Authentic Product Preview Terminal + Scorecard */}
              <motion.div
                initial={{ opacity: 0, y: 16 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.4, delay: 0.08, ease: [0.22, 1, 0.36, 1] }}
                className="lg:col-span-5"
              >
                <Panel className="overflow-hidden border-slate-800 bg-[#0A101B]">
                  <div className="flex items-center justify-between border-b border-slate-800 bg-[#0D1420] px-4 py-3">
                    <div className="flex items-center gap-2">
                      <Terminal className="h-4 w-4 text-blue-400" strokeWidth={1.75} />
                      <span className="font-mono text-xs text-slate-300">
                        deploydock-pipeline.log
                      </span>
                    </div>
                    <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                      LIVE TELEMETRY
                    </span>
                  </div>

                  <div className="p-4 space-y-3 font-mono text-xs">
                    <div className="flex items-center justify-between text-slate-400">
                      <span className="flex items-center gap-2">
                        <GitBranch className="h-3.5 w-3.5 text-blue-400" />
                        repo: nimbus-commerce-web
                      </span>
                      <span className="text-slate-500">Next.js 14</span>
                    </div>

                    <div className="rounded-lg border border-slate-800/80 bg-[#070B12] p-3 space-y-1.5 text-[11px] leading-relaxed">
                      <p className="text-slate-400">
                        <span className="text-blue-400">[FETCH]</span> 5 manifests read in volatile memory
                      </p>
                      <p className="text-slate-400">
                        <span className="text-blue-400">[ANALYZE]</span> Ecosystem: npm • Port: 3000 • DB: postgres
                      </p>
                      <p className="text-amber-300">
                        <span className="text-amber-400">[OSV]</span> CVE advisories matched across axios, lodash
                      </p>
                      <p className="text-rose-300">
                        <span className="text-rose-400">[SECRETS]</span> AKIA***REDACTED***PLE flagged &amp; masked
                      </p>
                      <p className="text-emerald-300">
                        <span className="text-emerald-400">[STUDIO]</span> Hardened multi-stage Dockerfile + Nginx ready
                      </p>
                    </div>

                    <div className="grid grid-cols-3 gap-2 pt-1">
                      <div className="rounded-lg border border-slate-800 bg-[#0D1420] p-2.5">
                        <p className="text-[10px] uppercase text-slate-500">Weights</p>
                        <p className="mt-0.5 text-sm font-semibold text-slate-100 tabular-nums">35/25/20</p>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-[#0D1420] p-2.5">
                        <p className="text-[10px] uppercase text-slate-500">Output</p>
                        <p className="mt-0.5 text-sm font-semibold text-blue-400">7 Artifacts</p>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-[#0D1420] p-2.5">
                        <p className="text-[10px] uppercase text-slate-500">Export</p>
                        <p className="mt-0.5 text-sm font-semibold text-emerald-400">SHA-256 ZIP</p>
                      </div>
                    </div>
                  </div>
                </Panel>
              </motion.div>
            </div>
          </div>
        </section>

        {/* How it works */}
        <section className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
          <div className="mb-10 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
            <div>
              <p className="font-mono text-xs uppercase tracking-widest text-blue-400">
                Deterministic Pipeline
              </p>
              <h2 className="mt-1 font-display text-2xl font-bold text-slate-100 sm:text-3xl">
                Four stages from source tree to verified container bundle
              </h2>
            </div>
            <p className="max-w-md text-sm text-slate-400">
              No repository code is ever executed or written to disk during analysis.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
            {PIPELINE_STEPS.map((item) => (
              <Panel key={item.step} className="p-5 flex flex-col justify-between">
                <div>
                  <span className="font-mono text-xs font-semibold text-blue-400">{item.step}</span>
                  <h3 className="mt-2 font-display text-lg font-semibold text-slate-100">
                    {item.title}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-slate-400">{item.detail}</p>
                </div>
              </Panel>
            ))}
          </div>
        </section>

        {/* Capabilities */}
        <section className="border-t border-slate-800/80 bg-[#090E17]">
          <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
            <div className="mb-10">
              <p className="font-mono text-xs uppercase tracking-widest text-violet-400">
                Security &amp; DevOps Core
              </p>
              <h2 className="mt-1 font-display text-2xl font-bold text-slate-100 sm:text-3xl">
                Built for real AppSec triage and container hardening
              </h2>
            </div>

            <div className="grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3">
              {CAPABILITIES.map((cap) => {
                const Icon = cap.icon;
                return (
                  <Panel key={cap.title} className="p-6 transition hover:border-slate-700">
                    <div className="mb-4 inline-flex h-10 w-10 items-center justify-center rounded-lg border border-blue-500/20 bg-blue-500/10 text-blue-400">
                      <Icon className="h-5 w-5" strokeWidth={1.75} />
                    </div>
                    <h3 className="font-display text-base font-semibold text-slate-100">
                      {cap.title}
                    </h3>
                    <p className="mt-2 text-sm leading-relaxed text-slate-400">{cap.desc}</p>
                  </Panel>
                );
              })}
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 bg-[#070B12]">
        <div className="mx-auto flex max-w-7xl flex-col gap-4 px-4 py-8 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-blue-400" />
            <span className="font-display font-semibold text-slate-300">DeployDock</span>
            <span>— Secured, Scored &amp; Shipped.</span>
          </div>
          <div className="flex items-center gap-5 font-mono">
            <span>OSV API Powered</span>
            <span>AES-256-GCM Token Vault</span>
            <a href="/api/health" className="text-slate-400 hover:text-slate-200">
              System Health
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
