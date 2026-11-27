"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Container,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileCode2,
  FileText,
  KeyRound,
  Layers,
  Loader2,
  Pencil,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  XCircle,
} from "lucide-react";
import type { GeneratedConfigBundle, ScanRecord, ScanStage, SessionUser, Severity } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Button, GradeBadge, Panel, SeverityBadge } from "@/components/ui/primitives";
import { Navbar } from "@/components/layout/Navbar";

interface ScanWorkspaceClientProps {
  user: SessionUser;
  initialScan: ScanRecord;
  githubOAuthConfigured: boolean;
}

const PIPELINE_STAGES: Array<{ key: ScanStage; label: string }> = [
  { key: "fetching", label: "Fetching" },
  { key: "analyzing", label: "Analyzing" },
  { key: "scanning", label: "Scanning" },
  { key: "scoring", label: "Scoring" },
];

type WorkspaceTab = "vulns" | "secrets" | "remediation" | "studio" | "architecture";
type ConfigFileKey =
  | "dockerfile"
  | "dockerCompose"
  | "nginxConf"
  | "dockerignore"
  | "envExample"
  | "deploySh"
  | "readmeMd";

const CONFIG_TABS: Array<{ key: ConfigFileKey; filename: string }> = [
  { key: "dockerfile", filename: "Dockerfile" },
  { key: "dockerCompose", filename: "docker-compose.yml" },
  { key: "nginxConf", filename: "nginx.conf" },
  { key: "dockerignore", filename: ".dockerignore" },
  { key: "envExample", filename: ".env.example" },
  { key: "deploySh", filename: "deploy.sh" },
  { key: "readmeMd", filename: "README.md" },
];

function stageRank(stage: ScanStage): number {
  const order: Record<ScanStage, number> = {
    queued: 0,
    fetching: 1,
    analyzing: 2,
    scanning: 3,
    scoring: 4,
    completed: 5,
    failed: -1,
  };
  return order[stage];
}

export function ScanWorkspaceClient({
  user,
  initialScan,
  githubOAuthConfigured,
}: ScanWorkspaceClientProps) {
  const [scan, setScan] = useState<ScanRecord>(initialScan);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("vulns");
  const [activeConfigKey, setActiveConfigKey] = useState<ConfigFileKey>("dockerfile");
  const [expandedVulnIds, setExpandedVulnIds] = useState<Record<string, boolean>>({});
  const [vulnSeverityFilter, setVulnSeverityFilter] = useState<Severity | "ALL">("ALL");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [retrying, setRetrying] = useState(false);
  const [downloadingZip, setDownloadingZip] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [editingConfig, setEditingConfig] = useState(false);
  const [editedConfigs, setEditedConfigs] = useState<GeneratedConfigBundle | null>(null);
  const [showLogs, setShowLogs] = useState(
    initialScan.status !== "completed"
  );

  // Hydrate from sessionStorage when serverless cold-lambda served a recovery placeholder
  useEffect(() => {
    if (scan.status === "queued" && scan.logs.length === 0) {
      try {
        const cached = sessionStorage.getItem(`deploydock_scan_${scan.id}`);
        if (cached) {
          const parsed = JSON.parse(cached) as ScanRecord;
          setScan(parsed);
          setShowLogs(parsed.status !== "completed");
          return;
        }
      } catch {
        // ignore
      }
      // If opened directly in a new tab on a cold lambda without sessionStorage, run scan now
      void (async () => {
        const res = await fetch("/api/scans", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            repoFullName: scan.repoFullName,
            branch: scan.branch,
          }),
        });
        if (res.ok) {
          const data = (await res.json()) as { scan?: ScanRecord };
          if (data.scan) {
            setScan(data.scan);
            setShowLogs(data.scan.status !== "completed");
          }
        }
      })();
    }
  }, [scan.id, scan.status, scan.logs.length, scan.repoFullName, scan.branch]);

  // Persist completed scan in browser storage for seamless refresh & history on serverless hosts
  useEffect(() => {
    if (scan.status === "completed") {
      try {
        sessionStorage.setItem(`deploydock_scan_${scan.id}`, JSON.stringify(scan));
        const histKey = `deploydock_history_${user.id}`;
        const prev = JSON.parse(localStorage.getItem(histKey) || "[]") as ScanRecord[];
        const next = [scan, ...prev.filter((s) => s.id !== scan.id)].slice(0, 30);
        localStorage.setItem(histKey, JSON.stringify(next));
      } catch {
        // ignore
      }
    }
  }, [scan, user.id]);

  const isRunning = !["completed", "failed"].includes(scan.status) && scan.logs.length > 0;

  useEffect(() => {
    if (!isRunning) return;

    const es = new EventSource(`/api/scans/${scan.id}/stream`);
    es.onmessage = (evt) => {
      try {
        const updated = JSON.parse(evt.data) as ScanRecord;
        setScan(updated);
        if (updated.status === "completed" || updated.status === "failed") {
          es.close();
        }
      } catch {
        // ignore malformed heartbeat
      }
    };

    const poll = setInterval(async () => {
      try {
        const res = await fetch(`/api/scans/${scan.id}`);
        if (res.ok) {
          const data = (await res.json()) as { scan?: ScanRecord };
          if (data.scan) {
            setScan(data.scan);
            if (data.scan.status === "completed" || data.scan.status === "failed") {
              clearInterval(poll);
              es.close();
            }
          }
        }
      } catch {
        // transient network error
      }
    }, 2500);

    return () => {
      es.close();
      clearInterval(poll);
    };
  }, [isRunning, scan.id]);

  const handleRetry = async () => {
    setRetrying(true);
    try {
      const res = await fetch(`/api/scans/${scan.id}`, { method: "POST" });
      if (res.ok) {
        const data = (await res.json()) as { scan?: ScanRecord };
        if (data.scan) {
          setScan(data.scan);
          setShowLogs(true);
          return;
        }
      }
      // Fallback if cold serverless lambda lacks prior scan record: start fresh scan
      const fresh = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repoFullName: scan.repoFullName, branch: scan.branch }),
      });
      if (fresh.ok) {
        const data = (await fresh.json()) as { scan?: ScanRecord };
        if (data.scan) {
          setScan(data.scan);
          setShowLogs(data.scan.status !== "completed");
        }
      }
    } finally {
      setRetrying(false);
    }
  };

  const effectiveConfigs = editedConfigs || scan.configs;

  const handleDownloadZip = async () => {
    if (!effectiveConfigs) return;
    setDownloadingZip(true);
    try {
      const res = await fetch("/api/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repoFullName: scan.repoFullName,
          configs: effectiveConfigs,
        }),
      });
      if (!res.ok) {
        window.location.href = `/api/scans/${scan.id}/export`;
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const slug = scan.repoFullName.replace(/[^A-Za-z0-9_.-]+/g, "-");
      const a = document.createElement("a");
      a.href = url;
      a.download = `${slug}-deploydock.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } finally {
      setDownloadingZip(false);
    }
  };

  const handleDownloadPdf = async () => {
    if (!scan.scorecard) return;
    setDownloadingPdf(true);
    try {
      const res = await fetch("/api/report/pdf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scan }),
      });
      if (!res.ok) {
        window.location.href = `/api/report/${scan.id}/pdf`;
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const slug = scan.repoFullName.replace(/[^A-Za-z0-9_.-]+/g, "-");
      const a = document.createElement("a");
      a.href = url;
      a.download = `${slug}-security-scorecard.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } finally {
      setDownloadingPdf(false);
    }
  };

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      // clipboard blocked
    }
  };

  const filteredVulns = useMemo(() => {
    if (vulnSeverityFilter === "ALL") return scan.vulnerabilities;
    return scan.vulnerabilities.filter((v) => v.severity === vulnSeverityFilter);
  }, [scan.vulnerabilities, vulnSeverityFilter]);

  const score = scan.scorecard?.overallScore ?? 0;
  const circumference = 2 * Math.PI * 44;
  const dashOffset = circumference - (score / 100) * circumference;

  const activeConfigContent = effectiveConfigs ? effectiveConfigs[activeConfigKey] : "";
  const activeConfigFilename =
    CONFIG_TABS.find((t) => t.key === activeConfigKey)?.filename || "Dockerfile";

  const updateActiveConfig = (nextValue: string) => {
    const base = effectiveConfigs;
    if (!base) return;
    setEditedConfigs({ ...base, [activeConfigKey]: nextValue });
  };

  const renderHighlightedLine = (line: string) => {
    const trimmed = line.trimStart();
    if (!trimmed) return <span> </span>;
    if (trimmed.startsWith("#")) {
      return <span className="text-slate-500 italic">{line}</span>;
    }
    const dockerMatch = line.match(
      /^(\s*)(FROM|RUN|COPY|WORKDIR|USER|EXPOSE|CMD|ENTRYPOINT|ENV|ARG|HEALTHCHECK|AS)\b(.*)$/
    );
    if (dockerMatch) {
      return (
        <>
          <span>{dockerMatch[1]}</span>
          <span className="text-blue-400 font-semibold">{dockerMatch[2]}</span>
          <span className="text-slate-200">{dockerMatch[3]}</span>
        </>
      );
    }
    const kvMatch = line.match(/^(\s*)([A-Za-z0-9_.-]+)(\s*[:=]\s*)(.*)$/);
    if (kvMatch) {
      return (
        <>
          <span>{kvMatch[1]}</span>
          <span className="text-violet-300">{kvMatch[2]}</span>
          <span className="text-slate-500">{kvMatch[3]}</span>
          <span className="text-emerald-300">{kvMatch[4]}</span>
        </>
      );
    }
    const nginxMatch = line.match(/^(\s*)(server|location|upstream|listen|add_header|proxy_pass|limit_req_zone|limit_req|gzip)\b(.*)$/);
    if (nginxMatch) {
      return (
        <>
          <span>{nginxMatch[1]}</span>
          <span className="text-cyan-300">{nginxMatch[2]}</span>
          <span className="text-slate-200">{nginxMatch[3]}</span>
        </>
      );
    }
    return <span className="text-slate-200">{line}</span>;
  };

  return (
    <div className="min-h-screen bg-[#070B12] bg-atmosphere text-slate-100 flex flex-col">
      <Navbar user={user} githubOAuthConfigured={githubOAuthConfigured} />

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6 lg:px-8 space-y-6">
        {/* Breadcrumb & Top Actions */}
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <Link
              href="/dashboard"
              className="inline-flex items-center gap-1.5 font-mono text-xs text-slate-400 hover:text-blue-400"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to Repositories
            </Link>
            <div className="flex flex-wrap items-center gap-3">
              <h1 className="font-display text-2xl font-bold text-slate-50 sm:text-3xl">
                {scan.repoFullName}
              </h1>
              <span className="rounded-md border border-slate-700 bg-[#0D1420] px-2 py-0.5 font-mono text-xs text-slate-300">
                {scan.branch}
              </span>
              <span className="rounded-md border border-blue-500/20 bg-blue-500/10 px-2 py-0.5 font-mono text-xs uppercase text-blue-300">
                {scan.sourceMode}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setShowLogs((v) => !v)}
            >
              <Terminal className="h-4 w-4 text-blue-400" />
              <span>{showLogs ? "Hide Live Logs" : `View Logs (${scan.logs.length})`}</span>
            </Button>

            <Button
              variant="secondary"
              size="sm"
              onClick={handleRetry}
              disabled={retrying || isRunning}
            >
              <RefreshCw className={cn("h-4 w-4", (retrying || isRunning) && "animate-spin")} />
              <span>Re-scan</span>
            </Button>

            {scan.status === "completed" && scan.scorecard && (
              <Button variant="secondary" size="sm" onClick={handleDownloadPdf} disabled={downloadingPdf}>
                <FileText className="h-4 w-4 text-violet-400" />
                <span>{downloadingPdf ? "Generating PDF..." : "Export PDF Report"}</span>
              </Button>
            )}

            {scan.status === "completed" && effectiveConfigs && (
              <Button size="sm" onClick={handleDownloadZip} disabled={downloadingZip}>
                <Download className="h-4 w-4" />
                <span>{downloadingZip ? "Packaging ZIP..." : "Download Deployment ZIP"}</span>
              </Button>
            )}
          </div>
        </div>

        {/* Real-time Stage Stepper */}
        <Panel className="p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {isRunning ? (
                <Loader2 className="h-4 w-4 animate-spin text-blue-400" />
              ) : scan.status === "completed" ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              ) : (
                <XCircle className="h-4 w-4 text-rose-400" />
              )}
              <span className="font-mono text-xs uppercase tracking-wider text-slate-300">
                Pipeline Status: <strong className="text-white">{scan.status}</strong>
              </span>
            </div>
            {scan.durationMs != null && (
              <span className="font-mono text-xs text-slate-400 tabular-nums">
                Completed in {(scan.durationMs / 1000).toFixed(2)}s
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {PIPELINE_STAGES.map((st, idx) => {
              const currentRank = stageRank(scan.status);
              const myRank = idx + 1;
              const isDone = scan.status === "completed" || currentRank > myRank;
              const isCurrent = scan.status === st.key;
              return (
                <div
                  key={st.key}
                  className={cn(
                    "rounded-lg border px-3.5 py-2.5 flex items-center justify-between transition",
                    isDone
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                      : isCurrent
                        ? "border-blue-500/50 bg-blue-500/15 text-blue-200"
                        : "border-slate-800 bg-[#0A101B] text-slate-500"
                  )}
                >
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[11px]">0{idx + 1}</span>
                    <span className="text-xs font-semibold">{st.label}</span>
                  </div>
                  {isDone ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : isCurrent ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-blue-400" />
                  ) : null}
                </div>
              );
            })}
          </div>

          {scan.status === "failed" && (
            <div
              role="alert"
              className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="space-y-1">
                <p className="text-sm font-semibold text-rose-200">Scan failed</p>
                <p className="text-xs text-rose-300">{scan.errorMessage || "Unknown scanning error."}</p>
              </div>
              <Button variant="danger" size="sm" onClick={handleRetry} disabled={retrying}>
                Retry Scan
              </Button>
            </div>
          )}

          {showLogs && (
            <div className="rounded-lg border border-slate-800 bg-[#070B12] p-3.5 max-h-56 overflow-y-auto font-mono text-xs space-y-1.5">
              {scan.logs.map((entry, idx) => (
                <div key={idx} className="flex items-start gap-2.5 leading-relaxed">
                  <span className="text-slate-600 shrink-0 tabular-nums">
                    {new Date(entry.timestamp).toLocaleTimeString([], {
                      hour12: false,
                      hour: "2-digit",
                      minute: "2-digit",
                      second: "2-digit",
                    })}
                  </span>
                  <span
                    className={cn(
                      "uppercase shrink-0 w-20",
                      entry.level === "error"
                        ? "text-rose-400"
                        : entry.level === "warn"
                          ? "text-amber-400"
                          : entry.level === "success"
                            ? "text-emerald-400"
                            : "text-blue-400"
                    )}
                  >
                    [{entry.stage}]
                  </span>
                  <span className="text-slate-300 break-words">{entry.message}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>

        {/* Scorecard + Category Breakdown */}
        {scan.scorecard && scan.analysis && (
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
            {/* Radial Score Card */}
            <Panel className="lg:col-span-4 p-6 flex flex-col justify-between gap-5">
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-mono text-xs uppercase tracking-wider text-slate-400">
                    Security Score
                  </p>
                  <p className="mt-0.5 text-xs text-slate-500">
                    {scan.analysis.frameworkLabel} • {scan.analysis.primaryLanguage}
                  </p>
                </div>
                <GradeBadge grade={scan.scorecard.grade} size="lg" />
              </div>

              <div className="flex items-center gap-6 py-2">
                <div className="relative h-28 w-28 shrink-0">
                  <svg className="h-28 w-28 -rotate-90" viewBox="0 0 100 100">
                    <circle
                      cx="50"
                      cy="50"
                      r="44"
                      stroke="currentColor"
                      strokeWidth="8"
                      fill="transparent"
                      className="text-slate-800"
                    />
                    <circle
                      cx="50"
                      cy="50"
                      r="44"
                      stroke="currentColor"
                      strokeWidth="8"
                      fill="transparent"
                      strokeDasharray={circumference}
                      strokeDashoffset={dashOffset}
                      strokeLinecap="round"
                      className={cn(
                        score >= 85
                          ? "text-emerald-400"
                          : score >= 65
                            ? "text-blue-400"
                            : score >= 45
                              ? "text-amber-400"
                              : "text-rose-500"
                      )}
                    />
                  </svg>
                  <div className="absolute inset-0 flex flex-col items-center justify-center">
                    <span className="font-mono text-3xl font-bold text-slate-50 tabular-nums">
                      {score}
                    </span>
                    <span className="font-mono text-[10px] text-slate-500">/ 100</span>
                  </div>
                </div>

                <div className="space-y-2 text-xs font-mono">
                  <div className="flex items-center justify-between gap-4">
                    <span className="text-slate-400">Dependencies</span>
                    <span className="text-slate-100 tabular-nums">{scan.analysis.dependencies.length}</span>
                  </div>
                  <div className="flex items-center justify-between gap-4">
                    <span className="text-slate-400">CVEs Found</span>
                    <span className="text-amber-300 tabular-nums">{scan.vulnerabilities.length}</span>
                  </div>
                  <div className="flex items-center justify-between gap-4">
                    <span className="text-slate-400">Secrets</span>
                    <span className="text-rose-300 tabular-nums">{scan.secrets.length}</span>
                  </div>
                  <div className="flex items-center justify-between gap-4">
                    <span className="text-slate-400">Files Read</span>
                    <span className="text-slate-200 tabular-nums">{scan.analysis.filesScanned}</span>
                  </div>
                </div>
              </div>

              <p className="border-t border-slate-800/80 pt-3 text-[11px] leading-relaxed text-slate-400">
                {scan.scorecard.methodologySummary}
              </p>
            </Panel>

            {/* 5-Category Breakdown */}
            <Panel className="lg:col-span-8 p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-lg font-semibold text-slate-100">
                  Weighted Category Breakdown
                </h2>
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                  <span className="rounded bg-rose-500/15 px-2 py-0.5 text-rose-300 tabular-nums">
                    CRIT {scan.scorecard.vulnerabilityCounts.CRITICAL}
                  </span>
                  <span className="rounded bg-orange-500/15 px-2 py-0.5 text-orange-300 tabular-nums">
                    HIGH {scan.scorecard.vulnerabilityCounts.HIGH}
                  </span>
                  <span className="rounded bg-amber-500/15 px-2 py-0.5 text-amber-300 tabular-nums">
                    MED {scan.scorecard.vulnerabilityCounts.MEDIUM}
                  </span>
                  <span className="rounded bg-sky-500/15 px-2 py-0.5 text-sky-300 tabular-nums">
                    LOW {scan.scorecard.vulnerabilityCounts.LOW}
                  </span>
                </div>
              </div>

              <div className="space-y-3.5">
                {scan.scorecard.categories.map((cat) => (
                  <div key={cat.key} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-slate-200">{cat.label}</span>
                        <span className="font-mono text-[11px] text-slate-500">
                          ({cat.weight}% weight)
                        </span>
                      </div>
                      <span className="font-mono font-semibold text-slate-200 tabular-nums">
                        {cat.score}/100 ({cat.weightedContribution} pts)
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800/90">
                      <div
                        className={cn(
                          "h-full rounded-full transition-all duration-500",
                          cat.score >= 85
                            ? "bg-emerald-500"
                            : cat.score >= 60
                              ? "bg-blue-500"
                              : cat.score >= 40
                                ? "bg-amber-500"
                                : "bg-rose-500"
                        )}
                        style={{ width: `${cat.score}%` }}
                      />
                    </div>
                    {cat.deductions.length > 0 && (
                      <p className="font-mono text-[11px] text-slate-400">
                        {cat.deductions.slice(0, 2).join(" • ")}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </Panel>
          </div>
        )}

        {/* Workspace Deep-Dive Tabs */}
        {scan.status === "completed" && scan.analysis && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3" role="tablist">
              {[
                {
                  id: "vulns" as const,
                  label: `Vulnerabilities (${scan.vulnerabilities.length})`,
                  icon: ShieldAlert,
                },
                {
                  id: "secrets" as const,
                  label: `Secrets (${scan.secrets.length})`,
                  icon: KeyRound,
                },
                {
                  id: "remediation" as const,
                  label: `Remediation (${scan.remediations.length})`,
                  icon: Sparkles,
                },
                {
                  id: "studio" as const,
                  label: "Deployment Studio",
                  icon: Container,
                },
                {
                  id: "architecture" as const,
                  label: "Stack & Checks",
                  icon: Layers,
                },
              ].map((tab) => {
                const Icon = tab.icon;
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setActiveTab(tab.id)}
                    className={cn(
                      "inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition cursor-pointer",
                      active
                        ? "bg-blue-600 text-white"
                        : "border border-slate-800 bg-[#0D1420] text-slate-300 hover:border-slate-700 hover:text-white"
                    )}
                  >
                    <Icon className="h-4 w-4" strokeWidth={1.75} />
                    <span>{tab.label}</span>
                  </button>
                );
              })}
            </div>

            {/* Tab 1: Vulnerabilities */}
            {activeTab === "vulns" && (
              <Panel className="p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3 className="font-display text-base font-semibold text-slate-100">
                      OSV Dependency Vulnerability Findings
                    </h3>
                    <p className="text-xs text-slate-400">
                      Queried directly against Google OSV API ({scan.analysis.ecosystem}).
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const).map((sev) => (
                      <button
                        key={sev}
                        type="button"
                        onClick={() => setVulnSeverityFilter(sev)}
                        className={cn(
                          "rounded-md px-2.5 py-1 font-mono text-[11px] transition cursor-pointer",
                          vulnSeverityFilter === sev
                            ? "bg-blue-600 text-white"
                            : "border border-slate-800 bg-[#070B12] text-slate-400 hover:text-slate-200"
                        )}
                      >
                        {sev}
                      </button>
                    ))}
                  </div>
                </div>

                {filteredVulns.length === 0 ? (
                  <div className="rounded-xl border border-slate-800/80 bg-[#070B12] p-8 text-center">
                    <ShieldCheck className="mx-auto h-8 w-8 text-emerald-400" />
                    <p className="mt-2 text-sm font-medium text-slate-200">
                      {scan.vulnerabilities.length === 0
                        ? "Zero known dependency vulnerabilities reported by OSV."
                        : "No vulnerabilities match this severity filter."}
                    </p>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {filteredVulns.map((v) => {
                      const expanded = Boolean(expandedVulnIds[v.id]);
                      const cve = v.aliases.find((a) => a.startsWith("CVE-")) || v.osvId;
                      return (
                        <div
                          key={v.id}
                          className="rounded-xl border border-slate-800 bg-[#090E17] overflow-hidden"
                        >
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedVulnIds((prev) => ({ ...prev, [v.id]: !prev[v.id] }))
                            }
                            className="w-full px-4 py-3 text-left flex flex-wrap items-center justify-between gap-3 hover:bg-slate-800/30 cursor-pointer"
                          >
                            <div className="flex items-center gap-3 min-w-0">
                              {expanded ? (
                                <ChevronDown className="h-4 w-4 text-slate-400 shrink-0" />
                              ) : (
                                <ChevronRight className="h-4 w-4 text-slate-400 shrink-0" />
                              )}
                              <SeverityBadge severity={v.severity} />
                              <div className="min-w-0">
                                <p className="font-mono text-xs font-semibold text-slate-100 truncate">
                                  {v.packageName}@{v.installedVersion}{" "}
                                  <span className="text-blue-400">({cve})</span>
                                </p>
                                <p className="text-xs text-slate-400 truncate max-w-xl">
                                  {v.summary}
                                </p>
                              </div>
                            </div>

                            <div className="flex items-center gap-3 font-mono text-xs shrink-0">
                              {v.fixedVersion ? (
                                <span className="rounded bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 text-emerald-300">
                                  Fix: {v.fixedVersion}
                                </span>
                              ) : (
                                <span className="text-slate-500">No fixed version listed</span>
                              )}
                            </div>
                          </button>

                          {expanded && (
                            <div className="border-t border-slate-800/80 bg-[#070B12] px-4 py-3.5 text-xs space-y-2.5">
                              <div className="flex flex-wrap gap-4 font-mono text-[11px] text-slate-400">
                                <span>OSV ID: {v.osvId}</span>
                                {v.aliases.length > 0 && (
                                  <span>Aliases: {v.aliases.join(", ")}</span>
                                )}
                                <span>CVSS: {v.cvssScore != null ? v.cvssScore : "Unavailable"}</span>
                              </div>
                              <p className="text-slate-300 leading-relaxed whitespace-pre-wrap">
                                {v.details}
                              </p>
                              {v.referenceUrl && (
                                <a
                                  href={v.referenceUrl}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="inline-flex items-center gap-1 font-mono text-xs text-blue-400 hover:underline"
                                >
                                  View Advisory Reference
                                  <ExternalLink className="h-3 w-3" />
                                </a>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </Panel>
            )}

            {/* Tab 2: Secrets */}
            {activeTab === "secrets" && (
              <Panel className="p-5 space-y-4">
                <div>
                  <h3 className="font-display text-base font-semibold text-slate-100">
                    Exposed Secrets Audit (Redacted)
                  </h3>
                  <p className="text-xs text-slate-400">
                    Raw secret values are never persisted or transmitted to the browser.
                  </p>
                </div>

                {scan.secrets.length === 0 ? (
                  <div className="rounded-xl border border-slate-800/80 bg-[#070B12] p-8 text-center">
                    <ShieldCheck className="mx-auto h-8 w-8 text-emerald-400" />
                    <p className="mt-2 text-sm font-medium text-slate-200">
                      No exposed credentials or private keys detected in scanned files.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {scan.secrets.map((sec) => (
                      <div
                        key={sec.id}
                        className="rounded-xl border border-rose-500/20 bg-[#090E17] p-4 space-y-2.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2.5">
                            <SeverityBadge severity={sec.severity} />
                            <span className="font-display text-sm font-semibold text-slate-100">
                              {sec.category}
                            </span>
                            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                              Confidence: {sec.confidence}
                            </span>
                          </div>
                          <span className="font-mono text-xs text-blue-300">
                            {sec.filePath}:{sec.lineNumber}
                          </span>
                        </div>
                        <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-[#070B12] p-2.5 font-mono text-xs text-rose-200">
                          {sec.contextSnippet}
                        </pre>
                        <p className="text-xs text-slate-300">{sec.recommendation}</p>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
            )}

            {/* Tab 3: Remediation */}
            {activeTab === "remediation" && (
              <Panel className="p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="font-display text-base font-semibold text-slate-100">
                      Actionable Remediation Plan
                    </h3>
                    <p className="text-xs text-slate-400">
                      Grounded in actual findings from this scan. Apply fixes locally and re-scan to verify.
                    </p>
                  </div>
                </div>

                {scan.remediations.length === 0 ? (
                  <div className="rounded-xl border border-slate-800/80 bg-[#070B12] p-8 text-center">
                    <CheckCircle2 className="mx-auto h-8 w-8 text-emerald-400" />
                    <p className="mt-2 text-sm text-slate-200">
                      No critical or pending remediations generated for this repository.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {scan.remediations.map((rem) => (
                      <div
                        key={rem.id}
                        className="rounded-xl border border-slate-800 bg-[#090E17] p-4 space-y-2.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2.5">
                            <SeverityBadge severity={rem.severity} />
                            <h4 className="font-display text-sm font-semibold text-slate-100">
                              {rem.title}
                            </h4>
                          </div>
                          <span className="rounded border border-violet-500/25 bg-violet-500/10 px-2 py-0.5 font-mono text-[10px] uppercase text-violet-300">
                            {rem.source}
                          </span>
                        </div>
                        <p className="text-xs text-slate-300 leading-relaxed">{rem.explanation}</p>
                        <p className="text-xs text-amber-200/90">
                          <strong>Impact:</strong> {rem.impact}
                        </p>
                        <p className="text-xs text-emerald-200/90">
                          <strong>Recommended Fix:</strong> {rem.recommendedFix}
                        </p>
                        {rem.upgradeCommand && (
                          <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#070B12] px-3 py-2 font-mono text-xs text-blue-300">
                            <code className="truncate">{rem.upgradeCommand}</code>
                            <button
                              type="button"
                              onClick={() => copyText(rem.id, rem.upgradeCommand!)}
                              className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-white shrink-0 cursor-pointer"
                            >
                              {copiedKey === rem.id ? (
                                <>
                                  <Check className="h-3.5 w-3.5 text-emerald-400" /> Copied
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3.5 w-3.5" /> Copy
                                </>
                              )}
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
            )}

            {/* Tab 4: Deployment Studio */}
            {activeTab === "studio" && effectiveConfigs && (
              <Panel className="p-5 space-y-4">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <h3 className="font-display text-base font-semibold text-slate-100">
                      Deployment Configuration Studio
                    </h3>
                    <p className="text-xs text-slate-400">
                      Tailored for {scan.analysis.frameworkLabel} (port {scan.analysis.port}, non-root runtime).
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => setEditingConfig((v) => !v)}
                    >
                      {editingConfig ? (
                        <>
                          <Eye className="h-3.5 w-3.5" />
                          <span>Preview</span>
                        </>
                      ) : (
                        <>
                          <Pencil className="h-3.5 w-3.5" />
                          <span>Edit Config</span>
                        </>
                      )}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => copyText(`cfg-${activeConfigKey}`, activeConfigContent)}
                    >
                      {copiedKey === `cfg-${activeConfigKey}` ? (
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      <span>
                        {copiedKey === `cfg-${activeConfigKey}` ? "Copied!" : `Copy ${activeConfigFilename}`}
                      </span>
                    </Button>
                    <Button size="sm" onClick={handleDownloadZip} disabled={downloadingZip}>
                      <Download className="h-3.5 w-3.5" />
                      <span>{downloadingZip ? "Packaging..." : "Download ZIP"}</span>
                    </Button>
                  </div>
                </div>

                {/* File switcher */}
                <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-3">
                  {CONFIG_TABS.map((t) => (
                    <button
                      key={t.key}
                      type="button"
                      onClick={() => setActiveConfigKey(t.key)}
                      className={cn(
                        "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 font-mono text-xs transition cursor-pointer",
                        activeConfigKey === t.key
                          ? "bg-blue-500/15 text-blue-300 border border-blue-500/30"
                          : "bg-[#070B12] text-slate-400 border border-slate-800 hover:text-slate-200"
                      )}
                    >
                      <FileCode2 className="h-3.5 w-3.5" />
                      {t.filename}
                    </button>
                  ))}
                </div>

                {/* Syntax-highlighted Code viewer or In-Browser Editor */}
                {editingConfig ? (
                  <textarea
                    aria-label={`Edit ${activeConfigFilename}`}
                    value={activeConfigContent}
                    onChange={(e) => updateActiveConfig(e.target.value)}
                    spellCheck={false}
                    className="min-h-[340px] w-full rounded-xl border border-blue-500/40 bg-[#070B12] p-4 font-mono text-xs leading-relaxed text-slate-100 focus:outline-none focus:ring-1 focus:ring-blue-500"
                  />
                ) : (
                  <div className="rounded-xl border border-slate-800 bg-[#070B12] overflow-x-auto">
                    <div className="p-4 font-mono text-xs leading-relaxed">
                      {activeConfigContent.split("\n").map((line, i) => (
                        <div key={i} className="flex gap-4 hover:bg-slate-800/30 px-1 rounded">
                          <span className="w-7 select-none text-right text-slate-600 tabular-nums shrink-0">
                            {i + 1}
                          </span>
                          <span className="whitespace-pre">{renderHighlightedLine(line)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Validation Notes */}
                <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3.5 space-y-1.5">
                  <p className="font-mono text-[11px] uppercase tracking-wider text-emerald-300">
                    Configuration Validation Checks
                  </p>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {effectiveConfigs.validationNotes.map((note, idx) => (
                      <p key={idx} className="flex items-center gap-2 text-xs text-slate-300">
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
                        <span>{note}</span>
                      </p>
                    ))}
                  </div>
                </div>
              </Panel>
            )}

            {/* Tab 5: Stack & Checks */}
            {activeTab === "architecture" && scan.scorecard && (
              <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                <Panel className="p-5 space-y-4">
                  <h3 className="font-display text-base font-semibold text-slate-100">
                    Repository Analysis Metadata
                  </h3>
                  <dl className="grid grid-cols-2 gap-3 text-xs">
                    <div className="rounded-lg border border-slate-800 bg-[#070B12] p-3">
                      <dt className="font-mono text-[10px] uppercase text-slate-500">Framework</dt>
                      <dd className="mt-1 font-medium text-slate-100">{scan.analysis.frameworkLabel}</dd>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-[#070B12] p-3">
                      <dt className="font-mono text-[10px] uppercase text-slate-500">Package Manager</dt>
                      <dd className="mt-1 font-medium text-slate-100">{scan.analysis.packageManager}</dd>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-[#070B12] p-3">
                      <dt className="font-mono text-[10px] uppercase text-slate-500">Manifests</dt>
                      <dd className="mt-1 font-mono text-slate-200 truncate">
                        {scan.analysis.dependencyFiles.join(", ") || "None"}
                      </dd>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-[#070B12] p-3">
                      <dt className="font-mono text-[10px] uppercase text-slate-500">Database Hints</dt>
                      <dd className="mt-1 font-mono text-slate-200">
                        {scan.analysis.databaseHints.join(", ") || "Stateless"}
                      </dd>
                    </div>
                  </dl>

                  <div>
                    <p className="font-mono text-xs text-slate-400 mb-2">
                      Parsed Dependencies ({scan.analysis.dependencies.length})
                    </p>
                    <div className="max-h-56 overflow-y-auto rounded-lg border border-slate-800 bg-[#070B12] p-3 flex flex-wrap gap-1.5">
                      {scan.analysis.dependencies.length === 0 ? (
                        <span className="text-xs text-slate-500">No dependencies extracted.</span>
                      ) : (
                        scan.analysis.dependencies.map((d) => (
                          <span
                            key={`${d.ecosystem}-${d.name}-${d.version}`}
                            className="rounded border border-slate-800 bg-[#0D1420] px-2 py-0.5 font-mono text-[11px] text-slate-300"
                          >
                            {d.name}@{d.version}
                          </span>
                        ))
                      )}
                    </div>
                  </div>
                </Panel>

                <Panel className="p-5 space-y-3">
                  <h3 className="font-display text-base font-semibold text-slate-100">
                    Configuration &amp; Hygiene Checks
                  </h3>
                  <div className="space-y-2.5">
                    {scan.scorecard.checks.map((chk) => (
                      <div
                        key={chk.id}
                        className="rounded-lg border border-slate-800 bg-[#070B12] p-3 flex items-start justify-between gap-3"
                      >
                        <div className="flex items-start gap-2.5">
                          {chk.passed ? (
                            <CheckCircle2 className="h-4 w-4 text-emerald-400 mt-0.5 shrink-0" />
                          ) : (
                            <AlertTriangle className="h-4 w-4 text-amber-400 mt-0.5 shrink-0" />
                          )}
                          <div>
                            <p className="text-xs font-semibold text-slate-100">{chk.label}</p>
                            <p className="mt-0.5 text-xs text-slate-400">{chk.detail}</p>
                          </div>
                        </div>
                        <span className="font-mono text-xs text-slate-300 shrink-0 tabular-nums">
                          {chk.pointsEarned}/{chk.maxPoints}
                        </span>
                      </div>
                    ))}
                  </div>
                </Panel>
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}
