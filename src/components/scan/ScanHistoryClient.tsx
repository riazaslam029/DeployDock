"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowUpRight, History, Minus, Trash2, TrendingDown, TrendingUp } from "lucide-react";
import type { ScanRecord, SessionUser } from "@/lib/types";
import { formatRelativeTime } from "@/lib/utils";
import { Button, GradeBadge, Panel } from "@/components/ui/primitives";
import { Navbar } from "@/components/layout/Navbar";

interface ScanHistoryClientProps {
  user: SessionUser;
  initialScans: ScanRecord[];
  githubOAuthConfigured: boolean;
}

export function ScanHistoryClient({
  user,
  initialScans,
  githubOAuthConfigured,
}: ScanHistoryClientProps) {
  const [scans, setScans] = useState<ScanRecord[]>(initialScans);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  useEffect(() => {
    try {
      const histKey = `deploydock_history_${user.id}`;
      const local = JSON.parse(localStorage.getItem(histKey) || "[]") as ScanRecord[];
      if (local.length > 0) {
        const mergedMap = new Map<string, ScanRecord>();
        for (const s of [...initialScans, ...local]) {
          if (!mergedMap.has(s.id)) mergedMap.set(s.id, s);
        }
        const merged = Array.from(mergedMap.values()).sort(
          (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
        );
        setScans(merged);
      }
    } catch {
      // ignore
    }
  }, [initialScans, user.id]);

  const handleDelete = async (id: string) => {
    setDeletingId(id);
    try {
      await fetch(`/api/scans/${id}`, { method: "DELETE" });
      setScans((prev) => prev.filter((s) => s.id !== id));
      try {
        const histKey = `deploydock_history_${user.id}`;
        const local = JSON.parse(localStorage.getItem(histKey) || "[]") as ScanRecord[];
        localStorage.setItem(histKey, JSON.stringify(local.filter((s) => s.id !== id)));
      } catch {
        // ignore
      }
    } finally {
      setDeletingId(null);
    }
  };

  // Compute score delta vs immediately prior completed scan for same repo
  const getPreviousScoreDelta = (scan: ScanRecord, index: number): number | null => {
    if (scan.scorecard == null) return null;
    for (let i = index + 1; i < scans.length; i += 1) {
      const older = scans[i];
      if (older.repoFullName === scan.repoFullName && older.scorecard != null) {
        return scan.scorecard.overallScore - older.scorecard.overallScore;
      }
    }
    return null;
  };

  return (
    <div className="min-h-screen bg-[#070B12] bg-atmosphere text-slate-100 flex flex-col">
      <Navbar user={user} githubOAuthConfigured={githubOAuthConfigured} />

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6 lg:px-8 space-y-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <p className="font-mono text-xs uppercase tracking-widest text-blue-400">
              Audit Ledger
            </p>
            <h1 className="mt-1 font-display text-2xl font-bold text-slate-50 sm:text-3xl">
              Scan History &amp; Score Trends
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Compare historical security scores, CVE findings, and generated deployment packages across runs.
            </p>
          </div>
          <Link
            href="/dashboard"
            className="inline-flex min-h-[38px] items-center justify-center rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500"
          >
            New Repository Scan
          </Link>
        </div>

        {scans.length === 0 ? (
          <Panel className="p-12 text-center space-y-3">
            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-slate-700 bg-slate-900 text-slate-400">
              <History className="h-5 w-5" />
            </div>
            <h2 className="font-display text-lg font-semibold text-slate-200">No scans recorded yet</h2>
            <p className="text-sm text-slate-400">
              Run your first repository scan from the dashboard to populate your security ledger.
            </p>
            <div className="pt-2">
              <Link
                href="/dashboard"
                className="inline-flex min-h-[40px] items-center rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500"
              >
                Go to Repositories
              </Link>
            </div>
          </Panel>
        ) : (
          <Panel className="overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0A101B] font-mono text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="px-4 py-3">Repository</th>
                    <th className="px-4 py-3">Stack</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3 text-right">Score</th>
                    <th className="px-4 py-3 text-right">Delta</th>
                    <th className="px-4 py-3 text-right">Findings</th>
                    <th className="px-4 py-3">Scanned</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-sm">
                  {scans.map((scan, idx) => {
                    const delta = getPreviousScoreDelta(scan, idx);
                    return (
                      <tr key={scan.id} className="hover:bg-slate-800/25 transition">
                        <td className="px-4 py-3.5">
                          <Link
                            href={`/scans/${scan.id}?repo=${encodeURIComponent(scan.repoFullName)}&branch=${encodeURIComponent(scan.branch)}`}
                            className="font-medium text-slate-100 hover:text-blue-400"
                          >
                            {scan.repoFullName}
                          </Link>
                          <p className="font-mono text-[11px] text-slate-500">
                            {scan.branch} • {scan.sourceMode}
                          </p>
                        </td>
                        <td className="px-4 py-3.5 text-xs text-slate-300">
                          {scan.analysis ? scan.analysis.frameworkLabel : "—"}
                        </td>
                        <td className="px-4 py-3.5">
                          <span
                            className={`inline-flex items-center rounded-md px-2 py-0.5 font-mono text-[11px] uppercase ${
                              scan.status === "completed"
                                ? "bg-emerald-500/10 text-emerald-300 border border-emerald-500/20"
                                : scan.status === "failed"
                                  ? "bg-rose-500/10 text-rose-300 border border-rose-500/20"
                                  : "bg-blue-500/10 text-blue-300 border border-blue-500/20"
                            }`}
                          >
                            {scan.status}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          {scan.scorecard ? (
                            <div className="inline-flex items-center gap-2">
                              <span className="font-mono font-semibold text-slate-100 tabular-nums">
                                {scan.scorecard.overallScore}/100
                              </span>
                              <GradeBadge grade={scan.scorecard.grade} size="sm" />
                            </div>
                          ) : (
                            <span className="font-mono text-xs text-slate-500">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3.5 text-right font-mono text-xs tabular-nums">
                          {delta === null ? (
                            <span className="text-slate-600">—</span>
                          ) : delta > 0 ? (
                            <span className="inline-flex items-center gap-1 text-emerald-400">
                              <TrendingUp className="h-3.5 w-3.5" />+{delta}
                            </span>
                          ) : delta < 0 ? (
                            <span className="inline-flex items-center gap-1 text-rose-400">
                              <TrendingDown className="h-3.5 w-3.5" />
                              {delta}
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-slate-400">
                              <Minus className="h-3.5 w-3.5" />0
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3.5 text-right font-mono text-xs text-slate-300 tabular-nums">
                          {scan.vulnerabilities.length} CVEs / {scan.secrets.length} secrets
                        </td>
                        <td className="px-4 py-3.5 font-mono text-xs text-slate-400">
                          {formatRelativeTime(scan.createdAt)}
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          <div className="inline-flex items-center gap-2">
                            <Link
                              href={`/scans/${scan.id}?repo=${encodeURIComponent(scan.repoFullName)}&branch=${encodeURIComponent(scan.branch)}`}
                              className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-[#0A101B] px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-blue-500/40 hover:text-blue-300"
                            >
                              Open
                              <ArrowUpRight className="h-3.5 w-3.5" />
                            </Link>
                            <Button
                              variant="ghost"
                              size="sm"
                              aria-label={`Delete scan ${scan.id}`}
                              disabled={deletingId === scan.id}
                              onClick={() => handleDelete(scan.id)}
                            >
                              <Trash2 className="h-3.5 w-3.5 text-slate-400 hover:text-rose-400" />
                            </Button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Panel>
        )}
      </main>
    </div>
  );
}
