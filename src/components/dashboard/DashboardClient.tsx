"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Globe,
  Lock,
  Play,
  RefreshCw,
  Search,
  Star,
  Zap,
} from "lucide-react";
import type { GitHubRepoSummary, SessionUser } from "@/lib/types";
import { formatRelativeTime } from "@/lib/utils";
import { Button, GradeBadge, Panel, Skeleton } from "@/components/ui/primitives";
import { Navbar } from "@/components/layout/Navbar";

interface DashboardClientProps {
  user: SessionUser;
  githubOAuthConfigured: boolean;
}

export function DashboardClient({ user, githubOAuthConfigured }: DashboardClientProps) {
  const router = useRouter();
  const [repos, setRepos] = useState<GitHubRepoSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [hasNextPage, setHasNextPage] = useState(false);

  const [search, setSearch] = useState("");
  const [languageFilter, setLanguageFilter] = useState("ALL");
  const [visibilityFilter, setVisibilityFilter] = useState<"ALL" | "PUBLIC" | "PRIVATE">("ALL");

  const [publicInput, setPublicInput] = useState("");
  const [inspecting, setInspecting] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [scanningRepo, setScanningRepo] = useState<string | null>(null);

  const loadRepos = useCallback(async (targetPage: number) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/repos?page=${targetPage}&perPage=24`);
      const data = (await res.json()) as {
        repos?: GitHubRepoSummary[];
        hasNextPage?: boolean;
        detail?: string;
      };
      if (!res.ok) {
        throw new Error(data.detail || "Failed to load repositories");
      }
      setRepos(data.repos || []);
      setHasNextPage(Boolean(data.hasNextPage));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load repositories");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadRepos(page);
  }, [loadRepos, page]);

  const languages = useMemo(() => {
    const set = new Set<string>();
    for (const r of repos) {
      if (r.language) set.add(r.language);
    }
    return ["ALL", ...Array.from(set).sort()];
  }, [repos]);

  const filteredRepos = useMemo(() => {
    const q = search.trim().toLowerCase();
    return repos.filter((r) => {
      if (languageFilter !== "ALL" && r.language !== languageFilter) return false;
      if (visibilityFilter === "PUBLIC" && r.private) return false;
      if (visibilityFilter === "PRIVATE" && !r.private) return false;
      if (q) {
        const hay = `${r.fullName} ${r.description || ""} ${r.language || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [repos, search, languageFilter, visibilityFilter]);

  const triggerScan = async (repoFullName: string, branch = "main") => {
    setScanningRepo(repoFullName);
    setError(null);
    try {
      const res = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repoFullName, branch }),
      });
      const data = (await res.json()) as { scan?: import("@/lib/types").ScanRecord; detail?: string };
      if (!res.ok || !data.scan) {
        throw new Error(data.detail || "Failed to start scan");
      }
      try {
        sessionStorage.setItem(`deploydock_scan_${data.scan.id}`, JSON.stringify(data.scan));
        if (data.scan.status === "completed") {
          const histKey = `deploydock_history_${user.id}`;
          const prev = JSON.parse(localStorage.getItem(histKey) || "[]") as import("@/lib/types").ScanRecord[];
          const next = [data.scan, ...prev.filter((s) => s.id !== data.scan!.id)].slice(0, 30);
          localStorage.setItem(histKey, JSON.stringify(next));
        }
      } catch {
        // ignore storage quota errors
      }
      router.push(
        `/scans/${data.scan.id}?repo=${encodeURIComponent(repoFullName)}&branch=${encodeURIComponent(branch)}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start scan");
      setScanningRepo(null);
    }
  };

  const handlePublicInspect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!publicInput.trim()) {
      setInspectError("Enter a GitHub URL or owner/repo slug (e.g. expressjs/express).");
      return;
    }
    setInspecting(true);
    setInspectError(null);
    try {
      const res = await fetch("/api/repos/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repoInput: publicInput.trim() }),
      });
      const data = (await res.json()) as { repo?: GitHubRepoSummary; detail?: string };
      if (!res.ok || !data.repo) {
        throw new Error(data.detail || "Repository lookup failed");
      }
      const found = data.repo;
      setRepos((prev) => {
        const exists = prev.some((p) => p.fullName === found.fullName);
        return exists ? prev : [found, ...prev];
      });
      setPublicInput("");
      await triggerScan(found.fullName, found.defaultBranch);
    } catch (err) {
      setInspectError(err instanceof Error ? err.message : "Could not inspect repository");
    } finally {
      setInspecting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070B12] bg-atmosphere text-slate-100 flex flex-col">
      <Navbar user={user} githubOAuthConfigured={githubOAuthConfigured} />

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6 lg:px-8 space-y-8">
        {/* Header */}
        <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <p className="font-mono text-xs uppercase tracking-widest text-blue-400">
              {user.mode === "oauth" ? "Authenticated GitHub Account" : "Interactive Demo Workspace"}
            </p>
            <h1 className="mt-1 font-display text-2xl font-bold text-slate-50 sm:text-3xl">
              Repository Security Dashboard
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Select a repository or inspect any public GitHub URL to run an OSV CVE audit, secrets scan, and deployment build.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={() => loadRepos(page)} disabled={loading}>
              <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
            <Link
              href="/scans"
              className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0D1420] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              View Scan History
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>

        {/* Public Repository URL Scanner */}
        <Panel className="p-5 border-blue-500/20 bg-[#0B1220]">
          <form onSubmit={handlePublicInspect} className="flex flex-col gap-3 md:flex-row md:items-end">
            <div className="flex-1">
              <label
                htmlFor="public-repo-input"
                className="block font-mono text-xs uppercase tracking-wider text-blue-300 mb-1.5"
              >
                Scan Any Public GitHub Repository (Live GitHub API + OSV)
              </label>
              <input
                id="public-repo-input"
                type="text"
                value={publicInput}
                onChange={(e) => {
                  setPublicInput(e.target.value);
                  if (inspectError) setInspectError(null);
                }}
                placeholder="e.g. https://github.com/expressjs/express or tiangolo/fastapi"
                className="h-11 w-full rounded-lg border border-slate-700 bg-[#070B12] px-3.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
                aria-invalid={Boolean(inspectError)}
              />
            </div>
            <Button type="submit" size="md" className="h-11" disabled={inspecting || Boolean(scanningRepo)}>
              <Zap className="h-4 w-4" />
              <span>{inspecting ? "Inspecting..." : "Inspect & Scan Repo"}</span>
            </Button>
          </form>
          {inspectError && (
            <p className="mt-2 text-xs text-rose-400" role="alert">
              {inspectError}
            </p>
          )}
        </Panel>

        {/* Search & Filters */}
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="relative flex-1 max-w-md">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search repositories by name, description, or language..."
              aria-label="Search repositories"
              className="h-10 w-full rounded-lg border border-slate-800 bg-[#0D1420] pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by language"
              value={languageFilter}
              onChange={(e) => setLanguageFilter(e.target.value)}
              className="h-10 rounded-lg border border-slate-800 bg-[#0D1420] px-3 text-xs font-medium text-slate-200 focus:border-blue-500 focus:outline-none"
            >
              {languages.map((lang) => (
                <option key={lang} value={lang}>
                  {lang === "ALL" ? "All Languages" : lang}
                </option>
              ))}
            </select>

            <div className="inline-flex rounded-lg border border-slate-800 bg-[#0D1420] p-1">
              {(["ALL", "PUBLIC", "PRIVATE"] as const).map((vis) => (
                <button
                  key={vis}
                  type="button"
                  onClick={() => setVisibilityFilter(vis)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition cursor-pointer ${
                    visibilityFilter === vis
                      ? "bg-blue-600 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {vis === "ALL" ? "All" : vis === "PUBLIC" ? "Public" : "Private"}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Error banner */}
        {error && (
          <Panel className="border-rose-500/30 bg-rose-500/10 p-4 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3 text-sm text-rose-200">
              <AlertCircle className="h-5 w-5 text-rose-400 shrink-0" />
              <span>{error}</span>
            </div>
            <Button variant="secondary" size="sm" onClick={() => loadRepos(page)}>
              Retry
            </Button>
          </Panel>
        )}

        {/* Repo Grid */}
        {loading ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
            {Array.from({ length: 6 }).map((_, idx) => (
              <Panel key={idx} className="p-5 space-y-4">
                <Skeleton className="h-5 w-2/3" />
                <Skeleton className="h-10 w-full" />
                <Skeleton className="h-8 w-full" />
              </Panel>
            ))}
          </div>
        ) : filteredRepos.length === 0 ? (
          <Panel className="p-10 text-center space-y-3">
            <p className="font-display text-lg font-semibold text-slate-200">
              No repositories match your current filters
            </p>
            <p className="text-sm text-slate-400">
              Clear your search filter or use the public GitHub repository scanner above.
            </p>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setSearch("");
                setLanguageFilter("ALL");
                setVisibilityFilter("ALL");
              }}
            >
              Reset Filters
            </Button>
          </Panel>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
            {filteredRepos.map((repo) => {
              const isStarting = scanningRepo === repo.fullName;
              return (
                <Panel
                  key={repo.fullName}
                  className="p-5 flex flex-col justify-between gap-4 transition hover:border-slate-700"
                >
                  <div className="space-y-3">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          {repo.private ? (
                            <Lock className="h-3.5 w-3.5 text-amber-400 shrink-0" />
                          ) : (
                            <Globe className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                          )}
                          <h2 className="truncate font-display text-base font-semibold text-slate-100">
                            {repo.name}
                          </h2>
                        </div>
                        <p className="truncate font-mono text-[11px] text-slate-500">
                          {repo.fullName}
                        </p>
                      </div>

                      {repo.lastScan ? (
                        <Link
                          href={`/scans/${repo.lastScan.id}?repo=${encodeURIComponent(repo.fullName)}&branch=${encodeURIComponent(repo.defaultBranch)}`}
                          title="View latest security scorecard"
                          className="flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#070B12] px-2 py-1 hover:border-blue-500/40"
                        >
                          <span className="font-mono text-xs font-semibold text-slate-200 tabular-nums">
                            {repo.lastScan.score}
                          </span>
                          <GradeBadge grade={repo.lastScan.grade} size="sm" />
                        </Link>
                      ) : null}
                    </div>

                    <p className="line-clamp-2 min-h-[40px] text-sm text-slate-400">
                      {repo.description || "No repository description provided."}
                    </p>
                  </div>

                  <div className="space-y-3 pt-2 border-t border-slate-800/70">
                    <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
                      <div className="flex items-center gap-3">
                        <span>{repo.language || "Mixed"}</span>
                        <span className="inline-flex items-center gap-1 tabular-nums">
                          <Star className="h-3.5 w-3.5 text-amber-400" />
                          {repo.stars}
                        </span>
                      </div>
                      <span>{formatRelativeTime(repo.updatedAt)}</span>
                    </div>

                    <div className="flex items-center gap-2">
                      <Button
                        size="sm"
                        className="flex-1"
                        disabled={Boolean(scanningRepo)}
                        onClick={() => triggerScan(repo.fullName, repo.defaultBranch)}
                      >
                        <Play className="h-3.5 w-3.5" />
                        <span>{isStarting ? "Starting Scan..." : "Scan Repository"}</span>
                      </Button>
                      {repo.isDemo && (
                        <span className="rounded-md border border-violet-500/30 bg-violet-500/10 px-2 py-1 font-mono text-[10px] text-violet-300">
                          DEMO
                        </span>
                      )}
                    </div>
                  </div>
                </Panel>
              );
            })}
          </div>
        )}

        {/* Pagination */}
        {(page > 1 || hasNextPage) && (
          <div className="flex items-center justify-between border-t border-slate-800 pt-4">
            <span className="font-mono text-xs text-slate-400">Page {page}</span>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                disabled={page <= 1 || loading}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                <ChevronLeft className="h-4 w-4" />
                Previous
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={!hasNextPage || loading}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
                <ChevronRight className="h-4 w-4" />
              </Button>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
