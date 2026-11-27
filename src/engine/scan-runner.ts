import { EventEmitter } from "node:events";
import { getEnvConfig } from "@/lib/config";
import { getScanById, updateScanRecord } from "@/lib/db";
import type { ScanLogEntry, ScanRecord, ScanStage } from "@/lib/types";
import { safeErrorMessage } from "@/lib/utils";
import { analyzeRepository } from "./analyzer";
import { generateDeploymentConfigs } from "./config-gen";
import { findDemoRepo } from "./demo-repos";
import { fetchRepoFilesInMemory, fetchRepoMetadata, type RepoFileContent } from "./github";
import { scanDependenciesWithOsv } from "./osv";
import { generateRemediations } from "./remediation";
import { calculateSecurityScorecard } from "./scoring";
import { scanSecrets } from "./secrets";

const globalBus = globalThis as unknown as {
  __deploydockScanBus?: EventEmitter;
  __deploydockActiveScans?: Set<string>;
};

export const scanEventBus = (globalBus.__deploydockScanBus ??= new EventEmitter());
scanEventBus.setMaxListeners(100);
const activeScans = (globalBus.__deploydockActiveScans ??= new Set<string>());

export function emitScanUpdate(scanId: string, record: ScanRecord): void {
  scanEventBus.emit(`scan:${scanId}`, record);
}

function appendLog(
  logs: ScanLogEntry[],
  stage: ScanStage,
  level: ScanLogEntry["level"],
  message: string
): ScanLogEntry[] {
  return [
    ...logs,
    {
      timestamp: new Date().toISOString(),
      stage,
      level,
      message,
    },
  ];
}

export async function runScanPipeline(options: {
  scanId: string;
  repoFullName: string;
  branch: string;
  sourceMode: "oauth" | "public" | "demo";
  token?: string | null;
}): Promise<void> {
  const { scanId, repoFullName, branch, sourceMode, token } = options;
  if (activeScans.has(scanId)) return;
  activeScans.add(scanId);

  const startedAt = Date.now();
  let current = getScanById(scanId);
  if (!current) {
    activeScans.delete(scanId);
    return;
  }

  let logs = [...current.logs];

  const pushState = (status: ScanStage, patch: Parameters<typeof updateScanRecord>[1] = {}) => {
    updateScanRecord(scanId, { status, logs, ...patch });
    const updated = getScanById(scanId);
    if (updated) {
      current = updated;
      emitScanUpdate(scanId, updated);
    }
  };

  try {
    // Stage 1: FETCHING
    logs = appendLog(logs, "fetching", "info", `Fetching repository tree for ${repoFullName}@${branch} (${sourceMode} mode)...`);
    pushState("fetching");

    let files: RepoFileContent[] = [];
    let treePaths: string[] = [];

    if (sourceMode === "demo") {
      const demo = findDemoRepo(repoFullName);
      if (!demo) {
        throw new Error(`Demo repository "${repoFullName}" not found.`);
      }
      files = demo.files.map((f) => ({ path: f.path, content: f.content, size: f.content.length }));
      treePaths = demo.files.map((f) => f.path);
      logs = appendLog(logs, "fetching", "success", `Loaded ${files.length} synthetic demo files into volatile memory.`);
    } else {
      const { maxFilesPerScan } = getEnvConfig();
      const meta = await fetchRepoMetadata(repoFullName, token);
      const effectiveBranch = branch || meta.defaultBranch || "main";
      const fetched = await fetchRepoFilesInMemory({
        repoFullName,
        branch: effectiveBranch,
        token,
        maxFiles: Math.min(maxFilesPerScan, 150),
        onProgress: (msg) => {
          logs = appendLog(logs, "fetching", "info", msg);
          pushState("fetching");
        },
      });
      files = fetched.files;
      treePaths = fetched.treePaths;
      logs = appendLog(
        logs,
        "fetching",
        "success",
        `Fetched ${files.length} files in memory (GitHub rate remaining: ${fetched.rateLimit.remaining ?? "n/a"}).`
      );
    }

    // Stage 2: ANALYZING
    logs = appendLog(logs, "analyzing", "info", "Analyzing language, framework, manifests, and existing deployment files...");
    pushState("analyzing");

    const analysis = analyzeRepository(files, treePaths);
    logs = appendLog(
      logs,
      "analyzing",
      "success",
      `Detected ${analysis.frameworkLabel} (${analysis.primaryLanguage}, ${analysis.dependencies.length} dependencies across ${analysis.dependencyFiles.length} manifest(s)).`
    );
    pushState("analyzing", { analysis });

    // Stage 3: SCANNING (OSV + Secrets)
    logs = appendLog(logs, "scanning", "info", "Querying Google OSV API for dependency CVEs & running secrets scanner...");
    pushState("scanning");

    const [osvResult, secretFindings] = await Promise.all([
      scanDependenciesWithOsv(analysis.dependencies, (msg) => {
        logs = appendLog(logs, "scanning", "info", msg);
      }),
      Promise.resolve(scanSecrets(files)),
    ]);

    if (osvResult.warning) {
      logs = appendLog(logs, "scanning", "warn", osvResult.warning);
    } else {
      logs = appendLog(
        logs,
        "scanning",
        osvResult.findings.length > 0 ? "warn" : "success",
        `OSV lookup complete: ${osvResult.findings.length} vulnerability advisory(ies) found.`
      );
    }

    logs = appendLog(
      logs,
      "scanning",
      secretFindings.length > 0 ? "warn" : "success",
      `Secrets scan complete: ${secretFindings.length} potential secret(s) detected and redacted.`
    );

    // Score while Dockerfile content is still available in memory, then release raw file contents
    logs = appendLog(logs, "scoring", "info", "Calculating weighted security scorecard, remediations, and deployment bundle...");
    pushState("scoring");

    const scorecard = calculateSecurityScorecard({
      analysis,
      vulnerabilities: osvResult.findings,
      secrets: secretFindings,
      files,
      treePaths,
    });

    // Explicitly drop raw file contents from memory right after analysis & scoring
    files = [];

    pushState("scanning", {
      vulnerabilities: osvResult.findings,
      secrets: secretFindings,
    });

    const [remediations, configs] = await Promise.all([
      generateRemediations({
        analysis,
        vulnerabilities: osvResult.findings,
        secrets: secretFindings,
        checks: scorecard.checks,
      }),
      Promise.resolve(generateDeploymentConfigs(repoFullName, analysis, scorecard)),
    ]);

    const durationMs = Date.now() - startedAt;
    logs = appendLog(
      logs,
      "completed",
      "success",
      `Scan complete in ${(durationMs / 1000).toFixed(2)}s — Security Score ${scorecard.overallScore}/100 (Grade ${scorecard.grade}). Zero repository source persisted.`
    );

    pushState("completed", {
      scorecard,
      remediations,
      configs,
      durationMs,
      completedAt: new Date().toISOString(),
    });
  } catch (error) {
    const durationMs = Date.now() - startedAt;
    const msg = safeErrorMessage(error, "Scan pipeline failed unexpectedly.");
    logs = appendLog(logs, "failed", "error", msg);
    pushState("failed", {
      errorMessage: msg,
      durationMs,
      completedAt: new Date().toISOString(),
    });
  } finally {
    activeScans.delete(scanId);
  }
}
