import { getEnvConfig } from "@/lib/config";
import type { ParsedDependency, Severity, VulnerabilityFinding } from "@/lib/types";

interface OsvCacheEntry {
  expiresAt: number;
  vuln: OsvVulnDetail;
}

interface OsvVulnDetail {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  severity?: Array<{ type: string; score: string }>;
  database_specific?: { severity?: string; cvss?: { score?: number } };
  ecosystem_specific?: { severity?: string };
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{
      events?: Array<{ introduced?: string; fixed?: string }>;
    }>;
  }>;
  references?: Array<{ type?: string; url?: string }>;
}

const globalOsvCache = globalThis as unknown as {
  __deploydockOsvCache?: Map<string, OsvCacheEntry>;
};
const osvCache = (globalOsvCache.__deploydockOsvCache ??= new Map<string, OsvCacheEntry>());

const OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns";

function normalizeSeverity(raw?: string | null, cvssScore?: number | null): Severity {
  if (typeof cvssScore === "number") {
    if (cvssScore >= 9.0) return "CRITICAL";
    if (cvssScore >= 7.0) return "HIGH";
    if (cvssScore >= 4.0) return "MEDIUM";
    if (cvssScore > 0) return "LOW";
  }
  const upper = (raw || "").toUpperCase();
  if (upper === "CRITICAL") return "CRITICAL";
  if (upper === "HIGH") return "HIGH";
  if (upper === "MODERATE" || upper === "MEDIUM") return "MEDIUM";
  if (upper === "LOW") return "LOW";
  return "UNKNOWN";
}

function extractCvssScore(detail: OsvVulnDetail): number | null {
  if (typeof detail.database_specific?.cvss?.score === "number") {
    return detail.database_specific.cvss.score;
  }
  // Parse base score if numeric score appears, or leave null when only vector string exists
  for (const s of detail.severity || []) {
    const asNum = Number(s.score);
    if (!Number.isNaN(asNum) && asNum >= 0 && asNum <= 10) {
      return asNum;
    }
  }
  return null;
}

function extractFixedVersion(detail: OsvVulnDetail, packageName: string): string | null {
  for (const aff of detail.affected || []) {
    const affName = aff.package?.name?.toLowerCase();
    if (affName && affName !== packageName.toLowerCase()) continue;
    for (const range of aff.ranges || []) {
      for (const evt of range.events || []) {
        if (evt.fixed) return evt.fixed;
      }
    }
  }
  // Fallback: check any fixed event
  for (const aff of detail.affected || []) {
    for (const range of aff.ranges || []) {
      for (const evt of range.events || []) {
        if (evt.fixed) return evt.fixed;
      }
    }
  }
  return null;
}

async function fetchWithTimeout(url: string, init?: RequestInit, timeoutMs = 10000): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal, cache: "no-store" });
  } finally {
    clearTimeout(timer);
  }
}

async function fetchVulnDetail(vulnId: string): Promise<OsvVulnDetail | null> {
  const now = Date.now();
  const cached = osvCache.get(vulnId);
  if (cached && cached.expiresAt > now) {
    return cached.vuln;
  }

  const { osvCacheTtlSeconds } = getEnvConfig();
  try {
    const res = await fetchWithTimeout(`${OSV_VULN_URL}/${encodeURIComponent(vulnId)}`, undefined, 8000);
    if (!res.ok) return null;
    const data = (await res.json()) as OsvVulnDetail;
    osvCache.set(vulnId, {
      vuln: data,
      expiresAt: now + osvCacheTtlSeconds * 1000,
    });
    return data;
  } catch {
    return null;
  }
}

export async function scanDependenciesWithOsv(
  dependencies: ParsedDependency[],
  onProgress?: (message: string) => void
): Promise<{ findings: VulnerabilityFinding[]; warning?: string }> {
  const queryable = dependencies.filter((d) => d.ecosystem !== "Unknown" && Boolean(d.version));
  if (queryable.length === 0) {
    return { findings: [] };
  }

  const queries = queryable.map((dep) => ({
    package: { name: dep.name, ecosystem: dep.ecosystem },
    version: dep.version,
  }));

  const batchSize = 500;
  const matchedPairs: Array<{ dep: ParsedDependency; vulnId: string }> = [];

  try {
    for (let i = 0; i < queries.length; i += batchSize) {
      const slice = queries.slice(i, i + batchSize);
      const res = await fetchWithTimeout(
        OSV_QUERY_BATCH_URL,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ queries: slice }),
        },
        12000
      );

      if (!res.ok) {
        return {
          findings: [],
          warning: `OSV API returned HTTP ${res.status}. Dependency vulnerability scan could not be completed.`,
        };
      }

      const payload = (await res.json()) as {
        results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
      };

      const results = payload.results || [];
      results.forEach((result, idx) => {
        const dep = queryable[i + idx];
        if (!dep || !result.vulns?.length) return;
        for (const v of result.vulns) {
          matchedPairs.push({ dep, vulnId: v.id });
        }
      });
    }
  } catch (error) {
    return {
      findings: [],
      warning: `OSV API unreachable (${error instanceof Error ? error.message : "network timeout"}). Vulnerability checks skipped.`,
    };
  }

  if (matchedPairs.length === 0) {
    onProgress?.(`OSV API scanned ${queryable.length} dependencies — 0 known vulnerabilities found.`);
    return { findings: [] };
  }

  const uniqueVulnIds = Array.from(new Set(matchedPairs.map((m) => m.vulnId)));
  onProgress?.(`OSV API returned ${uniqueVulnIds.length} unique advisories across ${queryable.length} packages. Hydrating details...`);

  const detailsMap = new Map<string, OsvVulnDetail>();
  const concurrency = 10;
  for (let i = 0; i < uniqueVulnIds.length; i += concurrency) {
    const chunk = uniqueVulnIds.slice(i, i + concurrency);
    const details = await Promise.all(chunk.map((id) => fetchVulnDetail(id)));
    chunk.forEach((id, idx) => {
      if (details[idx]) detailsMap.set(id, details[idx]!);
    });
  }

  const findings: VulnerabilityFinding[] = [];
  const seen = new Set<string>();

  for (const { dep, vulnId } of matchedPairs) {
    const dedupKey = `${dep.name}:${dep.version}:${vulnId}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);

    const detail = detailsMap.get(vulnId);
    const cvssScore = detail ? extractCvssScore(detail) : null;
    const rawSeverity = detail?.database_specific?.severity || detail?.ecosystem_specific?.severity || null;
    const severity = normalizeSeverity(rawSeverity, cvssScore);
    const fixedVersion = detail ? extractFixedVersion(detail, dep.name) : null;
    const referenceUrl =
      detail?.references?.find((r) => r.type === "ADVISORY")?.url ||
      detail?.references?.[0]?.url ||
      `https://osv.dev/vulnerability/${encodeURIComponent(vulnId)}`;

    findings.push({
      id: `${dep.name}-${vulnId}`,
      osvId: vulnId,
      aliases: detail?.aliases || [],
      packageName: dep.name,
      ecosystem: dep.ecosystem,
      installedVersion: dep.version,
      fixedVersion,
      severity,
      cvssScore,
      summary: detail?.summary || `Advisory ${vulnId} affecting ${dep.name}@${dep.version}`,
      details: (detail?.details || "No extended description provided by OSV.").slice(0, 600),
      referenceUrl,
    });
  }

  const rank: Record<Severity, number> = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, UNKNOWN: 1 };
  findings.sort((a, b) => rank[b.severity] - rank[a.severity]);

  return { findings };
}
