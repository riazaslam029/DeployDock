import type { GitHubRepoSummary } from "@/lib/types";

export interface RepoFileContent {
  path: string;
  content: string;
  size: number;
}

export interface GitHubRateLimitInfo {
  remaining: number | null;
  limit: number | null;
  resetAt: string | null;
}

const GITHUB_API_BASE = "https://api.github.com";

const SKIP_DIRS = [
  "node_modules/",
  ".git/",
  "dist/",
  "build/",
  ".next/",
  "out/",
  "coverage/",
  "vendor/",
  "__pycache__/",
  ".venv/",
  "venv/",
  "target/",
];

const TEXT_EXTENSIONS = new Set([
  ".json",
  ".lock",
  ".yaml",
  ".yml",
  ".toml",
  ".txt",
  ".xml",
  ".gradle",
  ".kts",
  ".mod",
  ".sum",
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".py",
  ".go",
  ".java",
  ".php",
  ".env",
  ".example",
  ".conf",
  ".sh",
  ".md",
  ".ini",
  ".cfg",
  ".properties",
]);

const IMPORTANT_FILENAMES = new Set([
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "requirements.txt",
  "pyproject.toml",
  "pipfile",
  "pipfile.lock",
  "poetry.lock",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "composer.json",
  "composer.lock",
  "go.mod",
  "go.sum",
  "dockerfile",
  "docker-compose.yml",
  "docker-compose.yaml",
  "compose.yml",
  "compose.yaml",
  "nginx.conf",
  ".gitignore",
  ".dockerignore",
  ".env",
  ".env.example",
  ".env.local",
  ".env.production",
  ".deploydockignore",
]);

function buildHeaders(token?: string | null): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "DeployDock-Security-Scanner/1.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

function parseRateLimit(res: Response): GitHubRateLimitInfo {
  const remainingRaw = res.headers.get("x-ratelimit-remaining");
  const limitRaw = res.headers.get("x-ratelimit-limit");
  const resetRaw = res.headers.get("x-ratelimit-reset");
  return {
    remaining: remainingRaw ? Number(remainingRaw) : null,
    limit: limitRaw ? Number(limitRaw) : null,
    resetAt: resetRaw ? new Date(Number(resetRaw) * 1000).toISOString() : null,
  };
}

async function githubFetch(url: string, token?: string | null): Promise<Response> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12000);
  try {
    const res = await fetch(url, {
      headers: buildHeaders(token),
      signal: controller.signal,
      cache: "no-store",
    });

    if (res.status === 403 || res.status === 429) {
      const rate = parseRateLimit(res);
      if (rate.remaining === 0) {
        throw new Error(
          `GitHub API rate limit exceeded. Resets at ${rate.resetAt || "soon"}. Connect GitHub OAuth for 5,000 req/hr.`
        );
      }
    }

    return res;
  } finally {
    clearTimeout(timeout);
  }
}

export async function fetchAuthenticatedRepos(
  token: string,
  page = 1,
  perPage = 30
): Promise<{ repos: GitHubRepoSummary[]; hasNextPage: boolean; rateLimit: GitHubRateLimitInfo }> {
  const url = `${GITHUB_API_BASE}/user/repos?sort=updated&direction=desc&per_page=${perPage}&page=${page}&affiliation=owner,collaborator,organization_member`;
  const res = await githubFetch(url, token);
  const rateLimit = parseRateLimit(res);

  if (!res.ok) {
    if (res.status === 401) {
      throw new Error("GitHub session expired or revoked. Please sign in again.");
    }
    throw new Error(`GitHub API error (${res.status}) while listing repositories.`);
  }

  const data = (await res.json()) as Array<{
    id: number;
    name: string;
    full_name: string;
    owner: { login: string };
    description: string | null;
    language: string | null;
    stargazers_count: number;
    private: boolean;
    default_branch: string;
    updated_at: string;
    html_url: string;
  }>;

  const linkHeader = res.headers.get("link") || "";
  const hasNextPage = linkHeader.includes('rel="next"');

  return {
    repos: data.map((r) => ({
      id: r.id,
      name: r.name,
      fullName: r.full_name,
      owner: r.owner.login,
      description: r.description,
      language: r.language,
      stars: r.stargazers_count,
      private: r.private,
      defaultBranch: r.default_branch || "main",
      updatedAt: r.updated_at,
      htmlUrl: r.html_url,
    })),
    hasNextPage,
    rateLimit,
  };
}

export async function fetchRepoMetadata(
  repoFullName: string,
  token?: string | null
): Promise<GitHubRepoSummary> {
  const res = await githubFetch(`${GITHUB_API_BASE}/repos/${repoFullName}`, token);
  if (res.status === 404) {
    throw new Error(`Repository "${repoFullName}" was not found or requires authentication.`);
  }
  if (!res.ok) {
    throw new Error(`GitHub API returned ${res.status} for ${repoFullName}.`);
  }

  const r = (await res.json()) as {
    id: number;
    name: string;
    full_name: string;
    owner: { login: string };
    description: string | null;
    language: string | null;
    stargazers_count: number;
    private: boolean;
    default_branch: string;
    updated_at: string;
    html_url: string;
  };

  return {
    id: r.id,
    name: r.name,
    fullName: r.full_name,
    owner: r.owner.login,
    description: r.description,
    language: r.language,
    stars: r.stargazers_count,
    private: r.private,
    defaultBranch: r.default_branch || "main",
    updatedAt: r.updated_at,
    htmlUrl: r.html_url,
  };
}

function shouldFetchPath(filePath: string, size: number): boolean {
  if (size <= 0 || size > 450_000) return false;
  const lower = filePath.toLowerCase();
  if (SKIP_DIRS.some((dir) => lower.includes(dir))) return false;
  const baseName = lower.split("/").pop() || lower;
  if (IMPORTANT_FILENAMES.has(baseName)) return true;
  if (baseName.startsWith(".env")) return true;
  if (lower.startsWith(".github/workflows/")) return true;
  const dotIdx = baseName.lastIndexOf(".");
  if (dotIdx === -1) return false;
  const ext = baseName.slice(dotIdx);
  return TEXT_EXTENSIONS.has(ext);
}

function priorityScore(filePath: string): number {
  const lower = filePath.toLowerCase();
  const base = lower.split("/").pop() || lower;
  if (
    base === "package.json" ||
    base === "requirements.txt" ||
    base === "pyproject.toml" ||
    base === "go.mod" ||
    base === "pom.xml" ||
    base === "composer.json"
  ) {
    return 100;
  }
  if (base.startsWith("dockerfile") || base.includes("compose") || base.startsWith(".env") || base === "nginx.conf") {
    return 90;
  }
  if (base.endsWith("lock.json") || base.endsWith(".lock") || base === "go.sum") {
    return 80;
  }
  if (lower.startsWith(".github/workflows/")) {
    return 70;
  }
  return 10;
}

export async function fetchRepoFilesInMemory(options: {
  repoFullName: string;
  branch: string;
  token?: string | null;
  maxFiles?: number;
  onProgress?: (msg: string) => void;
}): Promise<{ files: RepoFileContent[]; treePaths: string[]; rateLimit: GitHubRateLimitInfo }> {
  const { repoFullName, branch, token, maxFiles = 120, onProgress } = options;

  const treeUrl = `${GITHUB_API_BASE}/repos/${repoFullName}/git/trees/${encodeURIComponent(branch)}?recursive=1`;
  const treeRes = await githubFetch(treeUrl, token);
  const rateLimit = parseRateLimit(treeRes);

  if (!treeRes.ok) {
    throw new Error(`Failed to read repository tree for ${repoFullName}@${branch} (HTTP ${treeRes.status}).`);
  }

  const treeData = (await treeRes.json()) as {
    truncated?: boolean;
    tree?: Array<{ path: string; type: string; size?: number; sha: string }>;
  };

  const blobs = (treeData.tree || []).filter((item) => item.type === "blob");
  const allPaths = blobs.map((b) => b.path);

  const candidates = blobs
    .filter((b) => shouldFetchPath(b.path, b.size ?? 1))
    .sort((a, b) => priorityScore(b.path) - priorityScore(a.path))
    .slice(0, maxFiles);

  onProgress?.(`Selected ${candidates.length} manifest, config, and source files out of ${blobs.length} total blobs.`);

  const files: RepoFileContent[] = [];
  const concurrency = 10;

  for (let i = 0; i < candidates.length; i += concurrency) {
    const batch = candidates.slice(i, i + concurrency);
    const results = await Promise.all(
      batch.map(async (item) => {
        try {
          const encodedPath = item.path
            .split("/")
            .map((seg) => encodeURIComponent(seg))
            .join("/");
          const contentUrl = `${GITHUB_API_BASE}/repos/${repoFullName}/contents/${encodedPath}?ref=${encodeURIComponent(branch)}`;
          const res = await githubFetch(contentUrl, token);
          if (!res.ok) return null;
          const json = (await res.json()) as { content?: string; encoding?: string; size?: number };
          if (!json.content || json.encoding !== "base64") return null;
          const decoded = Buffer.from(json.content.replace(/\n/g, ""), "base64").toString("utf8");
          return {
            path: item.path,
            content: decoded,
            size: json.size ?? decoded.length,
          } satisfies RepoFileContent;
        } catch {
          return null;
        }
      })
    );

    for (const file of results) {
      if (file) files.push(file);
    }
  }

  return { files, treePaths: allPaths, rateLimit };
}

export function parseGitHubRepoInput(input: string): string | null {
  const trimmed = input.trim().replace(/\.git$/i, "").replace(/\/+$/, "");
  const urlMatch = trimmed.match(/^https?:\/\/github\.com\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(?:\/.*)?$/i);
  if (urlMatch) return urlMatch[1];
  const slugMatch = trimmed.match(/^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)$/);
  if (slugMatch) return slugMatch[1];
  return null;
}
