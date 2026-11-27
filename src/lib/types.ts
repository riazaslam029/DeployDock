import { z } from "zod";

export type Ecosystem = "npm" | "PyPI" | "Maven" | "Packagist" | "Go" | "Unknown";

export type FrameworkId =
  | "nextjs"
  | "react-vite"
  | "express"
  | "node-generic"
  | "fastapi"
  | "django"
  | "flask"
  | "python-generic"
  | "spring-boot"
  | "laravel"
  | "go-gin"
  | "go-generic"
  | "unknown";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export type ScanStage = "queued" | "fetching" | "analyzing" | "scanning" | "scoring" | "completed" | "failed";

export interface SessionUser {
  id: string;
  githubId: string;
  login: string;
  name: string;
  avatarUrl: string;
  mode: "oauth" | "demo";
}

export interface GitHubRepoSummary {
  id: number;
  name: string;
  fullName: string;
  owner: string;
  description: string | null;
  language: string | null;
  stars: number;
  private: boolean;
  defaultBranch: string;
  updatedAt: string;
  htmlUrl: string;
  isDemo?: boolean;
  lastScan?: {
    id: string;
    score: number;
    grade: string;
    createdAt: string;
  } | null;
}

export interface ParsedDependency {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  sourceFile: string;
  isDev?: boolean;
}

export interface RepoAnalysis {
  primaryLanguage: string;
  ecosystem: Ecosystem;
  framework: FrameworkId;
  frameworkLabel: string;
  packageManager: string;
  runtimeVersion: string;
  entryPoint: string | null;
  port: number;
  dependencyFiles: string[];
  dependencies: ParsedDependency[];
  hasDockerfile: boolean;
  hasDockerCompose: boolean;
  hasGitignore: boolean;
  hasEnvExample: boolean;
  hasCiWorkflow: boolean;
  hasTests: boolean;
  hasLockfile: boolean;
  existingConfigs: string[];
  envVarNames: string[];
  filesScanned: number;
  structurePreview: string[];
  databaseHints: string[];
}

export interface VulnerabilityFinding {
  id: string;
  osvId: string;
  aliases: string[];
  packageName: string;
  ecosystem: Ecosystem;
  installedVersion: string;
  fixedVersion: string | null;
  severity: Severity;
  cvssScore: number | null;
  summary: string;
  details: string;
  referenceUrl: string | null;
}

export interface SecretFinding {
  id: string;
  ruleId: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  confidence: "HIGH" | "MEDIUM" | "LOW";
  filePath: string;
  lineNumber: number;
  redactedMatch: string;
  contextSnippet: string;
  recommendation: string;
}

export interface ConfigCheckItem {
  id: string;
  category: "configuration" | "docker" | "best-practices";
  label: string;
  passed: boolean;
  pointsEarned: number;
  maxPoints: number;
  detail: string;
}

export interface CategoryScore {
  key: "dependencies" | "secrets" | "configuration" | "docker" | "bestPractices";
  label: string;
  weight: number;
  score: number; // 0-100 within category
  weightedContribution: number; // points out of weight
  deductions: string[];
}

export interface SecurityScorecard {
  overallScore: number; // 0-100
  grade: "A" | "B" | "C" | "D" | "F";
  categories: CategoryScore[];
  checks: ConfigCheckItem[];
  methodologySummary: string;
  vulnerabilityCounts: Record<Severity, number>;
  secretCounts: { total: number; highConfidence: number };
}

export interface RemediationAdvice {
  id: string;
  targetId: string;
  targetType: "vulnerability" | "secret" | "configuration";
  title: string;
  severity: Severity;
  explanation: string;
  impact: string;
  recommendedFix: string;
  upgradeCommand?: string;
  source: "gemini" | "openai" | "rule-based";
}

export interface GeneratedConfigBundle {
  dockerfile: string;
  dockerCompose: string;
  nginxConf: string;
  dockerignore: string;
  envExample: string;
  deploySh: string;
  readmeMd: string;
  validationNotes: string[];
}

export interface ScanLogEntry {
  timestamp: string;
  stage: ScanStage;
  level: "info" | "warn" | "error" | "success";
  message: string;
}

export interface ScanRecord {
  id: string;
  userId: string;
  repoFullName: string;
  repoUrl: string;
  branch: string;
  sourceMode: "oauth" | "public" | "demo";
  status: ScanStage;
  durationMs: number | null;
  errorMessage: string | null;
  analysis: RepoAnalysis | null;
  vulnerabilities: VulnerabilityFinding[];
  secrets: SecretFinding[];
  scorecard: SecurityScorecard | null;
  remediations: RemediationAdvice[];
  configs: GeneratedConfigBundle | null;
  logs: ScanLogEntry[];
  createdAt: string;
  completedAt: string | null;
}

export const CreateScanRequestSchema = z.object({
  repoFullName: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/, "Invalid repository name (expected owner/repo)"),
  branch: z.string().trim().min(1).max(120).optional(),
  mode: z.enum(["oauth", "public", "demo"]).optional(),
});

export const InspectPublicRepoSchema = z.object({
  repoInput: z.string().trim().min(3).max(200),
});
